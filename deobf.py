import ast
import asyncio
import operator
import os
import re
import tempfile

from detector import detect_obfuscator
from lifter import VMLifterFramework

BIN_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
    ast.LShift: operator.lshift, ast.RShift: operator.rshift,
    ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor,
}
UNARY_OPS = {ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Invert: operator.invert}


def safe_eval_int_expr(expr: str) -> int | None:
    expr = expr.strip()
    if not expr or len(expr) > 120:
        return None
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError:
        return None

    def _eval(node):
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return int(node.value)
        if isinstance(node, ast.UnaryOp) and type(node.op) in UNARY_OPS:
            return UNARY_OPS[type(node.op)](_eval(node.operand))
        if isinstance(node, ast.BinOp) and type(node.op) in BIN_OPS:
            left, right = _eval(node.left), _eval(node.right)
            if isinstance(node.op, (ast.LShift, ast.RShift)) and abs(right) > 64:
                raise ValueError("Shift out of bounds")
            if isinstance(node.op, (ast.FloorDiv, ast.Mod)) and right == 0:
                raise ValueError("Zero division")
            return int(BIN_OPS[type(node.op)](left, right))
        raise ValueError("Unsupported expression")

    try:
        return _eval(tree)
    except Exception:
        return None


def decode_lua_escapes(code: str) -> str:
    out, i, n = [], 0, len(code)
    while i < n:
        ch = code[i]
        if ch == "-" and i + 1 < n and code[i + 1] == "-":
            if i + 3 < n and code[i + 2 : i + 4] == "[[":
                end = code.find("]]", i + 4)
                end = n if end == -1 else end + 2
            else:
                end = code.find("\n", i)
                end = n if end == -1 else end
            out.append(code[i:end])
            i = end
            continue
        if ch == "[" and i + 1 < n and code[i + 1] == "[":
            end = code.find("]]", i + 2)
            end = n if end == -1 else end + 2
            out.append(code[i:end])
            i = end
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                c = code[i]
                if c == quote:
                    out.append(quote)
                    i += 1
                    break
                if c == "\\" and i + 1 < n:
                    nxt = code[i + 1]
                    if nxt == "x" and i + 3 < n and re.match(r"[0-9a-fA-F]{2}", code[i + 2 : i + 4]):
                        val = int(code[i + 2 : i + 4], 16)
                        if 32 <= val <= 126 and chr(val) not in (quote, "\\"):
                            out.append(chr(val))
                            i += 4
                            continue
                    m = re.match(r"([0-9]{1,3})", code[i + 1 : i + 4])
                    if m:
                        val = int(m.group(1))
                        if val <= 255 and 32 <= val <= 126 and chr(val) not in (quote, "\\"):
                            out.append(chr(val))
                            i += 1 + len(m.group(1))
                            continue
                    out.append(c + nxt)
                    i += 2
                else:
                    out.append(c)
                    i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def fold_parenthesized_math(code: str) -> str:
    """Fold standalone integer math expressions like (500 - 396) -> 104."""
    pat = re.compile(r"\(([0-9a-fA-FxX+\-*%\s]+)\)")

    def _repl(m):
        inner = m.group(1)
        if not any(op in inner for op in "+-*%"):
            return m.group(0)
        val = safe_eval_int_expr(inner)
        if val is None:
            return m.group(0)
        start = m.start()
        prev_ch = code[start - 1] if start > 0 else " "
        if val < 0 or re.match(r"[A-Za-z0-9_\])\"']", prev_ch):
            return f"({val})"
        return str(val)

    prev = None
    for _ in range(5):
        if prev == code:
            break
        prev = code
        code = pat.sub(_repl, code)
    return code


def fold_string_char(code: str) -> str:
    pattern = re.compile(r"string\.char\s*\(([^()]{1,4000})\)")

    def _repl(match):
        args = match.group(1).split(",")
        chars = []
        for arg in args:
            val = safe_eval_int_expr(arg)
            if val is None or not (0 <= val <= 255):
                return match.group(0)
            chars.append(chr(val))
        joined = "".join(chars).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
        return f'"{joined}"'

    prev = None
    for _ in range(5):
        if prev == code:
            break
        prev = code
        code = pattern.sub(_repl, code)
    return code


def fold_table_concat(code: str) -> str:
    """Fold table.concat({'a', 'b'}) -> 'ab' when elements are string literals."""
    pat = re.compile(r'table\.concat\s*\(\s*\{([^{}]{1,4000})\}\s*\)')

    def _repl(match):
        items = re.findall(r"""(['"])((?:\\.|(?!\1).)*)\1""", match.group(1))
        # Ensure the table contains only string literals + commas/whitespace
        stripped = re.sub(r"""(['"])((?:\\.|(?!\1).)*)\1|[,\s]""", "", match.group(1))
        if stripped or not items:
            return match.group(0)
        joined = "".join(text for _, text in items).replace('"', '\\"')
        return f'"{joined}"'

    return pat.sub(_repl, code)


def tokenize_lua(code: str):
    tokens = []
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch == "-" and i + 1 < n and code[i + 1] == "-":
            if i + 3 < n and code[i + 2 : i + 4] == "[[":
                end = code.find("]]", i + 4)
                end = n if end == -1 else end + 2
            else:
                end = code.find("\n", i)
                end = n if end == -1 else end
            tokens.append(("comment", code[i:end]))
            i = end
            continue
        if ch == "[" and i + 1 < n and code[i + 1] == "[":
            end = code.find("]]", i + 2)
            end = n if end == -1 else end + 2
            tokens.append(("string", code[i:end]))
            i = end
            continue
        if ch in ("'", '"'):
            quote = ch
            j = i + 1
            while j < n:
                if code[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if code[j] == quote:
                    j += 1
                    break
                j += 1
            tokens.append(("string", code[i:j]))
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (code[j].isalnum() or code[j] == "_"):
                j += 1
            tokens.append(("word", code[i:j]))
            i = j
            continue
        if ch.isdigit() or (ch == "." and i + 1 < n and code[i + 1].isdigit()):
            m = re.match(r"0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?", code[i:])
            tok = m.group(0) if m else ch
            tokens.append(("num", tok))
            i += len(tok)
            continue
        if code[i : i + 3] == "...":
            tokens.append(("op", "..."))
            i += 3
            continue
        if code[i : i + 2] in ("==", "~=", "<=", ">=", "..", "::", "+=", "-=", "*=", "/="):
            tokens.append(("op", code[i : i + 2]))
            i += 2
            continue
        tokens.append(("sym", ch))
        i += 1
    return tokens


def beautify_lua(code: str) -> str:
    """Token-aware Lua formatter that works even when there are no semicolons."""
    if len(code) > 250_000:
        return code  # Skip heavy formatting on huge VM blobs

    tokens = tokenize_lua(code)
    lines = []
    cur = []
    indent = 0

    stmt_starters = {"local", "if", "for", "while", "repeat", "return", "break", "continue"}
    no_break_before_stmt = {"=", "(", ",", "{", "return", "local", "and", "or", "not", "+", "-", "*", "/", "%", "..", ":", "."}
    no_space_left = {"(", ")", "[", "]", ",", ";", ".", ":"}
    no_space_right = {"(", "[", ".", ":"}

    def flush():
        nonlocal cur
        if cur:
            lines.append(("  " * max(0, indent)) + "".join(cur).strip())
            cur = []

    prev_val = ""
    for kind, val in tokens:
        if val == ";":
            flush()
            prev_val = ";"
            continue

        if kind == "comment":
            if cur:
                cur.append(" " + val)
            else:
                cur.append(val)
            flush()
            prev_val = ""
            continue

        if val in ("end", "until", "else", "elseif"):
            flush()
            indent = max(0, indent - 1)
            cur.append(val)
            if val in ("end", "else"):
                flush()
            if val == "else":
                indent += 1
            prev_val = val
            continue

        if val in stmt_starters and cur and prev_val not in no_break_before_stmt:
            flush()
        elif val == "function" and cur and prev_val not in no_break_before_stmt and prev_val != "local":
            flush()

        if not cur:
            cur.append(val)
        elif val in no_space_left or prev_val in no_space_right:
            cur.append(val)
        else:
            cur.append(" " + val)

        if val in ("then", "do", "repeat"):
            flush()
            indent += 1

        if val == "function":
            pass
        prev_val = val

    flush()
    return "\n".join(lines)


def extract_readable_strings(code: str) -> str:
    found = []
    seen = set()
    for m in re.finditer(r"""(['"])((?:\\.|(?!\1).){4,200})\1""", code):
        s = m.group(2)
        if s not in seen and any(c.isalpha() for c in s):
            seen.add(s)
            found.append(s)
            if len(found) >= 40:
                break
    if not found:
        return ""
    lines = ["-- === EXTRACTED READABLE STRINGS (SAMPLE) ==="]
    for s in found:
        lines.append(f"-- {s}")
    return "\n".join(lines)


def static_pipeline(code: str) -> str:
    code = decode_lua_escapes(code)
    code = re.sub(r"\b0[xX]([0-9a-fA-F]{1,8})\b", lambda m: str(int(m.group(1), 16)), code)
    code = fold_parenthesized_math(code)
    code = fold_string_char(code)
    code = fold_table_concat(code)
    code = re.sub(r'"([^"\\]*)"\s*\.\.\s*"([^"\\]*)"', r'"\1\2"', code)
    return beautify_lua(code)


async def run_sandbox(code: str, timeout: float = 4.5) -> dict:
    sandbox_path = os.path.join(os.path.dirname(__file__), "sandbox.lua")
    with tempfile.NamedTemporaryFile(mode="w", suffix=".lua", delete=False, encoding="utf-8") as tmp:
        tmp.write(code)
        tmp_path = tmp.name

    try:
        proc = await asyncio.create_subprocess_exec(
            "lua5.1", sandbox_path, tmp_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env={},
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return {"layers": [], "logs": "-- [SANDBOX TIMEOUT]"}

        raw_out = stdout.decode("utf-8", errors="replace")
        layers = re.findall(r"<<<LAYER_START:\d+>>>\n(.*?)\n<<<LAYER_END>>>", raw_out, re.DOTALL)
        logs_match = re.search(r"<<<TRACE_LOGS_START>>>\n(.*?)\n<<<TRACE_LOGS_END>>>", raw_out, re.DOTALL)
        logs = logs_match.group(1).strip() if logs_match else raw_out.strip()
        return {"layers": layers, "logs": logs}
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


async def run_routed_pipeline(raw_code: str, detection: dict, mode: str = "auto") -> str:
    pipeline = detection["pipeline"] if mode == "auto" else mode
    sections = [
        "-- [DETECTION REPORT]",
        f"-- Obfuscator : {detection['name']}",
        f"-- Route      : {pipeline}",
        f"-- Indicators : {', '.join(detection['reasons'])}",
        "",
    ]

    if mode == "static" or pipeline == "static_clean":
        static_res = await asyncio.to_thread(static_pipeline, raw_code)
        sections.append("-- === STATIC DEOBFUSCATION OUTPUT ===")
        sections.append(static_res)
        return "\n".join(sections)

    if pipeline in ("unpack_iterative", "static_plus_trace"):
        static_res = await asyncio.to_thread(static_pipeline, raw_code)
        sections.append("-- === STATIC PASS OUTPUT ===")
        sections.append(static_res)

        trace = await run_sandbox(static_res)
        if not trace["layers"] and not trace["logs"] and static_res != raw_code:
            trace = await run_sandbox(raw_code)

        for idx, layer in enumerate(trace["layers"], start=1):
            layer_det = detect_obfuscator(layer)
            cleaned_layer = await asyncio.to_thread(static_pipeline, layer)
            sections.append(f"\n-- === UNPACKED LAYER {idx} (Detected: {layer_det['name']}) ===")
            sections.append(cleaned_layer)

        if trace["logs"]:
            sections.append("\n-- === SANDBOX TRACE LOGS ===")
            sections.append(trace["logs"])
        return "\n".join(sections)

    if pipeline in ("vm_triage", "trace"):
        if detection["is_vm"]:
            sections.append("-- [NOTE] Custom/Paid VM detected. Full bytecode devirtualization to original")
            sections.append("-- source is not possible generically; showing extracted strings, constants & trace.\n")

        lifter = VMLifterFramework(raw_code)
        lift_report = await asyncio.to_thread(lifter.lift)
        sections.append(lift_report)

        strings_report = await asyncio.to_thread(extract_readable_strings, raw_code)
        if strings_report:
            sections.append("\n" + strings_report)

        trace = await run_sandbox(raw_code)
        for idx, layer in enumerate(trace["layers"], start=1):
            cleaned_layer = await asyncio.to_thread(static_pipeline, layer)
            sections.append(f"\n-- === EXTRACTED LAYER {idx} ===")
            sections.append(cleaned_layer)

        if trace["logs"]:
            sections.append("\n-- === SANDBOX BEHAVIORAL TRACE ===")
            sections.append(trace["logs"])
        return "\n".join(sections)

    return "\n".join(sections)
