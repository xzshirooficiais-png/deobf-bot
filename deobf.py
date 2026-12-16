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
}
UNARY_OPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}


def safe_eval_int_expr(expr: str) -> int | None:
    expr = expr.strip()
    if not expr or len(expr) > 160:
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


def fold_arithmetic_tokens(tokens):
    """Precedence-safe folding of standalone integer expressions (e.g., 924841 + -924840 -> 1)."""
    safe_left_words = {"return", "and", "or", "not", "then", "do", "else", "elseif", "if", "while", "for", "until", "in"}
    safe_left_syms = {"=", ",", "[", "(", "{", ";", "==", "~=", "<", ">", "<=", ">=", "..", "+=", "-=", "*="}
    bad_right_vals = {".", ":", "(", "[", "^", "/", "*", "%", "+", "-"}
    arith_ops = {"+", "-", "*", "%"}

    def is_safe_left(tok):
        if tok is None:
            return True
        k, v = tok
        if k == "comment":
            return True
        if k == "word":
            return v in safe_left_words
        return v in safe_left_syms

    out = []
    i, n = 0, len(tokens)
    while i < n:
        prev_tok = out[-1] if out else None
        if is_safe_left(prev_tok) and (tokens[i][0] == "num" or tokens[i][1] in ("+", "-", "(")):
            j = i
            depth = 0
            has_op = False
            has_num = False
            last_zero_j = None
            while j < n:
                k, v = tokens[j]
                if k == "num" and re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", v):
                    has_num = True
                elif v in arith_ops:
                    has_op = True
                elif v == "(":
                    depth += 1
                elif v == ")":
                    depth -= 1
                    if depth < 0:
                        break
                else:
                    break
                if depth == 0 and has_num and has_op:
                    last_zero_j = j + 1
                j += 1

            if last_zero_j is not None:
                next_tok = tokens[last_zero_j] if last_zero_j < n else None
                if next_tok is None or next_tok[1] not in bad_right_vals:
                    expr = " ".join(tok[1] for tok in tokens[i:last_zero_j])
                    val = safe_eval_int_expr(expr)
                    if val is not None:
                        if val < 0:
                            out.extend([("sym", "-"), ("num", str(abs(val)))])
                        else:
                            out.append(("num", str(val)))
                        i = last_zero_j
                        continue

        out.append(tokens[i])
        i += 1
    return out


def tokens_to_code(tokens, beautify: bool = True) -> str:
    lines, cur = [], []
    indent = 0
    stmt_starters = {"local", "if", "for", "while", "repeat", "return", "break", "continue"}
    no_break_before_stmt = {"=", "(", ",", "{", "return", "local", "and", "or", "not", "+", "-", "*", "/", "%", "..", ":", "."}
    no_space_left = {"(", ")", "[", "]", ",", ";", ".", ":"}
    no_space_right = {"(", "[", ".", ":"}

    def flush():
        nonlocal cur
        if cur:
            lines.append(("  " * (max(0, indent) if beautify else 0)) + "".join(cur).strip())
            cur = []

    prev_val = ""
    for kind, val in tokens:
        if val == ";":
            cur.append(";")
            flush()
            prev_val = ";"
            continue
        if kind == "comment":
            cur.append((" " + val) if cur else val)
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

        if beautify:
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
        prev_val = val

    flush()
    return "\n".join(lines)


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
    pat = re.compile(r"table\.concat\s*\(\s*\{([^{}]{1,4000})\}\s*\)")

    def _repl(match):
        items = re.findall(r"""(['"])((?:\\.|(?!\1).)*)\1""", match.group(1))
        stripped = re.sub(r"""(['"])((?:\\.|(?!\1).)*)\1|[,\s;]""", "", match.group(1))
        if stripped or not items:
            return match.group(0)
        joined = "".join(text for _, text in items).replace('"', '\\"')
        return f'"{joined}"'

    return pat.sub(_repl, code)


def static_pipeline(code: str) -> str:
    code = decode_lua_escapes(code)
    code = re.sub(r"\b0[xX]([0-9a-fA-F]{1,8})\b", lambda m: str(int(m.group(1), 16)), code)
    if len(code) <= 300_000:
        tokens = tokenize_lua(code)
        for _ in range(3):
            tokens = fold_arithmetic_tokens(tokens)
        code = tokens_to_code(tokens, beautify=True)
    code = fold_string_char(code)
    code = fold_table_concat(code)
    code = re.sub(r'"([^"\\]*)"\s*\.\.\s*"([^"\\]*)"', r'"\1\2"', code)
    return code


async def decrypt_prometheus_pool(folded_code: str) -> tuple[dict[int, str], str]:
    """Safely executes only the outer string-pool decoder loop for WeAreDevs/Prometheus."""
    m_fn = re.search(
        r"local\s+function\s+([A-Za-z_]\w*)\s*\(\s*[A-Za-z_]\w*\s*\)\s*return\s+([A-Za-z_]\w*)\s*\[\s*[A-Za-z_]\w*\s*-\s*(\d+)\s*\]\s*end",
        folded_code,
    )
    if not m_fn:
        return {}, ""

    fn_name, pool_var, offset = m_fn.group(1), m_fn.group(2), int(m_fn.group(3))

    # Slice out the header wrapper and stop right before the inner flattened VM function
    stripped = re.sub(r"return\s*\(\s*function\s*\(\s*\.\.\.\s*\)", "", folded_code, count=1)
    cut_match = re.search(r"\breturn\s*\(\s*function\s*\(", stripped)
    if not cut_match:
        return {}, ""
    prefix = stripped[: cut_match.start()]

    dumper = (
        "local _w = io.write\n"
        "local _h = debug.sethook\n"
        "os, io, debug, package, dofile, loadfile = nil, nil, nil, nil, nil, nil\n"
        "local _ops = 0\n"
        "_h(function() _ops = _ops + 2000; if _ops > 1000000 then error('limit') end end, '', 2000)\n"
        + prefix
        + f"\nfor _idx, _val in ipairs({pool_var} or {{}}) do\n"
        f"  if type(_val) == 'string' then\n"
        f"    _w(string.format('%d\\t%q\\n', {offset} + _idx, _val))\n"
        f"  end\n"
        f"end\n"
    )

    with tempfile.NamedTemporaryFile(mode="w", suffix=".lua", delete=False, encoding="utf-8") as tmp:
        tmp.write(dumper)
        tmp_path = tmp.name

    try:
        proc = await asyncio.create_subprocess_exec(
            "lua5.1", tmp_path,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env={},
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=3.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return {}, ""

        pool_map: dict[int, str] = {}
        report_lines = [f"-- === DECODED STRING POOL ({fn_name} -> {pool_var}[idx - {offset}]) ==="]
        for line in stdout.decode("utf-8", errors="replace").splitlines():
            if "\t" in line:
                k_str, v_repr = line.split("\t", 1)
                if k_str.isdigit():
                    k_int = int(k_str)
                    pool_map[k_int] = v_repr
                    report_lines.append(f"-- [{k_int}] = {v_repr}")
        return pool_map, "\n".join(report_lines) if pool_map else ""
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def annotate_pool_calls(code: str, fn_name: str, pool_map: dict[int, str]) -> str:
    if not pool_map:
        return code
    pat = re.compile(rf"\b{re.escape(fn_name)}\s*\(\s*(\d+)\s*\)")
    return pat.sub(
        lambda m: f"{fn_name}({m.group(1)} --[[ {pool_map[int(m.group(1))]} ]])"
        if int(m.group(1)) in pool_map
        else m.group(0),
        code,
    )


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
        folded_res = await asyncio.to_thread(static_pipeline, raw_code)

        if detection["is_vm"]:
            sections.append("-- [NOTE] Control-flow flattening / Custom VM detected.")
            sections.append("-- Full CFG devirtualization is not generic, but decoded string pools,")
            sections.append("-- simplified constants, and sandboxed runtime traces are shown below.\n")

        # Try Prometheus / WeAreDevs string-pool decryption
        pool_map, pool_report = await decrypt_prometheus_pool(folded_res)
        if pool_report:
            sections.append(pool_report)
            m_fn = re.search(r"local\s+function\s+([A-Za-z_]\w*)\s*\(\s*[A-Za-z_]\w*\s*\)\s*return\s+\w+\s*\[", folded_code := folded_res)
            if m_fn:
                folded_res = annotate_pool_calls(folded_res, m_fn.group(1), pool_map)
        else:
            lifter = VMLifterFramework(raw_code)
            lift_report = await asyncio.to_thread(lifter.lift)
            sections.append(lift_report)

        trace = await run_sandbox(raw_code)
        for idx, layer in enumerate(trace["layers"], start=1):
            cleaned_layer = await asyncio.to_thread(static_pipeline, layer)
            sections.append(f"\n-- === EXTRACTED LAYER {idx} ===")
            sections.append(cleaned_layer)

        if trace["logs"]:
            sections.append("\n-- === SANDBOX BEHAVIORAL TRACE ===")
            sections.append(trace["logs"])

        sections.append("\n-- === CONSTANT-FOLDED CODE ===")
        sections.append(folded_res)
        return "\n".join(sections)

    return "\n".join(sections)
