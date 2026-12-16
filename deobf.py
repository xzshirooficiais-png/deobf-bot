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
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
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
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return int(node.value)
        if isinstance(node, ast.UnaryOp) and type(node.op) in UNARY_OPS:
            return UNARY_OPS[type(node.op)](_eval(node.operand))
        if isinstance(node, ast.BinOp) and type(node.op) in BIN_OPS:
            left, right = _eval(node.left), _eval(node.right)
            if isinstance(node.op, (ast.LShift, ast.RShift)) and abs(right) > 64:
                raise ValueError("Shift out of bounds")
            if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)) and right == 0:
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
        # Skip comments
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
        # Skip long bracket strings [[...]]
        if ch == "[" and i + 1 < n and code[i + 1] == "[":
            end = code.find("]]", i + 2)
            end = n if end == -1 else end + 2
            out.append(code[i:end])
            i = end
            continue
        # Decode quoted strings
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
    while prev != code:
        prev = code
        code = pattern.sub(_repl, code)
    return code


def basic_beautify(code: str) -> str:
    if code.count("\n") < 5 and len(code) > 200:
        code = re.sub(r";\s*", ";\n", code)
        code = re.sub(r"\b(end|else|elseif|then|do)\b", r"\1\n", code)
    lines = code.splitlines()
    formatted, indent = [], 0
    openers = re.compile(r"^\s*(function\b|local\s+function\b|if\b.*\bthen\b|for\b.*\bdo\b|while\b.*\bdo\b|repeat\b)")
    closers = re.compile(r"^\s*(end\b|until\b|else\b|elseif\b)")
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if closers.match(stripped):
            indent = max(0, indent - 1)
        formatted.append(("  " * indent) + stripped)
        if openers.match(stripped) and not re.search(r"\bend\b\s*$", stripped):
            indent += 1
        elif re.match(r"^\s*(else|elseif)\b", stripped):
            indent += 1
    return "\n".join(formatted)


def static_pipeline(code: str) -> str:
    code = decode_lua_escapes(code)
    code = re.sub(r"\b0[xX]([0-9a-fA-F]{1,8})\b", lambda m: str(int(m.group(1), 16)), code)
    code = fold_string_char(code)
    code = re.sub(r'"([^"\\]*)"\s*\.\.\s*"([^"\\]*)"', r'"\1\2"', code)
    return basic_beautify(code)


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
        f"-- [DETECTION REPORT]",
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
            sections.append("-- source is not possible generically; showing constant extraction + behavioral trace.\n")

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
        return "\n".join(sections)

    return "\n".join(sections)
