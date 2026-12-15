import ast
import asyncio
import operator
import os
import re
import tempfile
from lifter import VMLifterFramework

BIN_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
    ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor,
}

def decode_lua_escapes(code: str) -> str:
    out, i, n = [], 0, len(code)
    while i < n:
        ch = code[i]
        if ch == "-" and i + 1 < n and code[i + 1] == "-":
            end = code.find("\n", i)
            end = n if end == -1 else end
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
                if c == "\\" and i + 1 < n and code[i + 1].isdigit():
                    m = re.match(r"([0-9]{1,3})", code[i + 1 : i + 4])
                    if m:
                        val = int(m.group(1))
                        if 32 <= val <= 126 and chr(val) not in (quote, "\\"):
                            out.append(chr(val))
                            i += 1 + len(m.group(1))
                            continue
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
            try:
                val = int(arg.strip())
                if 0 <= val <= 255:
                    chars.append(chr(val))
                else:
                    return match.group(0)
            except ValueError:
                return match.group(0)
        joined = "".join(chars).replace("\\", "\\\\").replace('"', '\\"')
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
    for line in lines:
        stripped = line.strip()
        if not stripped: continue
        if stripped in ("end", "until", "else") or stripped.startswith("elseif"):
            indent = max(0, indent - 1)
        formatted.append(("  " * indent) + stripped)
        if stripped.startswith(("function", "if ")) and not stripped.endswith("end"):
            indent += 1
        elif stripped.startswith(("else", "elseif")):
            indent += 1
    return "\n".join(formatted)

def static_pipeline(code: str) -> str:
    code = decode_lua_escapes(code)
    code = fold_string_char(code)
    code = re.sub(r'"([^"\\]*)"\s*\.\.\s*"([^"\\]*)"', r'"\1\2"', code)
    return basic_beautify(code)

async def run_sandbox(code: str, timeout: float = 4.0) -> str:
    sandbox_path = os.path.join(os.path.dirname(__file__), "sandbox.lua")
    with tempfile.NamedTemporaryFile(mode="w", suffix=".lua", delete=False, encoding="utf-8") as tmp:
        tmp.write(code)
        tmp_path = tmp.name

    try:
        proc = await asyncio.create_subprocess_exec(
            "lua5.1", sandbox_path, tmp_path,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env={}
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return stdout.decode("utf-8", errors="replace").strip()
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return "-- [SANDBOX TIMEOUT]"
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

async def full_engine_pipeline(raw_code: str, mode: str = "auto") -> tuple[str, str, str]:
    static_res = await asyncio.to_thread(static_pipeline, raw_code)
    lifter = VMLifterFramework(raw_code)
    lift_res = await asyncio.to_thread(lifter.lift)
    
    trace_res = ""
    if mode in ("auto", "trace"):
        trace_res = await run_sandbox(static_res if mode == "auto" else raw_code)
    
    return static_res, lift_res, trace_res
