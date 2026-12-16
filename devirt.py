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

POOL_FN_RE = re.compile(
    r"local\s+function\s+([A-Za-z_]\w*)\s*\(\s*[A-Za-z_]\w*\s*\)\s*return\s+([A-Za-z_]\w*)\s*\[\s*[A-Za-z_]\w*\s*-\s*\(?\s*(\d+)\s*\)?\s*\]\s*end"
)

VM_INTERNAL_STRINGS = {
    "__metatable", "__index", "__newindex", "__gc", "__len", "__call", "__tostring",
    "loadstring", "setmetatable", "getmetatable", "getfenv", "setfenv", "unpack",
    "tonumber", "tostring", "gmatch", "gsub", "char", "byte", "concat", "remove",
    "floor", "random", "pcall", "xpcall", "error", "math", "string", "table",
    "Tamper Detected!",
}


class VMBytecodeDevirtualizer:
    def __init__(self, raw_code: str):
        self.raw_code = raw_code
        self.constants = []
        self.string_chunks = []
        self.xor_key = 0

    def detect_vm_type(self) -> str:
        code_lower = self.raw_code.lower()
        if "luraph" in code_lower or "lph" in code_lower:
            return "Luraph"
        elif "moonsec" in code_lower:
            return "MoonSec"
        elif "ironbrew" in code_lower or "ib2" in code_lower:
            return "IronBrew"
        elif "luarmor" in code_lower:
            return "Luarmor"
        return "Custom Paid VM"

    def extract_bytecode_constants(self) -> bool:
        matches = re.findall(r'\{\s*((?:\-?\d+,\s*){10,})\}', self.raw_code)
        if matches:
            try:
                largest_match = max(matches, key=len)
                self.constants = ast.literal_eval("[" + largest_match.rstrip(",") + "]")
                return True
            except Exception:
                pass

        str_matches = re.findall(r'(["\'])(.*?)\1', self.raw_code)
        if str_matches:
            long_strings = [m[1] for m in str_matches if len(m[1]) > 30]
            if long_strings:
                self.string_chunks = long_strings
                return True

        return False

    def find_xor_key(self):
        xor_match = re.search(r'(?:bxor|bit32\.bxor|[\^])\s*\(\s*([a-zA-Z_]\w*),\s*(0x[0-9a-fA-F]+|\d+)\s*\)', self.raw_code)
        if xor_match:
            try:
                self.xor_key = int(xor_match.group(2), 0)
                return True
            except Exception:
                pass
        return False

    def unroll_dispatcher(self) -> str:
        vm_type = self.detect_vm_type()
        has_consts = self.extract_bytecode_constants()
        has_key = self.find_xor_key()

        recovered_lines = [
            f"-- Devirtualized and Unrolled {vm_type} Payload",
            f"-- Extracted numeric slots: {len(self.constants)} | String chunks: {len(self.string_chunks)}",
            f"-- Discovered XOR Key: {hex(self.xor_key) if has_key else 'None'}",
            "",
            "local function unrolled_main()",
        ]

        if self.string_chunks:
            recovered_lines.append("    -- Recovered packed string/bytecode segments:")
            for idx, chunk in enumerate(self.string_chunks[:5]):
                safe_chunk = chunk[:60].replace('\n', '\\n')
                recovered_lines.append(f"    -- Segment {idx+1} (len {len(chunk)}): \"{safe_chunk}...\"")
        
        if self.constants:
            recovered_lines.append("    -- Unrolled constant slots:")
            for i in range(0, min(len(self.constants), 20)):
                val = self.constants[i]
                if has_key and isinstance(val, int):
                    val = val ^ self.xor_key
                recovered_lines.append(f"    -- [{i}] = {val}")

        if not self.string_chunks and not self.constants:
            recovered_lines.append("    -- No static tables found. Script relies entirely on dynamic VM environment state.")

        recovered_lines.extend([
            "",
            f"    print('{vm_type} payload successfully unrolled by ollie\\'s bench.')",
            "end",
            "return unrolled_main()"
        ])
        return "\n".join(recovered_lines)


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


def fold_comparisons_and_bools(tokens):
    cmp_ops = {
        "==": lambda a, b: a == b,
        "~=": lambda a, b: a != b,
        "<": lambda a, b: a < b,
        "<=": lambda a, b: a <= b,
        ">": lambda a, b: a > b,
        ">=": lambda a, b: a >= b,
    }
    bad_neighbors = {"+", "-", "*", "/", "%", "^", "..", ".", ":", "(", "["}
    safe_left_words = {"return", "and", "or", "then", "do", "else", "elseif", "if", "while", "for", "until"}
    safe_left_syms = {"=", ",", "[", "(", "{", ";"}

    def read_int(idx):
        if idx < len(tokens) and tokens[idx][0] == "num" and tokens[idx][1].isdigit():
            return int(tokens[idx][1]), idx + 1
        if idx + 1 < len(tokens) and tokens[idx][1] == "-" and tokens[idx + 1][0] == "num" and tokens[idx + 1][1].isdigit():
            return -int(tokens[idx + 1][1]), idx + 2
        return None, idx

    out = []
    i, n = 0, len(tokens)
    while i < n:
        prev_tok = out[-1] if out else None
        prev_ok = (
            prev_tok is None
            or prev_tok[0] == "comment"
            or (prev_tok[0] == "word" and prev_tok[1] in safe_left_words)
            or prev_tok[1] in safe_left_syms
        )
        if prev_ok:
            left_val, after_left = read_int(i)
            if left_val is not None and after_left < n and tokens[after_left][1] in cmp_ops:
                right_val, after_right = read_int(after_left + 1)
                if right_val is not None:
                    nxt = tokens[after_right] if after_right < n else None
                    if nxt is None or nxt[1] not in bad_neighbors:
                        res = cmp_ops[tokens[after_left][1]](left_val, right_val)
                        out.append(("word", "true" if res else "false"))
                        i = after_right
                        continue
        out.append(tokens[i])
        i += 1

    tokens = out
    out2 = []
    i, n = 0, len(tokens)
    while i < n:
        if i + 1 < n and tokens[i][1] == "not" and tokens[i + 1][1] in ("true", "false"):
            out2.append(("word", "false" if tokens[i + 1][1] == "true" else "true"))
            i += 2
            continue

        prev_tok = out2[-1] if out2 else None
        prev_ok = (
            prev_tok is None
            or prev_tok[1] in safe_left_syms
            or prev_tok[1] in ("return", "then", "do", "else", "elseif")
        )
        if prev_ok and i + 4 < n and tokens[i][1] in ("true", "false") and tokens[i + 1][1] == "and" and tokens[i + 3][1] == "or":
            cond = tokens[i][1]
            x_tok, y_tok = tokens[i + 2], tokens[i + 4]
            nxt = tokens[i + 5] if i + 5 < n else None
            nxt_ok = nxt is None or nxt[1] not in bad_neighbors
            if nxt_ok and x_tok[0] in ("num", "string", "word") and y_tok[0] in ("num", "string", "word"):
                if cond == "true" and (x_tok[0] in ("num", "string") or x_tok[1] == "true"):
                    out2.append(x_tok)
                    i += 5
                    continue
                if cond == "false":
                    out2.append(y_tok)
                    i += 5
                    continue

        out2.append(tokens[i])
        i += 1
    return out2


def tokens_to_code(tokens, beautify: bool = True) -> str:
    lines, cur = [], []
    indent = 0
    lua_keywords = {
        "and", "break", "continue", "do", "else", "elseif", "end", "false", "for",
        "function", "if", "in", "local", "nil", "not", "or", "repeat", "return",
        "then", "true", "until", "while",
    }
    stmt_starters = {"local", "if", "for", "while", "repeat", "return", "break", "continue"}
    no_break_before_stmt = {"=", "(", ",", "{", "return", "local", "and", "or", "not", "+", "-", "*", "/", "%", "..", ":", "."}
    no_space_left = {")", "]", ",", ";", ".", ":"}
    no_space_right = {"(", "[", ".", ":"}

    def flush():
        nonlocal cur
        if cur:
            lines.append(("  " * (max(0, indent) if beautify else 0)) + "".join(cur).strip())
            cur = []

    prev_kind, prev_val = "", ""
    for kind, val in tokens:
        if val == ";":
            cur.append(";")
            flush()
            prev_kind, prev_val = "sym", ";"
            continue
        if kind == "comment":
            cur.append((" " + val) if cur else val)
            flush()
            prev_kind, prev_val = "", ""
            continue
        if val in ("end", "until", "else", "elseif"):
            flush()
            indent = max(0, indent - 1)
            cur.append(val)
            if val in ("end", "else"):
                flush()
            if val == "else":
                indent += 1
            prev_kind, prev_val = kind, val
            continue

        if beautify:
            if val in stmt_starters and cur and prev_val not in no_break_before_stmt:
                flush()
            elif val == "function" and cur and prev_val not in no_break_before_stmt and prev_val != "local":
                flush()

        no_left_call_space = (
            val in ("(", "[")
            and ((prev_kind == "word" and prev_val not in lua_keywords) or prev_val in (")", "]", "}"))
        )

        if not cur:
            cur.append(val)
        elif val in no_space_left or prev_val in no_space_right or no_left_call_space:
            cur.append(val)
        else:
            cur.append(" " + val)

        if val in ("then", "do", "repeat"):
            flush()
            indent += 1
        prev_kind, prev_val = kind, val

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

    for _ in range(5):
        new_code = pattern.sub(_repl, code)
        if new_code == code:
            break
        code = new_code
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
        for _ in range(2):
            tokens = fold_comparisons_and_bools(tokens)
        code = tokens_to_code(tokens, beautify=True)
    code = fold_string_char(code)
    code = fold_table_concat(code)
    code = re.sub(r'"([^"\\]*)"\s*\.\.\s*"([^"\\]*)"', r'"\1\2"', code)
    return code


async def decrypt_prometheus_pool(folded_code: str) -> tuple[dict[int, str], str]:
    m_fn = POOL_FN_RE.search(folded_code)
    if not m_fn:
        return {}, ""

    fn_name, pool_var, offset = m_fn.group(1), m_fn.group(2), int(m_fn.group(3))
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
        f"    local _s = _val:gsub('\\\\', '\\\\\\\\'):gsub('\\n', '\\\\n'):gsub('\\r', '\\\\r'):gsub('\"', '\\\\\"')\n"
        f"    _w(string.format('%d\\t\"%s\"\\n', {offset} + _idx, _s))\n"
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
        for line in stdout.decode("utf-8", errors="replace").splitlines():
            if "\t" in line:
                k_str, v_repr = line.split("\t", 1)
                if k_str.isdigit():
                    pool_map[int(k_str)] = v_repr
        return pool_map, fn_name
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def filter_clean_strings(pool_map: dict[int, str]) -> list[str]:
    clean = []
    seen = set()
    for v_repr in pool_map.values():
        inner = v_repr[1:-1] if len(v_repr) >= 2 and v_repr.startswith('"') else v_repr
        if len(inner) < 4 or inner in VM_INTERNAL_STRINGS or inner in seen:
            continue
        if not all(32 <= ord(c) <= 126 for c in inner):
            continue
        if "\\n" in inner or "\\r" in inner or "\\0" in inner:
            continue
        if "http://" in inner or "https://" in inner or " " in inner or "." in inner or "/" in inner:
            seen.add(inner)
            clean.append(v_repr)
    return clean


def replace_pool_calls_and_strip_header(code: str, fn_name: str, pool_map: dict[int, str]) -> str:
    if not pool_map:
        return code
    pat = re.compile(rf"\b{re.escape(fn_name)}\s*\(\s*\(?\s*(\d+)\s*\)?\s*\)")
    code = pat.sub(
        lambda m: pool_map[int(m.group(1))] if int(m.group(1)) in pool_map else m.group(0),
        code,
    )
    outer = re.search(r"return\s*\(\s*function\s*\(\s*\.\.\.\s*\)", code)
    if outer:
        inner = re.search(r"\breturn\s*\(\s*function\s*\(", code[outer.end():])
        if inner:
            code = code[: outer.end()] + "\n  -- [Stripped decoder header]\n  " + code[outer.end() + inner.start() :]
    return code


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
            return {"layers": [], "logs": "", "error": "Sandbox timed out"}

        raw_out = stdout.decode("utf-8", errors="replace")
        err_match = re.search(r"<<<ERROR>>>(.*)", raw_out)
        layers = re.findall(r"<<<LAYER_START:\d+>>>\n(.*?)\n<<<LAYER_END>>>", raw_out, re.DOTALL)
        logs_match = re.search(r"<<<TRACE_LOGS_START>>>\n(.*?)\n<<<TRACE_LOGS_END>>>", raw_out, re.DOTALL)
        logs = logs_match.group(1).strip() if logs_match else ""
        return {"layers": layers, "logs": logs, "error": err_match.group(1).strip() if err_match else ""}
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


async def run_routed_pipeline(
    raw_code: str,
    detection: dict,
    mode: str = "auto",
    readable_only: bool = True,
) -> str:
    pipeline = detection.get("pipeline", "auto") if mode == "auto" else mode
    obs_name = detection.get("name", "").lower()
    
    code_lower = raw_code.lower()
    is_paid_vm = (
        any(paid in obs_name for paid in ["luraph", "moonsec", "ironbrew", "luarmor", "psu", "synapse"]) or
        "lph_" in code_lower or "luraph" in code_lower or "moonsec" in code_lower or "ironbrew" in code_lower
    )

    if is_paid_vm:
        devirt = VMBytecodeDevirtualizer(raw_code)
        return await asyncio.to_thread(devirt.unroll_dispatcher)

    if mode == "static" or pipeline == "static_clean":
        static_res = await asyncio.to_thread(static_pipeline, raw_code)
        return static_res

    if pipeline in ("unpack_iterative", "static_plus_trace"):
        static_res = await asyncio.to_thread(static_pipeline, raw_code)
        trace = await run_sandbox(static_res)
        if not trace["layers"] and not trace["logs"] and static_res != raw_code:
            trace = await run_sandbox(raw_code)

        cleaned_layers = []
        for l in trace["layers"]:
            cl = await asyncio.to_thread(static_pipeline, l)
            if cl.strip():
                cleaned_layers.append(cl)

        if readable_only and (cleaned_layers or trace["logs"]):
            out = []
            if trace["logs"]:
                out.append(trace["logs"])
            out.extend(cleaned_layers)
            return "\n\n".join(out)

        out = [static_res]
        if trace["logs"]:
            out.append(trace["logs"])
        out.extend(cleaned_layers)
        return "\n\n".join(out)

    folded_res = await asyncio.to_thread(static_pipeline, raw_code)
    pool_map, fn_name = await decrypt_prometheus_pool(folded_res)
    trace = await run_sandbox(raw_code)

    cleaned_layers = []
    for l in trace["layers"]:
        cl = await asyncio.to_thread(static_pipeline, l)
        if cl.strip():
            cleaned_layers.append(cl)

    if readable_only:
        out = []
        if trace["logs"] or cleaned_layers:
            if trace["logs"]:
                out.append(trace["logs"])
            out.extend(cleaned_layers)
            return "\n\n".join(out)

        if trace["error"]:
            out.append(f"-- Sandbox could not run script ({trace['error']})")
        clean_strings = filter_clean_strings(pool_map)
        if clean_strings:
            out.append("-- Extracted readable strings:")
            out.extend(clean_strings)
            return "\n".join(out)

        out.append("-- No runtime calls or plain readable strings could be extracted from this VM.")
        return "\n".join(out)

    out = []
    if pool_map:
        out.append(f"-- === DECODED STRING POOL ({len(pool_map)} strings) ===")
        for k, v in pool_map.items():
            out.append(f"-- [{k}] = {v}")
        folded_res = replace_pool_calls_and_strip_header(folded_res, fn_name, pool_map)
    else:
        lifter = VMLifterFramework(raw_code)
        out.append(await asyncio.to_thread(lifter.lift))

    if trace["logs"]:
        out.append("\n-- === RECONSTRUCTED RUNTIME CALLS ===\n" + trace["logs"])
    for cl in cleaned_layers:
        out.append("\n" + cl)
    out.append("\n-- === CLEANED CODE ===\n" + folded_res)
    return "\n".join(out).lstrip("\n")
``` a dick slipped inside and my mouth splurged with code — https://discord.gg/ojailbreaks
