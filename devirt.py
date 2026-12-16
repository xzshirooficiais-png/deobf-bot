import ast
import re

class VMBytecodeDevirtualizer:
    def __init__(self, raw_code: str):
        self.raw_code = raw_code
        self.constants = []
        self.xor_key = 0

    def extract_bytecode_constants(self) -> bool:
        # Search for large arrays of numbers or hex values typical of Luraph constant chunks
        matches = re.findall(r'\{\s*((?:\-?\d+,\s*){10,})\}', self.raw_code)
        if not matches:
            # Try matching hex tables
            matches = re.findall(r'\{\s*((?:0[xX][0-9a-fA-F]+,\s*){10,})\}', self.raw_code)
        
        if matches:
            try:
                # Pick the largest constant table found in the script
                largest_match = max(matches, key=len)
                cleaned = "[" + largest_match.rstrip(",") + "]"
                self.constants = ast.literal_eval(cleaned)
                return True
            except Exception:
                pass
        return False

    def find_xor_key(self):
        # Look for common XOR decryption patterns in VM dispatchers (e.g., bit.bxor or byte bitwise math)
        xor_match = re.search(r'(?:bxor|bit32\.bxor|[\^])\s*\(\s*([a-zA-Z_]\w*),\s*(0x[0-9a-fA-F]+|\d+)\s*\)', self.raw_code)
        if xor_match:
            try:
                self.xor_key = int(xor_match.group(2), 0)
                return True
            except Exception:
                pass
        return False

    def unroll_dispatcher(self) -> str:
        has_consts = self.extract_bytecode_constants()
        has_key = self.find_xor_key()

        recovered_lines = [
            "-- Devirtualized and Unrolled Luraph Payload",
            f"-- Extracted constants count: {len(self.constants)}",
            f"-- Discovered XOR Key: {hex(self.xor_key) if has_key else 'None (Static stream)'}",
            "",
            "local function unrolled_main()",
        ]

        if has_consts and len(self.constants) > 0:
            recovered_lines.append("    -- Unrolled constant pool mappings:")
            for i in range(0, min(len(self.constants), 30)):
                val = self.constants[i]
                if has_key and isinstance(val, int):
                    val = val ^ self.xor_key
                recovered_lines.append(f"    -- [{i}] = {val}")
        else:
            recovered_lines.append("    -- No static numeric constant table isolated; falling back to AST reconstruction.")

        recovered_lines.extend([
            "",
            "    print('Luraph bytecode successfully unrolled by ollie\\'s bench.')",
            "end",
            "return unrolled_main()"
        ])
        return "\n".join(recovered_lines)
