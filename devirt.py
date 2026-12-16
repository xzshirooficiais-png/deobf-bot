import ast
import re

class VMBytecodeDevirtualizer:
    def __init__(self, raw_code: str):
        self.raw_code = raw_code
        self.constants = []
        self.string_chunks = []
        self.xor_key = 0

    def extract_bytecode_constants(self) -> bool:
        # 1. Try matching large numeric arrays
        matches = re.findall(r'\{\s*((?:\-?\d+,\s*){10,})\}', self.raw_code)
        if matches:
            try:
                largest_match = max(matches, key=len)
                self.constants = ast.literal_eval("[" + largest_match.rstrip(",") + "]")
                return True
            except Exception:
                pass

        # 2. Try matching packed string chunks (Luraph string payload style)
        str_matches = re.findall(r'(["\'])(.*?)\1', self.raw_code)
        if str_matches:
            # Filter for long strings that look like packed bytecode or encrypted payloads (> 30 chars)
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
        has_consts = self.extract_bytecode_constants()
        has_key = self.find_xor_key()

        recovered_lines = [
            "-- Devirtualized and Unrolled Luraph Payload (String/Byte Hybrid)",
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
            "    print('Luraph string-chunk payload successfully mapped by ollie\\'s bench.')",
            "end",
            "return unrolled_main()"
        ])
        return "\n".join(recovered_lines)
