import re

SIGNATURES = [
    ("Luraph v14/v15", [r"Luraph", r"LPH_", r"this file was protected using luraph"]),
    ("Prometheus (Vmify/Strong)", [r"Prometheus", r"\bVmify\b", r"local\s+[a-zA-Z0-9_]+\s*=\s*\{[^\}]{300,}\}"]),
    ("MoonSec", [r"MoonSec", r"Protected by MoonSec", r"moonsec\.org"]),
    ("IronBrew / AztupBrew", [r"IronBrew", r"AztupBrew", r"PSU_", r"boronide"]),
    ("Packed / Multi-Layer Loadstring", [r"loadstring\s*\(", r"load\s*\(", r"string\.char\s*\("]),
    ("Hex / Decimal Escapes", [r"(\\[0-9]{2,3}){10,}", r"(\\x[0-9a-fA-F]{2}){10,}"]),
]

def detect_obfuscator(code: str) -> dict:
    matches = []
    snippet = code[:10000]
    for name, patterns in SIGNATURES:
        for pat in patterns:
            if re.search(pat, snippet, re.IGNORECASE):
                matches.append(name)
                break

    has_vm = any(m in matches for m in ("Luraph v14/v15", "MoonSec", "IronBrew / AztupBrew", "Prometheus (Vmify/Strong)"))
    return {
        "detected": matches or ["Custom / Unrecognized Pattern"],
        "likely_vm": has_vm,
    }
