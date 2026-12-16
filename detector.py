import re


def detect_obfuscator(code: str) -> dict:
    snippet = code[:15000]
    reasons = []

    # 1. Known Commercial / VM Obfuscators
    if re.search(r"Luraph|LPH_|this file was protected using luraph", snippet, re.IGNORECASE):
        return {
            "id": "luraph",
            "name": "Luraph VM",
            "is_vm": True,
            "pipeline": "vm_triage",
            "reasons": ["Matched Luraph watermark/LPH prefix"],
        }

    if re.search(r"MoonSec|Protected by MoonSec|moonsec\.org", snippet, re.IGNORECASE):
        return {
            "id": "moonsec",
            "name": "MoonSec VM",
            "is_vm": True,
            "pipeline": "vm_triage",
            "reasons": ["Matched MoonSec signature"],
        }

    if re.search(r"IronBrew|AztupBrew|PSU_|boronide", snippet, re.IGNORECASE):
        return {
            "id": "ironbrew",
            "name": "IronBrew / PSU / AztupBrew VM",
            "is_vm": True,
            "pipeline": "vm_triage",
            "reasons": ["Matched IronBrew/PSU/AztupBrew signature"],
        }

    if re.search(r"Prometheus|\bVmify\b", snippet, re.IGNORECASE):
        is_vmify = bool(re.search(r"\bVmify\b", snippet, re.IGNORECASE))
        return {
            "id": "prometheus_vm" if is_vmify else "prometheus",
            "name": "Prometheus (Vmify)" if is_vmify else "Prometheus (AST/Mixed)",
            "is_vm": is_vmify,
            "pipeline": "vm_triage" if is_vmify else "static_plus_trace",
            "reasons": ["Matched Prometheus signature"],
        }

    # 2. Generic Custom VM Heuristic (heavy numeric dispatcher loop)
    state_branches = len(re.findall(r"\b(?:if|elseif)\s+[a-zA-Z0-9_]+\s*[=<>~]+\s*\d+\s+then\b", snippet))
    if state_branches >= 15 and re.search(r"\bwhile\b.*\bdo\b", snippet):
        return {
            "id": "custom_vm",
            "name": "Unknown Custom VM / Control-Flow Flattening",
            "is_vm": True,
            "pipeline": "vm_triage",
            "reasons": [f"Detected {state_branches} state-machine branches inside loop"],
        }

    # 3. Dynamic Packers (load / loadstring wrappers)
    if re.search(r"\b(?:loadstring|load)\s*\(", code):
        reasons.append("Found dynamic load/loadstring wrapper")
        return {
            "id": "packer",
            "name": "Dynamic Packer / Loadstring Wrapper",
            "is_vm": False,
            "pipeline": "unpack_iterative",
            "reasons": reasons,
        }

    # 4. Static Encodings (escapes, string.char, hex)
    if re.search(r"(\\[0-9]{2,3}){6,}|(\\x[0-9a-fA-F]{2}){6,}|string\.char\s*\(", code):
        reasons.append("Found byte escapes or string.char encoding")
        return {
            "id": "encoding",
            "name": "String / Byte Encoding",
            "is_vm": False,
            "pipeline": "static_clean",
            "reasons": reasons,
        }

    # 5. Minified / Plain Lua
    return {
        "id": "plain",
        "name": "Plain / Minified Lua",
        "is_vm": False,
        "pipeline": "static_clean",
        "reasons": ["No VM or packer signatures detected"],
    }
