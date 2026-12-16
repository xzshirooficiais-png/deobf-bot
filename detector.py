import re


def detect_obfuscator(code: str) -> dict:
    head = code[:15000]
    scan = code[:150000]

    if re.search(r"wearedevs\.net/obfuscator", head, re.IGNORECASE):
        return {
            "id": "wearedevs",
            "name": "WeAreDevs Obfuscator (Prometheus)",
            "is_vm": True,
            "pipeline": "vm_triage",
            "reasons": ["Matched WeAreDevs/Prometheus header"],
        }

    if re.search(r"Luraph|LPH_|this file was protected using luraph", head, re.IGNORECASE):
        return {
            "id": "luraph",
            "name": "Luraph VM",
            "is_vm": True,
            "pipeline": "vm_triage",
            "reasons": ["Matched Luraph watermark/LPH prefix"],
        }

    if re.search(r"MoonSec|Protected by MoonSec|moonsec\.org", head, re.IGNORECASE):
        return {
            "id": "moonsec",
            "name": "MoonSec VM",
            "is_vm": True,
            "pipeline": "vm_triage",
            "reasons": ["Matched MoonSec signature"],
        }

    if re.search(r"IronBrew|AztupBrew|PSU_|boronide", head, re.IGNORECASE):
        return {
            "id": "ironbrew",
            "name": "IronBrew / PSU / AztupBrew VM",
            "is_vm": True,
            "pipeline": "vm_triage",
            "reasons": ["Matched IronBrew/PSU/AztupBrew signature"],
        }

    if re.search(r"Prometheus|\bVmify\b", head, re.IGNORECASE):
        is_vmify = bool(re.search(r"\bVmify\b", scan, re.IGNORECASE))
        return {
            "id": "prometheus_vm" if is_vmify else "prometheus",
            "name": "Prometheus (Vmify)" if is_vmify else "Prometheus (AST/Mixed)",
            "is_vm": is_vmify,
            "pipeline": "vm_triage" if is_vmify else "static_plus_trace",
            "reasons": ["Matched Prometheus signature"],
        }

    # Match state-machine branches regardless of whether constant is on left or right
    state_branches = len(re.findall(r"\b(?:if|elseif)\b[^\n]{1,60}(?:==|~=|<=|>=|<|>)[^\n]{1,60}\bthen\b", scan))
    if state_branches >= 15 and re.search(r"\bwhile\s+[A-Za-z_]\w*\s+do\b", scan):
        return {
            "id": "custom_vm",
            "name": "Custom VM / Control-Flow Flattening",
            "is_vm": True,
            "pipeline": "vm_triage",
            "reasons": [f"Detected {state_branches} state-machine branches inside while-loop"],
        }

    if re.search(r"\b(?:loadstring|load)\s*\(", code):
        return {
            "id": "packer",
            "name": "Dynamic Packer / Loadstring Wrapper",
            "is_vm": False,
            "pipeline": "unpack_iterative",
            "reasons": ["Found dynamic load/loadstring wrapper"],
        }

    if re.search(r"(\\[0-9]{2,3}){6,}|(\\x[0-9a-fA-F]{2}){6,}|string\.char\s*\(", code):
        return {
            "id": "encoding",
            "name": "String / Byte Encoding",
            "is_vm": False,
            "pipeline": "static_clean",
            "reasons": ["Found byte escapes or string.char encoding"],
        }

    return {
        "id": "plain",
        "name": "Plain / Minified Lua",
        "is_vm": False,
        "pipeline": "static_clean",
        "reasons": ["No VM or packer signatures detected"],
    }
