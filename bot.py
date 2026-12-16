import os
from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
import uvicorn

from detector import detect_obfuscator
from deobf import run_routed_pipeline

MAX_BYTES = 512 * 1024
ALLOWED_MODES = {"auto", "static", "trace"}

app = FastAPI(title="Lua Deobfuscator & Analyzer")


class ScriptRequest(BaseModel):
    code: str
    mode: str = "auto"
    readable_only: bool = True


def validate_request(req: ScriptRequest) -> None:
    if not req.code.strip():
        raise HTTPException(status_code=400, detail="Input script is empty.")
    if len(req.code.encode("utf-8")) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="Script exceeds 512 KB limit.")
    if req.mode not in ALLOWED_MODES:
        raise HTTPException(status_code=400, detail="Invalid mode selected.")


@app.post("/api/detect")
async def api_detect(req: ScriptRequest):
    validate_request(req)
    detection = detect_obfuscator(req.code)
    return {"detection": detection}


@app.post("/api/deobfuscate")
async def api_deobfuscate(req: ScriptRequest):
    validate_request(req)
    detection = detect_obfuscator(req.code)
    output = await run_routed_pipeline(
        req.code,
        detection,
        mode=req.mode,
        readable_only=req.readable_only,
    )
    return {"detection": detection, "output": output}


@app.get("/health")
def health_get():
    return {"status": "ok"}


@app.head("/")
@app.head("/health")
def health_head():
    return Response(status_code=200)


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Lua / Luau Deobfuscator & Analyzer</title>
  <style>
    :root {
      --bg: #0d1117;
      --panel: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --accent: #2f81f7;
      --accent-hover: #388bfd;
      --warn: #d29922;
      --ok: #3fb950;
      --err: #f85149;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 20px;
    }
    .container { max-width: 1000px; margin: 0 auto; }
    h1 { font-size: 1.4rem; margin: 0 0 6px; }
    .subtitle { color: var(--muted); font-size: 0.9rem; margin-bottom: 18px; }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      margin-bottom: 16px;
    }
    .controls {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      margin-bottom: 12px;
    }
    select, input[type="file"], button {
      background: #0d1117;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px 12px;
      font-size: 0.9rem;
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      font-weight: 600;
      cursor: pointer;
    }
    button.primary:hover { background: var(--accent-hover); }
    button.primary:disabled { opacity: 0.6; cursor: not-allowed; }
    button.secondary { cursor: pointer; }
    button.secondary:hover { border-color: var(--muted); }
    label.toggle {
      font-size: 0.85rem;
      color: var(--muted);
      display: flex;
      align-items: center;
      gap: 6px;
      cursor: pointer;
    }
    textarea {
      width: 100%;
      min-height: 220px;
      background: #0d1117;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.85rem;
      resize: vertical;
    }
    .status-box {
      display: none;
      padding: 12px 14px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: #0d1117;
      margin-bottom: 14px;
      font-size: 0.9rem;
      line-height: 1.5;
    }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.8rem;
      font-weight: 600;
      margin-right: 6px;
      background: #1f2937;
      border: 1px solid var(--border);
    }
    .badge.vm { border-color: var(--warn); color: var(--warn); }
    .badge.clean { border-color: var(--ok); color: var(--ok); }
    .badge.err { border-color: var(--err); color: var(--err); }
    .output-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 10px;
      gap: 10px;
      flex-wrap: wrap;
    }
    .btn-group { display: flex; gap: 8px; }
  </style>
</head>
<body>
  <div class="container">
    <h1>Lua / Luau Deobfuscator & Analyzer</h1>
    <div class="subtitle">Detects the obfuscator first, then routes to static decoding, iterative unpacking, or sandboxed VM triage.</div>

    <div class="card">
      <div class="controls">
        <input type="file" id="fileInput" accept=".lua,.txt" />
        <select id="modeSelect">
          <option value="auto">Auto (Detect & Route)</option>
          <option value="static">Force Static Only</option>
          <option value="trace">Force Sandbox Trace</option>
        </select>
        <button class="primary" id="runBtn">Detect & Deobfuscate</button>
        <label class="toggle">
          <input type="checkbox" id="readableOnly" checked />
          Readable output only (hide VM internals & raw pools)
        </label>
      </div>
      <textarea id="inputCode" placeholder="Paste obfuscated Lua code here, or choose a .lua / .txt file above..."></textarea>
    </div>

    <div class="status-box" id="statusBox">
      <div id="statusBadgeRow"></div>
      <div id="statusDetail" style="color: var(--muted); margin-top: 4px;"></div>
    </div>

    <div class="card">
      <div class="output-header">
        <strong>Analysis Output</strong>
        <div class="btn-group">
          <button class="secondary" id="copyBtn" disabled>Copy</button>
          <button class="secondary" id="downloadBtn" disabled>Download .lua</button>
        </div>
      </div>
      <textarea id="outputCode" readonly placeholder="Clean deobfuscated output will appear here..."></textarea>
    </div>
  </div>

  <script>
    const fileInput = document.getElementById("fileInput");
    const modeSelect = document.getElementById("modeSelect");
    const readableOnly = document.getElementById("readableOnly");
    const runBtn = document.getElementById("runBtn");
    const inputCode = document.getElementById("inputCode");
    const outputCode = document.getElementById("outputCode");
    const statusBox = document.getElementById("statusBox");
    const statusBadgeRow = document.getElementById("statusBadgeRow");
    const statusDetail = document.getElementById("statusDetail");
    const copyBtn = document.getElementById("copyBtn");
    const downloadBtn = document.getElementById("downloadBtn");

    let currentFilename = "deobfuscated.lua";

    fileInput.addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      if (file.size > 512 * 1024) {
        alert("File exceeds 512 KB limit.");
        fileInput.value = "";
        return;
      }
      currentFilename = "deobf_" + file.name.replace(/[^a-zA-Z0-9._-]/g, "_");
      if (!currentFilename.endsWith(".lua")) currentFilename += ".lua";
      inputCode.value = await file.text();
    });

    function setStatus(badgeText, badgeClass, detailText) {
      statusBox.style.display = "block";
      statusBadgeRow.textContent = "";
      const span = document.createElement("span");
      span.className = "badge " + badgeClass;
      span.textContent = badgeText;
      statusBadgeRow.appendChild(span);
      statusDetail.textContent = detailText;
    }

    runBtn.addEventListener("click", async () => {
      const code = inputCode.value;
      const mode = modeSelect.value;
      const readable_only = readableOnly.checked;

      if (!code.trim()) {
        setStatus("Error", "err", "Paste Lua code or select a file first.");
        return;
      }

      runBtn.disabled = true;
      copyBtn.disabled = true;
      downloadBtn.disabled = true;
      outputCode.value = "";

      try {
        setStatus("Scanning...", "", "Identifying obfuscator signature...");
        const detRes = await fetch("/api/detect", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code, mode, readable_only }),
        });
        const detData = await detRes.json();
        if (!detRes.ok) throw new Error(detData.detail || "Detection failed.");

        const det = detData.detection;
        const route = mode === "auto" ? det.pipeline : mode;
        const cls = det.is_vm ? "vm" : "clean";
        const vmNote = det.is_vm
          ? " (Custom VM/flattened script: reconstructing runtime calls & unpacked layers)"
          : "";

        setStatus(
          "Detected: " + det.name,
          cls,
          "Routing to `" + route + "` pipeline..." + vmNote
        );

        const runRes = await fetch("/api/deobfuscate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code, mode, readable_only }),
        });
        const runData = await runRes.json();
        if (!runRes.ok) throw new Error(runData.detail || "Processing failed.");

        outputCode.value = runData.output;
        copyBtn.disabled = false;
        downloadBtn.disabled = false;
        setStatus(
          "Complete: " + det.name,
          cls,
          "Finished pipeline `" + route + "`." + vmNote
        );
      } catch (err) {
        setStatus("Failed", "err", err.message || "Unexpected error.");
      } finally {
        runBtn.disabled = false;
      }
    });

    copyBtn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(outputCode.value);
      copyBtn.textContent = "Copied!";
      setTimeout(() => (copyBtn.textContent = "Copy"), 1500);
    });

    downloadBtn.addEventListener("click", () => {
      const blob = new Blob([outputCode.value], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = currentFilename;
      a.click();
      URL.revokeObjectURL(url);
    });
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")
