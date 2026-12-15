import asyncio
import io
import os
import threading
import discord
from discord import app_commands
from fastapi import FastAPI
import uvicorn

from detector import detect_obfuscator
from deobf import full_engine_pipeline

app = FastAPI()

@app.get("/")
@app.get("/health")
def health():
    return {"status": "ok"}

def run_web():
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 10000)), log_level="warning")

class Bot(discord.Client):
    def __init__(self):
        super().__init__(intents=discord.Intents.default())
        self.tree = app_commands.CommandTree(self)
    async def setup_hook(self):
        await self.tree.sync()

client = Bot()

@client.tree.command(name="deobfuscate", description="Comprehensive multi-pass analysis, extraction, and tracing.")
@app.describe(file="Upload .lua or .txt file", mode="Pipeline analysis mode")
@app.choices(mode=[
    app_commands.Choice(name="Auto (Static + Lifter + Sandbox)", value="auto"),
    app_commands.Choice(name="Static & Lifter Only", value="static"),
    app_commands.Choice(name="Sandbox Trace Only", value="trace"),
])
@app_commands.checks.cooldown(1, 5.0, key=lambda i: i.user.id)
async def deobfuscate(interaction: discord.Interaction, file: discord.Attachment, mode: str = "auto"):
    if file.size > 512 * 1024:
        await interaction.response.send_message("File too large (>512KB).", ephemeral=True)
        return

    await interaction.response.defer(thinking=True)
    raw_text = (await file.read()).decode("utf-8", errors="replace")

    info = detect_obfuscator(raw_text)
    static_out, lift_out, trace_out = await full_engine_pipeline(raw_text, mode=mode)

    header = f"-- [ANALYSIS REPORT]\n-- Detected: {', '.join(info['detected'])}\n-- Mode: {mode}\n\n"
    sections = [header]
    if mode != "trace":
        sections.append("-- === STATIC PASS & FORMATTER ===\n" + static_out)
        sections.append("\n" + lift_out)
    if trace_out:
        sections.append("\n-- === SANDBOX & LAYER TRACE ===\n" + trace_out)

    output = "".join(sections)
    out_file = discord.File(io.BytesIO(output.encode("utf-8")), filename=f"analyzed_{file.filename}")
    
    summary = f"**Detected:** {', '.join(info['detected'])}\n**Mode:** `{mode}`"
    await interaction.followup.send(summary, file=out_file)

@deobfuscate.error
async def err_handler(interaction: discord.Interaction, error: app_commands.AppCommandError):
    if isinstance(error, app_commands.CommandOnCooldown):
        await interaction.response.send_message(f"Cooldown active ({error.retry_after:.1f}s).", ephemeral=True)
    else:
        msg = f"Error: `{str(error)[:200]}`"
        if interaction.response.is_done(): await interaction.followup.send(msg)
        else: await interaction.response.send_message(msg, ephemeral=True)

@client.event
async def on_ready():
    print(f"Bot logged in as {client.user}")

if __name__ == "__main__":
    token = os.environ.get("DISCORD_TOKEN")
    if not token: raise RuntimeError("DISCORD_TOKEN is missing.")
    threading.Thread(target=run_web, daemon=True).start()
    client.run(token)
```a dick slipped inside and my mouth splurged with code — https://discord.gg/ojailbreaks
