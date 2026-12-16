import os
import asyncio
import io
import discord
from discord import app_commands
from fastapi import FastAPI
import uvicorn
from contextlib import asynccontextmanager

from detector import detect_obfuscator
from deobf import full_engine_pipeline

# Discord Bot Setup
class Bot(discord.Client):
    def __init__(self):
        super().__init__(intents=discord.Intents.default())
        self.tree = app_commands.CommandTree(self)
    async def setup_hook(self):
        await self.tree.sync()

client = Bot()

@client.tree.command(name="deobfuscate", description="Comprehensive multi-pass analysis, extraction, and tracing.")
@app_commands.describe(file="Upload .lua or .txt file", mode="Pipeline analysis mode")
@app_commands.choices(mode=[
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

# FastAPI Lifespan: Binds port instantly, runs Discord bot safely in background
@asynccontextmanager
async def lifespan(app: FastAPI):
    token = os.environ.get("DISCORD_TOKEN")
    if not token:
        raise RuntimeError("DISCORD_TOKEN environment variable is missing.")
    
    # Start Discord bot as an async background task
    bot_task = asyncio.create_task(client.start(token))
    yield
    # Cleanup on shutdown
    await client.close()
    bot_task.cancel()

app = FastAPI(lifespan=lifespan)

@app.get("/")
@app.get("/health")
def health():
    return {"status": "ok"}

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    uvicorn.run("bot:app", host="0.0.0.0", port=port, log_level="warning")
