import asyncio
import io
import os
import traceback
from contextlib import asynccontextmanager

import discord
from discord import app_commands
from fastapi import FastAPI, Response
import uvicorn

from detector import detect_obfuscator
from deobf import run_routed_pipeline


class Bot(discord.Client):
    def __init__(self):
        super().__init__(intents=discord.Intents.default())
        self.tree = app_commands.CommandTree(self)

    async def setup_hook(self):
        await self.tree.sync()


client = Bot()


@client.tree.command(name="deobfuscate", description="Detect obfuscator first, then route to the matching pipeline.")
@app_commands.describe(file="Upload .lua or .txt file", mode="Auto-route by detection, or force a specific mode")
@app_commands.choices(mode=[
    app_commands.Choice(name="Auto (Detect & Route)", value="auto"),
    app_commands.Choice(name="Force Static Only", value="static"),
    app_commands.Choice(name="Force Sandbox Trace", value="trace"),
])
@app_commands.checks.cooldown(1, 5.0, key=lambda i: i.user.id)
async def deobfuscate(interaction: discord.Interaction, file: discord.Attachment, mode: str = "auto"):
    if file.size > 512 * 1024:
        await interaction.response.send_message("File too large (>512KB).", ephemeral=True)
        return

    await interaction.response.defer(thinking=True)
    raw_text = (await file.read()).decode("utf-8", errors="replace")

    # Step 1: Detect first and announce in Discord
    detection = detect_obfuscator(raw_text)
    route_label = detection["pipeline"] if mode == "auto" else mode
    status_note = (
        f"🔍 **Detected:** `{detection['name']}`\n"
        f"⚙️ **Routing to:** `{route_label}`..."
    )
    if detection["is_vm"]:
        status_note += "\n⚠️ *Custom VM detected — running constant extraction & behavioral triage (full source recovery not supported for custom VMs).*"

    await interaction.edit_original_response(content=status_note)

    # Step 2: Execute routed deobfuscation pipeline
    output = await run_routed_pipeline(raw_text, detection, mode=mode)
    out_file = discord.File(io.BytesIO(output.encode("utf-8")), filename=f"deobf_{file.filename}.lua")

    # Step 3: Send finished output
    await interaction.followup.send(
        content=f"✅ **Finished `{detection['name']}`** (pipeline: `{route_label}`)",
        file=out_file,
    )


@deobfuscate.error
async def err_handler(interaction: discord.Interaction, error: app_commands.AppCommandError):
    if isinstance(error, app_commands.CommandOnCooldown):
        await interaction.response.send_message(f"Cooldown active ({error.retry_after:.1f}s).", ephemeral=True)
    else:
        msg = f"Error: `{str(error)[:200]}`"
        if interaction.response.is_done():
            await interaction.followup.send(msg)
        else:
            await interaction.response.send_message(msg, ephemeral=True)


@client.event
async def on_ready():
    print(f"Bot logged in as {client.user}", flush=True)


async def start_bot(token: str):
    try:
        await client.start(token)
    except Exception:
        print("Discord bot crashed on startup:", flush=True)
        traceback.print_exc()


@asynccontextmanager
async def lifespan(app: FastAPI):
    token = os.environ.get("DISCORD_TOKEN")
    if not token:
        raise RuntimeError("DISCORD_TOKEN environment variable is missing.")

    bot_task = asyncio.create_task(start_bot(token))
    yield
    await client.close()
    bot_task.cancel()


app = FastAPI(lifespan=lifespan)


@app.get("/")
@app.get("/health")
def health_get():
    return {"status": "ok"}


@app.head("/")
@app.head("/health")
def health_head():
    return Response(status_code=200)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")
