# Windows guide: run the demo, score a real local model, record the video

Step-by-step instructions for Windows 10 or 11. Every command is for
**PowerShell** (Windows Terminal opens it by default). Run them from the
`sentinelx` folder unless a step says otherwise.

- Part A gets the full stack running with a dashboard that can approve actions.
- Part B runs the scorecard with a real local language model through Ollama
  (`sentinelx --evaluate --planner ollama`) and adds the result to the docs.
- Part C records the video from [video-script.md](video-script.md).

Parts A and C are all you need for the video. Part B is independent; do it
first if you want the LLM row in the video.

## What to install once

| Tool | Why | Get it |
| --- | --- | --- |
| Git | clone the repository | https://git-scm.com/download/win |
| Docker Desktop | runs PostgreSQL, Qdrant, the API and the dashboard | https://docs.docker.com/desktop/setup/install/windows-install/ (accept the WSL 2 option) |
| uv | runs the Python CLI for the scorecard | `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 \| iex"` |
| Ollama (Part B) | runs the local model | https://ollama.com/download/windows |
| OBS Studio (Part C) | records the screen | https://obsproject.com/download |

Close and reopen Windows Terminal after installing, so new commands are found.
Start Docker Desktop and wait until it says the engine is running.

## Part A: run the stack

### 1. Get the code

```powershell
cd $HOME
git clone https://github.com/Enrique26805/sentinelx.git
cd sentinelx
```

Already cloned? Run `git pull` inside the folder instead.

### 2. Start everything

```powershell
docker compose up -d --build --wait
```

The first build downloads and builds a lot and can take 10 minutes or more;
later starts take seconds. `--wait` returns when every service is healthy.

If it fails, see [If the stack does not start](#if-the-stack-does-not-start).

### 3. Check it

```powershell
uv run --locked python scripts/smoke_test.py
```

(`python scripts/smoke_test.py` also works if you have Python installed.)
Every check should pass. Open http://localhost:3000; the sidebar badge should
say **Live backend**.

### 4. Give the dashboard an admin key

Approving or rejecting an action, and opening the audit log, need an admin API
key. The dashboard has none by default, so the Approve button would answer
"This action needs an admin API key".

Create a key inside the running backend:

```powershell
docker compose exec backend python -m sentinelx.backend create-key --name demo --role admin
```

It prints `Created admin key 1 for demo. Store it now; it is not shown again:`
followed by a key that starts with `sx_`. Save it in a file called `.env` in the
`sentinelx` folder (Git ignores this file, so the key is never committed):

```powershell
Set-Content -Path .env -Value "SENTINELX_API_KEY=sx_paste_your_key_here"
docker compose up -d frontend
```

Docker Compose reads `.env` by itself and passes the key to the dashboard's
server. The browser never sees it. Reload http://localhost:3000: under the badge the sidebar
says "Acting as demo (admin)", and **Audit log** opens.

### 5. Prepare data for the video

Start one investigation of `203.0.113.45` with the **File a case** box ticked
(Investigations > New investigation), so the Approvals page has pending
actions. The video script runs it again live; this one is the backup.

### Stopping and starting again

| Want to | Run |
| --- | --- |
| Stop, keep data | `docker compose down` |
| Start again | `docker compose up -d --wait` |
| Start completely fresh (deletes data and the key) | `docker compose down -v`, then steps 2 and 4 again |

### If the stack does not start

**`ports are not available: exposing port TCP 127.0.0.1:5432`**: Windows has
reserved that port, or another program (often a local PostgreSQL) is using it.
The backend reaches the database inside Docker's own network, so the stack
works without publishing the port. Turn it off with a local override file:

```powershell
Set-Content -Path docker-compose.override.yml -Value @"
services:
  postgres:
    ports: !reset []
"@
docker compose up -d --build --wait
```

Compose reads `docker-compose.override.yml` by itself, and Git ignores it. The
only thing you lose is connecting to the database from Windows itself, for
example with pgAdmin. Delete the file to publish the port again.

**`container sentinelx-backend-1 exited (255)`**: read the reason with
`docker compose logs backend`. If it says
`exec /usr/local/bin/backend-entrypoint: no such file or directory`, the startup
script was built with Windows (CRLF) line endings: Linux then looks for a
program called `/bin/sh` plus an invisible carriage return, which does not
exist. The image build now removes them, so update and rebuild:

```powershell
git pull
docker compose up -d --build --wait
```

## Part B: score a real local model with Ollama

The scorecard runs all eight lab scenarios with the engine, the agent with the
rule-based planner, and, with `--planner ollama`, the agent with a local
language model choosing the tools. Until now the LLM planner has only been
tested with scripted fake models, so this is the first real result.

### 1. Install Ollama and download a model

Run the installer from https://ollama.com/download/windows. Ollama then runs in
the background (a llama icon in the system tray) and listens on
http://localhost:11434. Download the default model SentinelX uses:

```powershell
ollama pull qwen2.5:3b
ollama list
```

`qwen2.5:3b` is about 2 GB and runs on a laptop without a graphics card. If you
have 16 GB of RAM or a GPU, also try the larger model, which usually picks
tools better:

```powershell
ollama pull qwen2.5:7b
```

Check that the model answers: `ollama run qwen2.5:3b "Say hello"` (type `/bye`
to leave).

> If you also started the Compose `llm` profile, stop it
> (`docker compose --profile llm stop ollama`): both use port 11434.

### 2. Prepare the Python side

```powershell
uv sync --locked
uv run --locked python -m sentinelx.synthetic.generate
```

The second command creates the synthetic lab in `data\`. The scorecard needs
it (the Docker stack keeps its own copy, which the CLI can't see).

### 3. Run the scorecard

```powershell
uv run --locked sentinelx --evaluate --planner ollama
```

For the larger model:

```powershell
$env:SENTINELX_OLLAMA_MODEL = "qwen2.5:7b"
uv run --locked sentinelx --evaluate --planner ollama
```

The engine and rule-based rows take seconds. The LLM row asks the model for
every tool choice in eight investigations, so on a CPU it can take 10 to 30
minutes or more. Leave it running. It prints three result tables and saves
them to `data\evaluation\scorecard.md` and `scorecard.json`.

If it ends with `httpx.ConnectError: All connection attempts failed`, Ollama
isn't running: start it from the Start menu and try again. If it says the model
was not found, run the `ollama pull` command for that model.

### 4. Put the result in the docs

1. Open `data\evaluation\scorecard.md`. Copy the summary row for
   `agent (qwen2.5:3b)` and its per-scenario table into `docs/evaluation.md`,
   replacing the paragraph that says the table was produced without Ollama.
   Write down the model, your computer (CPU or GPU, RAM) and the date.
2. In `docs/test-report.md` and `docs/portfolio.md`, remove or update the
   "tested with scripted fake models" limitation.
3. Write one honest sentence about what you see. A lower score is a result
   too: for example, "the 3B model chose fewer tools and missed T1048 on one
   scenario, but verdicts stayed correct because the rules decide them".
   That shows the design choice (model proposes, rules decide) working.

Or send the contents of `scorecard.md` to Claude in this project and ask for a
pull request with the update.

## Part C: record the video

### 1. Set up OBS Studio once

1. Open OBS. If the Auto-Configuration Wizard appears, choose **Optimize just
   for recording**, base resolution 1920x1080, 30 FPS.
2. In **Sources**, click **+** > **Display Capture** > OK, choose your main
   monitor.
3. **Settings > Output > Recording**: set **Recording Format** to **MPEG-4
   (.mp4)** (or "Fragmented MP4", which survives a crash) and note the
   **Recording Path**.
4. **Settings > Audio**: set **Mic/Auxiliary Audio** to your microphone. In the
   **Audio Mixer**, speak and check the mic bar moves into the yellow, not the
   red. Mute **Desktop Audio** so notification sounds aren't recorded.
5. Optional: **Settings > Hotkeys**, set Start Recording and Stop Recording
   (for example Ctrl+Shift+F9 / F10), so you don't have to show OBS.

Simpler alternative: Windows 11's Snipping Tool records too. Open it, switch to
the video camera icon, click **New**, drag over the screen, and check the
microphone button is on before **Start**. It has fewer options than OBS.

### 2. Prepare the screen

- Windows: turn on **Do not disturb** (click the clock, then the bell).
- Browser: a clean window or profile with no personal bookmarks, zoom 125%
  (Ctrl and +), http://localhost:3000 open, plus a tab with the repository's
  README.
- Windows Terminal: in the `sentinelx` folder, font size 16 or more
  (Ctrl and +), screen cleared (`cls`).
- Close chat apps and email.

### 3. Record

1. Do a full practice run with the script, recorder off.
2. Record a 10-second test, play it back, and check the sound and that text is
   readable.
3. Record the whole script. If you stumble, pause two seconds and repeat the
   sentence; cut it later.

### 4. Trim and publish

1. Trim the start, the end and mistakes in Clipchamp (preinstalled on
   Windows 11) or the Photos app: drag the clip in, split at the mistakes,
   delete them, export at 1080p.
2. Upload to YouTube as **Unlisted** (anyone with the link can watch; it
   doesn't show up in search), or as Public if you prefer. Add a short
   description and a link to the repository.
3. Add the link near the top of `README.md`, for example
   `**Demo video:** [5-minute walkthrough](https://youtu.be/...)`, and in
   `docs/portfolio.md`. Put it on your resume or LinkedIn next to the project.
