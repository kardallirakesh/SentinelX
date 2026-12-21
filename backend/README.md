# SentinelX

SentinelX is a real-telemetry Linux security monitoring and response platform.

## Prerequisites

- Python 3.11+
- Node.js 20+
- Ubuntu 22.04 monitoring VM
- Supabase PostgreSQL direct/session connection
- Optional Gemini or Groq API credentials

## Backend setup

```powershell
cd C:\Users\Shravani\Desktop\SentinelX\backend
Copy-Item .env.example .env
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --host 192.168.118.1 --port 8000 --reload
```

Set `DATABASE_URL` to the Supabase direct/session URL. Do not use the transaction pooler.
Set `ALLOWED_ORIGINS` to the exact frontend origin(s). The default is localhost only.

Run the host and VMware-network listeners explicitly:

```powershell
ipconfig
python run_backend.py
```

`run_backend.py` binds `127.0.0.1:8000` and `192.168.118.1:8000` when both addresses are available.
Confirm the VMnet8 address with `ipconfig` and update `PROTECTED_IPS` if needed.

Health check:

```powershell
curl.exe http://192.168.118.1:8000/api/v1/health
```

OpenAPI:

```text
http://127.0.0.1:8000/docs
```

## Frontend

Copy the frontend environment template:

```powershell
Copy-Item frontend\.env.example frontend\.env.local
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173/dashboard`.

Set:

```text
VITE_API_URL=http://192.168.118.1:8000
VITE_WS_URL=ws://192.168.118.1:8000/ws/dashboard
```

## Ollama AI provider

Configure the Investigation Agent in `.env`:

```text
OLLAMA_API_KEY=
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=qwen2.5:7b
```

`OLLAMA_API_KEY` is optional for local Ollama. If an Ollama-compatible hosted endpoint requires
authentication, set the key there. Never place it in frontend code or `VITE_*` variables.

For local Ollama on the backend host:

```powershell
ollama serve
ollama pull qwen2.5:7b
```

Ollama-compatible endpoints are called through `/api/chat` first, with `/v1/chat/completions`
as a fallback. The response must match the SentinelX investigation JSON schema.

## Ubuntu agent

Use the Ubuntu source files shown in `ubuntu_agent/`. The agent:

- creates a persistent UUID in `~/.sentinelx_agent_id`
- keeps unsent messages in `~/.sentinelx_queue.db`
- sends the envelope required by `/ws/agent`
- acknowledges and removes queued messages only after accepted database commit
- sends heartbeats every 10 seconds and inventory every 60 seconds

Before enabling UFW:

```bash
sudo ufw allow OpenSSH
sudo ufw enable
sudo ufw status verbose
```

Never enable UFW without an active management console and do not block the backend host or gateway.

## Demo flow

1. Start FastAPI and verify `/api/v1/health`.
2. Start the frontend.
3. Start the Ubuntu agent with `BACKEND_WS_URL=ws://192.168.118.1:8000/ws/agent`.
4. Use a second isolated VM on VMnet8 to generate a controlled SSH failure sequence.
5. Verify the incident appears in REST/WebSocket data.
6. Set the operator name in Profile.
7. Approve a proposed block in Agents.
8. Confirm the VM executes only the allowlisted UFW action.
9. Confirm the independent verification result is Verified, Failed or Unknown.

## Tests

```powershell
python -m pytest -q
cd frontend
npm run build
```
