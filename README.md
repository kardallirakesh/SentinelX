# SentinelX

SentinelX is a real-telemetry Linux security monitoring, incident investigation, approval-gated response, and independent verification platform.

## Architecture

- `frontend/`: React/TypeScript/Vite operations console.
- `backend/`: FastAPI API, PostgreSQL persistence, detection, Gemini/Groq investigation, response policy, and WebSockets.
- `ubuntu_agent/`: Least-privilege Ubuntu collector and future allowlisted executor.
- FastAPI is the only backend integration path for React and the Ubuntu agent.

## Prerequisites

- Windows PowerShell
- Python 3.11+
- Node.js 20+
- Ubuntu 22.04 monitoring VM
- A Supabase project
- A Gemini API key for AI investigation

## Backend setup

```powershell
cd C:\Users\Shravani\Desktop\SentinelX\backend
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python run_backend.py
```

Configure `backend/.env`:

```text
DATABASE_URL=postgresql+asyncpg://postgres:<url-encoded-password>@db.qitrwssjeesqysyqgvwo.supabase.co:5432/postgres
GEMINI_API_KEY=<your-backend-only-key>
GEMINI_MODEL=gemini-2.5-flash
ALLOWED_ORIGINS=http://127.0.0.1:5173,http://localhost:5173,http://192.168.118.1:5173
```

Use the Supabase direct PostgreSQL connection, not the transaction pooler. URL-encode special characters in the database password.

Apply migrations:

```powershell
cd C:\Users\Shravani\Desktop\SentinelX\backend
python -m alembic upgrade head
```

Health checks:

```powershell
curl.exe http://127.0.0.1:8000/api/v1/health
curl.exe -X POST http://127.0.0.1:8000/api/v1/ai/test
```

OpenAPI:

```text
http://127.0.0.1:8000/docs
```

## Frontend setup

```powershell
cd C:\Users\Shravani\Desktop\SentinelX\frontend
npm install
npm run dev -- --host 127.0.0.1
```

Use `frontend/.env.local`:

```text
VITE_API_URL=http://192.168.118.1:8000
VITE_WS_URL=ws://192.168.118.1:8000/ws/dashboard
```

Open `http://127.0.0.1:5173/dashboard`.

Do not place the Gemini key, Supabase service key, database URL or database password in frontend variables.

## Supabase CLI setup

Install the CLI:

```powershell
winget install Supabase.CLI
```

Then authenticate and link this project:

```powershell
supabase login
cd C:\Users\Shravani\Desktop\SentinelX
supabase init
supabase link --project-ref qitrwssjeesqysyqgvwo
```

The publishable key is not a database password or service key. It can be used only by explicitly approved client-side Supabase features.

## Ubuntu agent setup

Copy `ubuntu_agent/agent.py` to the Ubuntu project and run it as a non-root account with the required log-group access:

```bash
cd ~/sentinelx-agent
source .venv/bin/activate
python -m pip install psutil websockets
BACKEND_WS_URL=ws://192.168.118.1:8000/ws/agent python3 -u agent.py
```

The agent must send `hello` and heartbeat messages before a server is considered online.

## Safety and verification

- Defensive actions are restricted to predefined allowlisted operations.
- Arbitrary AI-generated shell commands are prohibited.
- Human approval is required before dispatch.
- Protected addresses and the backend host must be excluded from blocks.
- A successful command exit code is not proof of containment.
- Verification must inspect live UFW/nftables state and report Verified, Failed or Unknown.

## Tests

```powershell
cd C:\Users\Shravani\Desktop\SentinelX\backend
python -m pytest -q

cd C:\Users\Shravani\Desktop\SentinelX\frontend
npm run build
npm run lint
```
