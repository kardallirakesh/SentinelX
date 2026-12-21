# SentinelX

- Frontend: [frontend/](frontend/)
- Backend: [backend/](backend/)
- Ubuntu agent: [ubuntu_agent/](ubuntu_agent/)

## Start the backend

From Windows PowerShell:

```powershell
cd C:\Users\Shravani\Desktop\SentinelX\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python -m uvicorn app.main:app --host 192.168.118.1 --port 8000 --reload
```

Health check:

```powershell
curl.exe http://192.168.118.1:8000/api/v1/health
```

## Start the frontend

```powershell
cd C:\Users\Shravani\Desktop\SentinelX\frontend
npm install
npm run dev -- --host 127.0.0.1
```

Open `http://127.0.0.1:5173/dashboard`.

Frontend configuration:

```text
VITE_API_URL=http://192.168.118.1:8000
VITE_WS_URL=ws://192.168.118.1:8000/ws/dashboard
```

## Start the Ubuntu agent

Copy [ubuntu_agent/agent.py](ubuntu_agent/agent.py) into the Ubuntu project at `~/sentinelx-agent/agent.py`, then run:

```bash
cd ~/sentinelx-agent
source .venv/bin/activate
python -m pip install psutil websockets
BACKEND_WS_URL=ws://192.168.118.1:8000/ws/agent python3 -u agent.py
```

Keep the agent running. Its `hello` and heartbeat messages must reach the backend before the selected server becomes Online.
