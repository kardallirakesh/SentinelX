# SentinelX Docker deployment

SentinelX runs entirely in Linux Docker containers. Docker and Docker Compose are the only required host application runtimes; Python and Node.js do not need to be installed on the host.

## Prerequisites

### Windows 10/11 or macOS

Install Docker Desktop and enable Docker Compose v2. Docker Desktop provides the required Linux container runtime.

Open a PowerShell terminal in the SentinelX repository and verify:

```powershell
docker --version
docker compose version
```

### Ubuntu, Debian and other Linux distributions

Install Docker Engine and the Docker Compose plugin using your distribution's supported Docker installation method. Ensure the current user can run Docker, or use `sudo` with Docker Compose commands.

Verify:

```bash
docker --version
docker compose version
```

## Configure environment variables

Copy the example configuration:

PowerShell:

```powershell
Copy-Item .env.example .env
```

Linux/macOS:

```bash
cp .env.example .env
```

The default configuration uses a local SQLite volume for development. To use the existing Supabase database, set `DATABASE_URL` to a URL-encoded asyncpg connection URL:

```text
DATABASE_URL=postgresql+asyncpg://postgres:<encoded-password>@db.<project-ref>.supabase.co:5432/postgres
```

Keep credentials in `.env`. Never commit `.env` or add Supabase service credentials to `VITE_*` variables.

For Groq:

```text
GROQ_API_KEY=<key>
GROQ_MODEL=openai/gpt-oss-20b
GROQ_TIMEOUT_SECONDS=45
```

Gemini is not used. Ollama is not used.

## Start and stop

Start:

```bash
docker compose up --build -d
```

Open:

- Frontend: `http://127.0.0.1:5173`
- Backend health: `http://127.0.0.1:8000/api/v1/health`
- OpenAPI: `http://127.0.0.1:8000/docs`

Override host ports by setting `FRONTEND_PORT` or `BACKEND_PORT` in `.env`.

Stop:

```bash
docker compose down
```

Stop and remove named volumes:

```bash
docker compose down -v
```

This permanently deletes the local SQLite data volume.

## Build and operations

Rebuild after source changes:

```bash
docker compose up --build -d
```

Check services:

```bash
docker compose ps
```

Follow logs:

```bash
docker compose logs -f
```

Service logs:

```bash
docker compose logs -f backend
docker compose logs -f frontend
```

Restart a service:

```bash
docker compose restart backend
```

Open a shell without using host Python or Node.js:

```bash
docker compose exec backend sh
docker compose exec frontend sh
```

## Ubuntu monitoring agent

The agent must run on the monitored Ubuntu VM, not inside SentinelX containers, so it can inspect the real VM logs and firewall state.

From the Ubuntu VM:

```bash
cd ~/sentinelx-agent
python3 -m venv .venv
source .venv/bin/activate
python -m pip install psutil websockets
export BACKEND_WS_URL="ws://<docker-host-ip>:8000/ws/agent"
python3 -u agent.py
```

`<docker-host-ip>` must be the address used by the Ubuntu VM to reach the Docker host. Do not use `localhost` when the agent is in another VM or host.

### VMware NAT

Use the Docker host's VMware NAT-reachable IPv4 address. If the Docker host is Windows or Linux on the NAT network, enable firewall access to port 8000 and test from the Ubuntu VM:

```bash
curl http://<docker-host-ip>:8000/api/v1/health
```

Use `ws://<docker-host-ip>:8000/ws/agent` for the agent WebSocket.

### VMware bridged networking

Use the Docker host's bridged LAN IPv4 address. Both machines must be able to route between the same network segment.

### VMware host-only or internal networking

Use the Docker host address on that network adapter and ensure Docker exposes backend port 8000 to the host interface. The Compose file intentionally binds the backend to loopback plus container publishing, so Docker Desktop/Engine publishes it for host access while the container remains on private networking.

On Linux, if the Docker host is remote and not loopback, ensure the host firewall permits TCP 8000 and clients connect to the host's reachable address.

The agent requires `hello` and heartbeat messages before the backend considers it online. The existing agent reconnection behavior reconnects with exponential backoff.

## Troubleshooting

### Compose configuration validation

```bash
docker compose config
```

### Images and containers

```bash
docker compose build --no-cache
docker compose up --build -d
docker compose ps
```

### Backend health

```bash
curl http://127.0.0.1:8000/api/v1/health
```

PowerShell:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health
```

### Frontend returns an unexpected API error

Check backend logs and verify the frontend is loading through `http://127.0.0.1:5173`. The default Docker build uses same-origin `/api/v1` and `/ws/dashboard`; Nginx proxies these to the backend container.

To override browser URLs explicitly, set `VITE_API_URL` and `VITE_WS_URL` in `.env` before rebuilding:

```text
VITE_API_URL=http://<host-address>:8000
VITE_WS_URL=ws://<host-address>:8000/ws/dashboard
```

Then run `docker compose up --build -d`.

### Supabase connection failure

- URL-encode special characters in the PostgreSQL password.
- Use the direct PostgreSQL connection, not a transaction pooler.
- Verify database DNS and outbound network access from Docker.
- Check `docker compose logs backend` for startup and SQLAlchemy errors.

### AI provider connection failure

- Check that `GROQ_API_KEY` is configured in `.env`.
- The Groq model is `openai/gpt-oss-20b` by default.
- Check `docker compose logs backend` for provider-specific errors.
- Gemini and Ollama are not used by this deployment.
