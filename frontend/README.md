# SentinelX Frontend

React and TypeScript security operations console for SentinelX.

## Requirements

- Node.js 20 or newer
- A running FastAPI backend
- Optional Supabase project for authentication

## Configure

Copy `.env.example` to `.env.local` and set the public environment variables:

```text
VITE_API_BASE_URL=http://localhost:8000
VITE_SUPABASE_URL=https://your-project.supabase.co
VITE_SUPABASE_ANON_KEY=your-public-anon-key
VITE_DASHBOARD_WS_URL=ws://localhost:8000/ws/dashboard
```

Do not place Supabase service keys or Gemini/Groq credentials in the frontend.

## Run

```powershell
npm install
npm run dev
```

Open `http://localhost:5173`.

## Build

```powershell
npm run build
npm run lint
```

## Routes

- `/login`
- `/dashboard`
- `/agents`
- `/servers`
- `/servers/:id`
- `/profile`

The frontend uses real FastAPI endpoints under `/api/v1` and does not invent metrics, incidents, servers, agent output, approvals, execution results, or verification records. If configuration or backend data is unavailable, the UI renders loading, offline, error, empty, or “Not available yet” states.
