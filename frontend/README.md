# Angular SOC AI Dashboard

This folder contains the Angular version of the SOC AI command center.

## Prerequisites

Recommended runtime:

- Node.js 20 LTS or newer
- npm

## Development mode

Start the FastAPI backend first:

```powershell
cd E:\SOC_AI
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Then start Angular:

```powershell
cd E:\SOC_AI\frontend
npm install
npm start
```

Open:

```text
http://127.0.0.1:4200
```

The Angular dev server proxies `/api` and `/health` to FastAPI on `127.0.0.1:8000`.

## Production build served by FastAPI

```powershell
cd E:\SOC_AI\frontend
npm run build
```

Then restart FastAPI and open:

```text
http://127.0.0.1:8000/dashboard
```

FastAPI serves the Angular build automatically when `frontend/dist/soc-ai-dashboard` exists.
Until then, it falls back to the legacy static dashboard in `app/frontend`.
