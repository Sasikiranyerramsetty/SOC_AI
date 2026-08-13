"""FastAPI entrypoint for Autonomous SOC AI."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.api import alerts, analytics, investigation, knowledge_base, realtime, webhook
from app.config.database import database_manager
from app.config.settings import get_settings

settings = get_settings()
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    database_manager.close()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Evidence-backed Splunk alert investigation service",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_url, "http://127.0.0.1:4200", "http://localhost:4200"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(webhook.router)
app.include_router(alerts.router)
app.include_router(investigation.router)
app.include_router(analytics.router)
app.include_router(knowledge_base.router)
app.include_router(realtime.router)


@app.get("/")
def root() -> dict[str, Any]:
    return {
        "name": settings.app_name,
        "version": settings.app_version,
        "status": "running",
        "dashboard": "/dashboard/",
        "docs": "/docs",
    }


@app.post("/")
async def root_webhook_alias(request: Request, background_tasks: BackgroundTasks) -> dict[str, Any]:
    return await webhook.handle_splunk_webhook(request, background_tasks)


@app.get("/health")
def health() -> dict[str, Any]:
    try:
        database_manager.ping()
        database_status = "connected"
    except Exception:
        database_status = "unavailable"
    return {"status": "ok", "database": database_status, "version": settings.app_version}


browser_build = Path(__file__).resolve().parents[1] / "frontend" / "dist" / "soc-ai-dashboard" / "browser"
if browser_build.is_dir():
    @app.get("/dashboard", include_in_schema=False)
    def dashboard_redirect() -> RedirectResponse:
        return RedirectResponse(url="/dashboard/")

    app.mount("/dashboard", StaticFiles(directory=browser_build, html=True), name="dashboard")
