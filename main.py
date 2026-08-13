"""Convenience launcher for the FastAPI application."""

import uvicorn

from app.config.settings import get_settings
from app.main import app

__all__ = ["app"]


if __name__ == "__main__":
    settings = get_settings()
    uvicorn.run("app.main:app", host=settings.host, port=settings.port, reload=settings.debug)
