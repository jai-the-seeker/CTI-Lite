"""FastAPI application: REST API, small UI and the MCP server in one process."""

from __future__ import annotations

import contextlib
import logging

from fastapi import FastAPI
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import RedirectResponse

from . import __version__
from .api import admin, routes
from .config import get_settings
from .mcp_server import build_mcp_app, mcp
from .ui import router as ui_router


def create_app() -> FastAPI:
    settings = get_settings()
    logging.basicConfig(level=settings.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    mcp_app = build_mcp_app()

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        async with mcp.session_manager.run():
            yield

    app = FastAPI(title="CTI Lite", version=__version__, lifespan=lifespan,
                  description="Threat intelligence hub for LogManthan. Every /v1 call needs `Authorization: Bearer <key>`.")
    app.add_middleware(GZipMiddleware, minimum_size=2048)
    app.include_router(routes.router, tags=["LogManthan"])
    app.include_router(admin.router, tags=["admin"])
    app.include_router(ui_router)

    @app.get("/", include_in_schema=False)
    def root():
        return RedirectResponse("/ui/")

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok"}

    # Mounted last so /v1, /ui and /docs win; the MCP app answers /mcp.
    app.mount("/", mcp_app)
    return app


app = create_app()
