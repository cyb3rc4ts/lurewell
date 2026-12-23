"""Application factory and ``lurewell-web`` entry point."""

from collections.abc import Awaitable, Callable
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from ..db.database import make_sessions
from ..detection.rules import load_rules
from . import api, dashboard
from .auth import LoginThrottle, NotAuthenticated
from .config import WebSettings

MAX_BODY = 65_536
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def create_app(settings: WebSettings) -> FastAPI:
    app = FastAPI(title="Lurewell API", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.sessions = make_sessions(settings.database_url.get_secret_value())
    app.state.rules = load_rules(settings.rules_file)
    app.state.throttle = LoginThrottle()

    @app.middleware("http")
    async def harden(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        length = request.headers.get("content-length", "")
        too_big = length.isdigit() and int(length) > MAX_BODY
        if too_big or "transfer-encoding" in request.headers:
            response: Response = JSONResponse({"detail": "Request body refused"}, 413)
        elif "%00" in request.url.query:
            response = JSONResponse({"detail": "Invalid query"}, 400)
        else:
            response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    @app.exception_handler(NotAuthenticated)
    async def not_authenticated(request: Request, _: NotAuthenticated) -> Response:
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": "Not authenticated"}, 401)
        return RedirectResponse("/login", 303)

    hosts = [h.strip() for h in settings.web_allowed_hosts.split(",") if h.strip()]
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)
    app.include_router(api.router)
    app.include_router(dashboard.router)
    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
    return app


def main() -> None:
    settings = WebSettings()
    uvicorn.run(
        create_app(settings),
        host=settings.web_host,
        port=settings.web_port,
        server_header=False,
        proxy_headers=False,
        access_log=False,
    )
