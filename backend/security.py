"""Optional API Token / UI PIN middleware protecting mutating endpoints for LAN binding."""

from __future__ import annotations

import hmac

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from backend.config import settings

PROTECTED_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
PROTECTED_PREFIXES = (
    "/api/capture/",
    "/api/ml/",
    "/api/pcap/",
    "/api/replay/",
    "/api/suite/coloring-rules",
    "/api/suite/theme",
    "/api/suite/decryption-keys",
    "/api/suite/editcap",
    "/api/suite/mergecap",
    "/api/suite/reordercap",
    "/api/suite/text2pcap",
    "/api/suite/lua",
    "/api/suite/profiles",
    "/api/suite/uat",
    "/api/suite/filters",
)


class OptionalTokenAuthMiddleware(BaseHTTPMiddleware):
    """When API_TOKEN is configured in .env, require matching token on mutating admin/capture endpoints."""

    async def dispatch(self, request: Request, call_next):
        configured = (settings.api_token or "").strip()
        if not configured:
            return await call_next(request)

        if request.method in PROTECTED_METHODS and any(request.url.path.startswith(p) for p in PROTECTED_PREFIXES):
            provided = request.headers.get("X-API-Token", "").strip()
            if not provided:
                auth_header = request.headers.get("Authorization", "").strip()
                if auth_header.lower().startswith("bearer "):
                    provided = auth_header[7:].strip()
            if not provided or not hmac.compare_digest(provided, configured):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Valid X-API-Token or Bearer token required for this endpoint."},
                )

        return await call_next(request)
