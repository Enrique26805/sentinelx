"""Refuse browser requests that come from other websites.

When API keys are optional, being able to reach the API is enough to use it,
and every web page open in your browser can reach http://localhost:8000. Two
checks keep other websites out:

  Host check    A page can point its own name (evil.example) at 127.0.0.1, so
                that the browser treats SentinelX as part of that website. This
                is called DNS rebinding. The Host header still carries the
                website's name, so the API only answers to names it knows.
                Starlette's TrustedHostMiddleware does this; see app.py.

  Origin check  A page can also send a request to the real address. It cannot
                read the answer, but the change would still happen (cross-site
                request forgery). Browsers put the page's address in the Origin
                header, so changes from unknown origins are refused.

Programs such as curl, scripts and the dashboard's server send no Origin
header; they are not web pages, so they are not affected.
"""

from urllib.parse import urlsplit

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

# These methods only read, so they are safe to answer (CORS stops other
# websites from seeing the response).
READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class OriginCheckMiddleware:
    def __init__(self, app: ASGIApp, allowed_origins: tuple[str, ...]) -> None:
        self.app = app
        self.allowed_origins = frozenset(allowed_origins)

    def _allowed(self, origin: str, host: str) -> bool:
        if origin in self.allowed_origins:
            return True
        # The API's own pages: the interactive docs at /docs. The Host header
        # can be trusted here because the host check has already run.
        try:
            return bool(host) and urlsplit(origin).netloc.lower() == host.lower()
        except ValueError:
            return False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["method"] not in READ_ONLY_METHODS:
            headers = Headers(scope=scope)
            host = headers.get("host", "")
            # "null" (a sandboxed page) is an origin too, and not an allowed one.
            if not all(self._allowed(origin, host) for origin in headers.getlist("origin")):
                response = JSONResponse(
                    {"detail": "Requests from this website are not allowed to change data."},
                    status_code=403,
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)
