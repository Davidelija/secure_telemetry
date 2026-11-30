"""Pieces both web services share: security headers, rate limiting, request log.

The request log is what the sequence diagrams are built from. Each request gets
an ID that is also returned in the X-Request-ID header, and one line is logged:
    <time> <service> <request id> <client ip> <METHOD> <path> -> <status> <ms>
Query strings are left out (they hold only the VIN) and headers are never
logged, so no password or device token can reach the log.
"""
import logging
import mimetypes
import secrets
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

# Windows can map .js to text/plain in its registry; browsers then refuse to run
# the page's script (we send nosniff). Pin the types we serve.
mimetypes.add_type("text/javascript", ".js")
mimetypes.add_type("text/css", ".css")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")


class RateLimiter:
    """Counts failures per client IP; too many inside the window -> 429."""

    def __init__(self, max_fails=5, window=300):
        self.max_fails, self.window, self.fails = max_fails, window, {}

    def check(self, ip):
        now = time.time()
        self.fails[ip] = [t for t in self.fails.get(ip, []) if now - t < self.window]
        if len(self.fails[ip]) >= self.max_fails:
            raise HTTPException(429, "Too many attempts. Try again in a few minutes.")

    def fail(self, ip):
        self.fails.setdefault(ip, []).append(time.time())

    def clear(self):
        self.fails.clear()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def harden(app: FastAPI, name: str):
    """Add security headers, request logging and a plain validation error to app."""
    log = logging.getLogger(name)

    @app.middleware("http")
    async def headers_and_log(request: Request, call_next):
        rid, start = secrets.token_hex(4), time.perf_counter()
        resp = await call_next(request)
        resp.headers["X-Request-ID"] = rid
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'")
        log.info("%s %s %s %s %s -> %s %.0fms", name, rid, client_ip(request), request.method,
                 request.url.path, resp.status_code, (time.perf_counter() - start) * 1000)
        return resp

    @app.exception_handler(RequestValidationError)
    async def bad_request(request: Request, exc: RequestValidationError):
        return JSONResponse({"detail": "Invalid request."}, status_code=422)
