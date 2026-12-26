"""Authenticate HTTP and WebSocket connections before NiceGUI sees them."""
from __future__ import annotations

import hmac
import secrets
from http.cookies import CookieError, SimpleCookie
from urllib.parse import parse_qs

_LOGIN = b"""<!doctype html><html lang=en><meta charset=utf-8><title>ShadowMCP Operator Console</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<style>body{font:17px/1.6 system-ui;color:#f8fafc;background:#0b1120;margin:12vh auto;padding:24px;max-width:460px}
main{background:#111827;border:1px solid #334155;border-radius:14px;padding:28px}input,button{box-sizing:border-box;
font:inherit;width:100%;padding:10px;border-radius:6px;border:1px solid #64748b;margin:8px 0}
button{background:#7dd3fc;color:#082f49;font-weight:bold;cursor:pointer}small{color:#bae6fd}</style>
<main><small>SHADOWMCP &nbsp; / &nbsp; LOCAL CONSOLE</small><h1>Operator sign-in</h1>
<p>Paste the console token from the <code>ui.token</code> file shown in your terminal.
A new token is created on every launch.</p><form method=post action=/unlock>
<label>Console token<input type=password name=token required autocomplete=off autofocus></label>
<button>Open console</button></form></main></html>"""


class ConsoleAuth:
    def __init__(self, app, *, port: int, token: str, demo: bool = False):
        self.login = _LOGIN.replace(b"ui.token", b"dashboard.token") if demo else _LOGIN
        self.app = app
        self.token = token.encode()
        self.session = secrets.token_urlsafe(32).encode()
        self.name = f"shadow_operator_{port}"
        self.hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        from starlette.datastructures import Headers
        from starlette.responses import HTMLResponse, RedirectResponse, Response

        headers = Headers(scope=scope)
        host = headers.get("host")
        origin = headers.get("origin")
        local = (host in self.hosts and len(headers.getlist("host")) == 1 and
                 len(headers.getlist("origin")) <= 1 and (origin is None or origin == "http://" + str(host)))
        cookie: SimpleCookie = SimpleCookie()
        try:
            cookie.load(headers.get("cookie", ""))
        except CookieError:
            cookie.clear()
        signed_in = (self.name in cookie and hmac.compare_digest(cookie[self.name].value.encode(), self.session))
        if scope["type"] == "websocket":
            if not local or not signed_in or origin is None:
                return await send({"type": "websocket.close", "code": 1008})
            return await self.app(scope, receive, send)
        if not local:
            return await Response(status_code=403)(scope, receive, send)
        if scope["path"] == "/unlock" and scope["method"] == "POST" and origin:
            data = bytearray()
            while True:
                message = await receive()
                if message["type"] != "http.request":
                    return
                data.extend(message.get("body", b""))
                if len(data) > 1024:
                    return await Response(status_code=413)(scope, receive, send)
                if not message.get("more_body"):
                    break
            supplied = parse_qs(data.decode("utf8", "replace")).get("token", [""])[0].strip().encode()
            if hmac.compare_digest(supplied, self.token):
                response = RedirectResponse("/", status_code=303)
                response.set_cookie(self.name, self.session.decode(), httponly=True, samesite="strict")
                return await response(scope, receive, send)
            return await Response("Invalid token. Return to sign in again.", status_code=403)(scope, receive, send)
        if not signed_in:
            if scope["path"] == "/" and scope["method"] == "GET":
                return await HTMLResponse(self.login, headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY",
                    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"})(scope, receive, send)
            return await Response(status_code=401)(scope, receive, send)

        async def protect(message):
            if message["type"] == "http.response.start":
                message["headers"] = [*message.get("headers", []), (b"x-frame-options", b"DENY"),
                                      (b"cache-control", b"no-store")]
            await send(message)
        return await self.app(scope, receive, protect)
