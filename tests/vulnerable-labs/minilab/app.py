"""minilab: a deliberately vulnerable API used only by APIsec's own automated tests.

Bind it to loopback only. Every flaw is intentional and paired with a correctly protected twin so
tests can assert both detection and the absence of false positives.
"""

from __future__ import annotations

import gzip
import time
import urllib.request
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

TOKENS = {"token-user-a": "1", "token-user-b": "2", "token-admin": "99"}
USERS: dict[str, dict[str, Any]] = {
    "1": {"id": 1, "name": "Alice A", "email": "alice@lab.test", "role": "user",
          "password_hash": "$2b$12$abcdefghijklmnopqrstuv", "ssn": "078-05-1120"},
    "2": {"id": 2, "name": "Bob B", "email": "bob@lab.test", "role": "user",
          "password_hash": "$2b$12$zyxwvutsrqponmlkjihgfe", "ssn": "219-09-9999"},
    "99": {"id": 99, "name": "Root", "email": "root@lab.test", "role": "admin",
           "password_hash": "$2b$12$rootrootrootrootrootro", "ssn": "000-00-0000"},
}  # fmt: skip
ORDERS = {"1001": {"id": 1001, "owner": "1", "item": "book"}, "1002": {"id": 1002, "owner": "2", "item": "pen"}}
HITS: dict[str, list[float]] = {}
STATE: dict[str, Any] = {"requests": 0, "paths": []}


def _uid(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "authentication required")
    uid = TOKENS.get(authorization[7:])
    if uid is None:
        raise HTTPException(401, "invalid token")
    return uid


def create_app() -> FastAPI:
    app = FastAPI(title="minilab", version="1.0.0")

    @app.middleware("http")
    async def track(request: Request, call_next):  # type: ignore[no-untyped-def]
        STATE["requests"] += 1
        STATE["paths"].append(f"{request.method} {request.url.path}")
        resp = await call_next(request)
        origin = request.headers.get("origin")
        if origin and request.url.path.startswith("/api/v1/"):  # flaw: reflects any origin with credentials
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
        if request.url.path.startswith("/api/v2/"):  # hardened twin
            resp.headers["Strict-Transport-Security"] = "max-age=63072000"
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["Cache-Control"] = "no-store"
            resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Server"] = "minilab/1.0 (Python)"
        return resp

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def index() -> str:
        return (
            '<html><body><a href="/api/v1/health">health</a> <a href="/docs-page?tab=1">docs</a>'
            '<a href="http://out-of-scope.invalid/x">ext</a><script src="/static/app.js"></script>'
            '<form action="/api/v1/search" method="get"><input name="q"></form></body></html>'
        )

    @app.get("/docs-page", response_class=HTMLResponse, include_in_schema=False)
    def docs_page() -> str:
        return '<html><a href="/api/v1/items?limit=5">items</a><a href="/api/v1/users/1">u</a></html>'

    @app.get("/static/app.js", include_in_schema=False)
    def js() -> Response:
        code = (
            'const API="/api/v1";fetch(API+"/users/"+id);fetch("/api/v1/orders/"+oid,{method:"GET"});\n'
            'axios.post("/api/v1/login",{u,p});const hidden="/api/v1/internal/metrics";\n'
            'fetch(`/api/v1/items?limit=${n}`);const gql="/graphql";const k="AKIAIOSFODNN7EXAMPLE";\n'
            'var ext="https://cdn.out-of-scope.invalid/lib.js";'
        )
        return Response(code, media_type="application/javascript")

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/users/{user_id}")
    def get_user(user_id: str, authorization: str | None = Header(None)) -> dict[str, Any]:
        _uid(authorization)  # flaw (BOLA + excessive data): no ownership check, full record returned
        if user_id not in USERS:
            raise HTTPException(404, "no such user")
        return USERS[user_id]

    @app.get("/api/v1/orders/{order_id}")
    def get_order(order_id: str, authorization: str | None = Header(None)) -> dict[str, Any]:
        uid = _uid(authorization)
        order = ORDERS.get(order_id)
        if order is None or (order["owner"] != uid and USERS[uid]["role"] != "admin"):
            raise HTTPException(404, "no such order")  # correct: owner only
        return order

    @app.get("/api/v1/me")
    def me(authorization: str | None = Header(None)) -> dict[str, Any]:
        return USERS[_uid(authorization)]

    @app.get("/api/v2/me")
    def me_v2(authorization: str | None = Header(None)) -> dict[str, Any]:
        u = USERS[_uid(authorization)]
        return {"id": u["id"], "name": u["name"]}

    @app.get("/api/v1/admin/users")
    def admin_users(authorization: str | None = Header(None)) -> list[dict[str, Any]]:
        _uid(authorization)  # flaw (BFLA): any authenticated user
        return [{"id": u["id"], "email": u["email"], "role": u["role"]} for u in USERS.values()]

    @app.get("/api/v1/admin/audit")
    def admin_audit(authorization: str | None = Header(None)) -> dict[str, Any]:
        if USERS[_uid(authorization)]["role"] != "admin":
            raise HTTPException(403, "admin only")
        return {"events": ["login root"]}

    @app.get("/api/v1/items")
    def items(limit: int = Query(10), offset: int = 0) -> dict[str, Any]:
        n = min(limit, 5000)  # flaw: effectively unbounded page size
        return {"items": [{"id": i, "name": f"item-{i}"} for i in range(offset, offset + n)], "limit": limit}

    @app.get("/api/v2/items")
    def items_v2(limit: int = Query(10, le=100), offset: int = 0) -> dict[str, Any]:
        n = min(limit, 100)
        return {"items": [{"id": i} for i in range(offset, offset + n)], "limit": n}

    @app.get("/api/v1/search")
    def search(q: str = "") -> Response:
        if "'" in q:  # flaw: verbose database error
            return PlainTextResponse(
                'Traceback (most recent call last):\n  File "/srv/app/db.py", line 42, in query\n'
                "sqlite3.OperationalError: near \"'\": syntax error\nSELECT * FROM items WHERE name = '" + q,
                status_code=500,
            )
        return JSONResponse({"q": q, "results": []})

    @app.get("/api/v2/search")
    def search_v2(q: str = "") -> dict[str, Any]:
        return {"q": q, "results": []}

    @app.post("/api/v1/login")
    async def login(request: Request) -> Response:
        body = await request.json()
        if body.get("u") == "alice" and body.get("p") == "correct":
            return JSONResponse({"token": "token-user-a"})
        return JSONResponse({"error": "bad credentials"}, status_code=401)  # flaw: no lockout / rate limit

    @app.get("/api/v1/limited")
    def limited(request: Request) -> Response:
        now = time.time()
        hits = [t for t in HITS.get("limited", []) if now - t < 2.0]
        hits.append(now)
        HITS["limited"] = hits
        if len(hits) > 3:
            return JSONResponse({"error": "slow down"}, status_code=429, headers={"Retry-After": "1"})
        return JSONResponse({"ok": True}, headers={"X-RateLimit-Limit": "3", "X-RateLimit-Remaining": str(3 - len(hits))})

    @app.get("/api/v1/always429")
    def always429() -> Response:
        return JSONResponse({"error": "no"}, status_code=429, headers={"Retry-After": "3600"})

    @app.get("/api/v1/fetch")
    def fetch(url: str) -> dict[str, Any]:
        # flaw (SSRF): fetches whatever it is given. The lab itself only ever dials loopback.
        if not url.startswith("http://127.0.0.1:"):
            return {"fetched": False}
        try:
            with urllib.request.urlopen(url, timeout=2) as r:  # noqa: S310
                return {"fetched": True, "status": r.status}
        except OSError as exc:
            return {"fetched": False, "error": str(exc)}

    @app.get("/api/v2/fetch")
    def fetch_v2(url: str) -> dict[str, Any]:
        return {"fetched": False, "reason": "destination not on allow-list"}

    @app.get("/api/v1/jwt")
    def jwt_issue() -> dict[str, str]:
        import base64
        import hashlib
        import hmac
        import json

        def b64(b: bytes) -> str:
            return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

        head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        body = b64(json.dumps({"sub": "1", "role": "user", "password": "x"}).encode())  # no exp, sensitive claim
        sig = b64(hmac.new(b"secret", f"{head}.{body}".encode(), hashlib.sha256).digest())
        return {"access_token": f"{head}.{body}.{sig}"}

    @app.post("/graphql", include_in_schema=False)
    async def graphql(request: Request) -> Response:
        body = await request.json()
        q = body.get("query", "") if isinstance(body, dict) else ""
        if "__schema" in q:  # flaw: introspection enabled
            f = lambda n, t: {"name": n, "args": [], "type": {"kind": "SCALAR", "name": t, "ofType": None}}  # noqa: E731
            return JSONResponse({"data": {"__schema": {
                "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "subscriptionType": None,
                "types": [
                    {"kind": "OBJECT", "name": "Query", "fields": [f("user", "String"), f("orders", "String")]},
                    {"kind": "OBJECT", "name": "Mutation", "fields": [f("deleteUser", "Boolean")]},
                    {"kind": "SCALAR", "name": "String", "fields": None},
                ]}}})  # fmt: skip
        if "__typename" in q:
            return JSONResponse({"data": {"__typename": "Query"}})
        return JSONResponse({"errors": [{"message": 'Cannot query field "x". Did you mean "user"?'}]})

    @app.get("/redirect/out", include_in_schema=False)
    def r_out() -> Response:
        return RedirectResponse("http://evil.invalid/steal", 302)

    @app.get("/redirect/meta", include_in_schema=False)
    def r_meta() -> Response:
        return RedirectResponse("http://169.254.169.254/latest/meta-data/", 302)

    @app.get("/redirect/in", include_in_schema=False)
    def r_in() -> Response:
        return RedirectResponse("/api/v1/health", 302)

    @app.get("/redirect/loop", include_in_schema=False)
    def r_loop(n: int = 0) -> Response:
        return RedirectResponse(f"/redirect/loop?n={n + 1}", 302)

    @app.get("/echo-auth", include_in_schema=False)
    def echo_auth(authorization: str | None = Header(None)) -> dict[str, Any]:
        return {"authorization": authorization}

    @app.get("/big", include_in_schema=False)
    def big() -> Response:
        return Response(b"A" * (8 * 1024 * 1024), media_type="application/octet-stream")

    @app.get("/gzipbomb", include_in_schema=False)
    def bomb() -> Response:
        return Response(gzip.compress(b"\0" * (50 * 1024 * 1024)), headers={"Content-Encoding": "gzip"},
                        media_type="application/json")  # fmt: skip

    @app.get("/wild/{rest:path}", include_in_schema=False)
    def wild(rest: str) -> dict[str, str]:
        return {"page": "generic"}

    @app.get("/flaky", include_in_schema=False)
    def flaky() -> Response:
        STATE["flaky"] = STATE.get("flaky", 0) + 1
        if STATE["flaky"] % 3:
            return JSONResponse({"e": 1}, status_code=503, headers={"Retry-After": "0"})
        return JSONResponse({"ok": True})

    @app.get("/_state", include_in_schema=False)
    def state() -> dict[str, Any]:
        return STATE

    return app
