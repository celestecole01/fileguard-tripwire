"""Rate limits must follow the real client behind a trusted proxy, and must not be spoofable by untrusted peers.

These tests wrap the app in uvicorn's own proxy-header middleware, the component the deployment relies on.
"""
from __future__ import annotations

from fastapi.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.main import app


def _login_failures(c, forwarded_for, n):
    return [c.post("/api/auth/login", json={"username": "admin", "password": "wrong"},
                   headers={"X-Forwarded-For": forwarded_for}).status_code for _ in range(n)]


def test_each_real_client_has_its_own_limit_behind_a_trusted_proxy(client):
    # TestClient connects from the host name "testclient"; treat that peer as the trusted proxy.
    proxied = TestClient(ProxyHeadersMiddleware(app, trusted_hosts="testclient"))
    assert 429 in _login_failures(proxied, "203.0.113.5", 12)
    assert _login_failures(proxied, "203.0.113.9", 1) == [401]


def test_untrusted_peer_cannot_dodge_the_limit_by_forging_forwarded_for(client):
    direct = TestClient(ProxyHeadersMiddleware(app, trusted_hosts="127.0.0.1"))
    codes = []
    for i in range(12):
        codes += _login_failures(direct, f"203.0.113.{i + 1}", 1)
    assert 429 in codes
