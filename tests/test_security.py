"""Unit and integration tests for Day 25 Enterprise API Security (JWT, API Keys, & RBAC)."""

from __future__ import annotations

import base64
import json
import time
from fastapi.testclient import TestClient
import pytest

from api.main import app
from api.security import (
    APIKeyManager,
    AuthenticationError,
    JWTManager,
    Role,
)


def test_hs256_jwt_issuance_verification_tamper_and_revocation() -> None:
    """Verify RFC 7519 HS256 JWT creation, verification, alg:none rejection, expiry, and revocation."""
    mgr = JWTManager(secret_key="super-secret-test-key", default_ttl_seconds=120)
    token, ttl = mgr.create_access_token(subject="alice", role=Role.ANALYST)
    assert ttl == 120

    principal = mgr.verify_token(token)
    assert principal.subject == "alice"
    assert principal.role == Role.ANALYST
    assert principal.auth_method == "jwt"

    # Tampered signature rejection
    header_b64, payload_b64, sig_b64 = token.split(".")
    tampered_sig = sig_b64[:-2] + ("AA" if sig_b64[-2:] != "AA" else "BB")
    with pytest.raises(AuthenticationError, match="signature"):
        mgr.verify_token(f"{header_b64}.{payload_b64}.{tampered_sig}")

    # Algorithm 'none' downgrade attack rejection
    none_header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode("ascii")
    with pytest.raises(AuthenticationError, match="algorithm"):
        mgr.verify_token(f"{none_header}.{payload_b64}.")

    # Expired token rejection
    expired_token, _ = mgr.create_access_token(subject="bob", role=Role.VIEWER, expires_in_seconds=1)
    time.sleep(1.1)
    with pytest.raises(AuthenticationError, match="expired"):
        mgr.verify_token(expired_token)

    # Revoked JTI rejection
    fresh_tok, _ = mgr.create_access_token(subject="carol", role=Role.ADMIN)
    mgr.revoke_token(fresh_tok)
    with pytest.raises(AuthenticationError, match="revoked"):
        mgr.verify_token(fresh_tok)


def test_api_key_lifecycle_pbkdf2_and_revocation() -> None:
    """Verify salted PBKDF2 API key provisioning, verification, and revocation."""
    keys = APIKeyManager()
    raw_key, meta = keys.create_key(name="siem-collector", role=Role.ANALYST, owner="admin", expires_in_days=30)
    assert raw_key.startswith(meta.key_prefix + ".")
    assert meta.revoked is False

    principal = keys.verify_key(raw_key)
    assert principal.role == Role.ANALYST
    assert principal.key_id == meta.key_id

    # Invalid secret rejected cleanly
    with pytest.raises(AuthenticationError):
        keys.verify_key(f"{meta.key_prefix}.wrong-secret-part")

    # Revoke and verify immediate rejection
    assert keys.revoke_key(meta.key_id) is True
    with pytest.raises(AuthenticationError, match="revoked"):
        keys.verify_key(raw_key)


def test_api_rbac_middleware_strict_enforcement() -> None:
    """End-to-end test with strict enforcement enabled: public routes, JWT, API Keys, 401/403, and logout."""
    with TestClient(app) as client:
        orig_enforce = app.state.security_manager.enforce_auth
        app.state.security_manager.enforce_auth = True
        try:
            # 1. Public endpoints stay accessible without credentials
            assert client.get("/").status_code == 200
            assert client.get("/health").status_code == 200

            # 2. Protected routes reject unauthenticated calls with 401
            assert client.get("/alerts").status_code == 401
            assert client.post("/soar/dispatch", json={"threat_hypothesis": "DDoS"}).status_code == 401

            # 3. Bad login fails with 401
            bad_login = client.post("/auth/token", json={"username": "admin", "password": "wrong"})
            assert bad_login.status_code == 401

            # 4. Login as ANALYST & ADMIN
            analyst_tok = client.post(
                "/auth/token", json={"username": "analyst", "password": "cloudpulse-analyst"}
            ).json()["access_token"]
            admin_tok = client.post(
                "/auth/token", json={"username": "admin", "password": "cloudpulse-admin"}
            ).json()["access_token"]
            viewer_tok = client.post(
                "/auth/token", json={"username": "viewer", "password": "cloudpulse-viewer"}
            ).json()["access_token"]

            # 5. Viewer can read /alerts and /auth/me, but gets 403 Forbidden on POST /ingest/raw & SOAR
            assert client.get("/alerts", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code == 200
            assert client.get("/auth/me", headers={"Authorization": f"Bearer {viewer_tok}"}).json()["principal"]["role"] == "VIEWER"
            assert client.post(
                "/ingest/raw",
                json={"payload": "bad"},
                headers={"Authorization": f"Bearer {viewer_tok}"},
            ).status_code == 403

            # 6. Analyst can query alerts and audit, but gets 403 Forbidden on ADMIN routes (/soar/dispatch, /auth/keys)
            assert client.get("/soar/audit", headers={"Authorization": f"Bearer {analyst_tok}"}).status_code == 200
            assert client.post(
                "/soar/dispatch",
                json={"threat_hypothesis": "High Volumetric HTTP Flood (DDoS)", "dry_run": True},
                headers={"Authorization": f"Bearer {analyst_tok}"},
            ).status_code == 403
            assert client.post(
                "/auth/keys",
                json={"name": "unauth-key", "role": "ADMIN"},
                headers={"Authorization": f"Bearer {analyst_tok}"},
            ).status_code == 403

            # 7. Admin can dispatch SOAR and provision + revoke API Keys
            soar_ok = client.post(
                "/soar/dispatch",
                json={"threat_hypothesis": "High Volumetric HTTP Flood (DDoS)", "dry_run": True},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert soar_ok.status_code == 200

            key_resp = client.post(
                "/auth/keys",
                json={"name": "automation-runner", "role": "ANALYST"},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert key_resp.status_code == 201
            raw_api_key = key_resp.json()["api_key"]
            key_id = key_resp.json()["metadata"]["key_id"]

            # Use provisioned X-API-Key to call /metrics and verify /auth/me
            me_key = client.get("/auth/me", headers={"X-API-Key": raw_api_key})
            assert me_key.status_code == 200
            assert me_key.json()["principal"]["auth_method"] == "api_key"
            assert me_key.json()["principal"]["role"] == "ANALYST"

            # Revoke API key -> immediate 401
            del_resp = client.delete(f"/auth/keys/{key_id}", headers={"Authorization": f"Bearer {admin_tok}"})
            assert del_resp.status_code == 200
            assert client.get("/auth/me", headers={"X-API-Key": raw_api_key}).status_code == 401

            # 8. Revoke JWT -> immediate 401
            rev_resp = client.post("/auth/revoke", headers={"Authorization": f"Bearer {viewer_tok}"})
            assert rev_resp.status_code == 200
            assert client.get("/auth/me", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code == 401
        finally:
            app.state.security_manager.enforce_auth = orig_enforce
