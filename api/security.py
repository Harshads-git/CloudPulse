"""Enterprise API Security: HS256 JWT Authentication, API Key Registry, & RBAC.

Implements zero-external-dependency enterprise authentication and authorization:
1. RFC 7519 HS256 JWT signing & constant-time verification with `jti` revocation.
2. Prefix-structured API Key lifecycle management stored via PBKDF2-HMAC-SHA256.
3. PBKDF2-salted user credential verification for token issuance.
4. Hierarchical Role-Based Access Control (VIEWER < ANALYST < ADMIN) with
   configurable enforcement (`CLOUDPULSE_AUTH_ENABLED`).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import uuid

from pydantic import BaseModel, Field


class Role(str, Enum):
    """Hierarchical RBAC roles for CloudPulse API access."""

    VIEWER = "VIEWER"
    ANALYST = "ANALYST"
    ADMIN = "ADMIN"


ROLE_RANK: Dict[Role, int] = {
    Role.VIEWER: 1,
    Role.ANALYST: 2,
    Role.ADMIN: 3,
}


class AuthenticationError(Exception):
    """Raised when credentials are missing, malformed, expired, or revoked (HTTP 401)."""


class AuthorizationError(Exception):
    """Raised when authenticated principal lacks required RBAC permissions (HTTP 403)."""


class AuthenticatedPrincipal(BaseModel):
    """Resolved caller identity attached to authenticated FastAPI requests."""

    subject: str
    role: Role
    auth_method: str  # "jwt", "api_key", or "local-dev-bypass"
    key_id: Optional[str] = None
    jti: Optional[str] = None
    expires_at: Optional[datetime] = None


class APIKeyRecord(BaseModel):
    """Non-secret metadata for a provisioned API key."""

    key_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    name: str
    key_prefix: str
    role: Role
    owner: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: Optional[datetime] = None
    revoked: bool = False
    last_used_at: Optional[datetime] = None


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def _hash_secret(secret: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, 100_000)


class JWTManager:
    """RFC 7519 HS256 JWT issuer and constant-time verifier with JTI revocation."""

    def __init__(
        self,
        secret_key: Optional[str] = None,
        issuer: str = "cloudpulse-auth",
        default_ttl_seconds: int = 3600,
    ) -> None:
        self._secret = (secret_key or os.getenv("CLOUDPULSE_JWT_SECRET") or secrets.token_urlsafe(32)).encode("utf-8")
        self.issuer = issuer
        self.default_ttl_seconds = max(60, int(default_ttl_seconds))
        self._revoked_jtis: Set[str] = set()
        self._lock = threading.RLock()

    def create_access_token(
        self,
        subject: str,
        role: Role,
        expires_in_seconds: Optional[int] = None,
        extra_claims: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, int]:
        """Issue a signed HS256 JWT access token and return (token, expires_in)."""
        now_ts = int(time.time())
        ttl = self.default_ttl_seconds if expires_in_seconds is None else max(1, int(expires_in_seconds))
        exp_ts = now_ts + ttl
        jti = str(uuid.uuid4())

        header = {"alg": "HS256", "typ": "JWT"}
        payload: Dict[str, Any] = {
            "sub": subject,
            "role": role.value,
            "iss": self.issuer,
            "iat": now_ts,
            "exp": exp_ts,
            "jti": jti,
        }
        if extra_claims:
            for k, v in extra_claims.items():
                if k not in payload:
                    payload[k] = v

        header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig_b64 = _b64url_encode(hmac.new(self._secret, signing_input, hashlib.sha256).digest())
        return f"{header_b64}.{payload_b64}.{sig_b64}", ttl

    def verify_token(self, token: str) -> AuthenticatedPrincipal:
        """Validate HS256 signature, algorithm, expiration, issuer, and revocation."""
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise AuthenticationError("Malformed JWT structure.")

        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64))
            payload = json.loads(_b64url_decode(payload_b64))
        except Exception as err:
            raise AuthenticationError(f"Invalid JWT base64/JSON encoding: {err}")

        if header.get("alg") != "HS256":
            raise AuthenticationError("Unsupported or insecure JWT signing algorithm.")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = _b64url_encode(hmac.new(self._secret, signing_input, hashlib.sha256).digest())
        if not hmac.compare_digest(expected_sig, sig_b64):
            raise AuthenticationError("Invalid JWT signature.")

        if payload.get("iss") != self.issuer:
            raise AuthenticationError("Invalid JWT issuer.")

        exp_ts = payload.get("exp")
        if not isinstance(exp_ts, (int, float)) or time.time() > float(exp_ts):
            raise AuthenticationError("JWT token has expired.")

        jti = payload.get("jti")
        with self._lock:
            if jti and jti in self._revoked_jtis:
                raise AuthenticationError("JWT token has been revoked.")

        try:
            role = Role(str(payload.get("role", "")).upper())
        except ValueError as err:
            raise AuthenticationError(f"Invalid JWT role claim: {err}")

        subject = str(payload.get("sub") or "")
        if not subject:
            raise AuthenticationError("JWT missing 'sub' claim.")

        return AuthenticatedPrincipal(
            subject=subject,
            role=role,
            auth_method="jwt",
            jti=jti,
            expires_at=datetime.fromtimestamp(float(exp_ts), tz=timezone.utc),
        )

    def revoke_token(self, token: str) -> str:
        """Verify and add a token's `jti` to the revocation blacklist."""
        principal = self.verify_token(token)
        if principal.jti:
            with self._lock:
                self._revoked_jtis.add(principal.jti)
        return principal.jti or ""


@dataclass
class _StoredAPIKey:
    record: APIKeyRecord
    salt: bytes
    key_hash: bytes


class APIKeyManager:
    """Thread-safe API Key issuance, verification, and revocation store."""

    def __init__(self) -> None:
        self._keys: Dict[str, _StoredAPIKey] = {}
        self._by_prefix: Dict[str, str] = {}
        self._lock = threading.RLock()

    def create_key(
        self,
        name: str,
        role: Role,
        owner: str = "system",
        expires_in_days: Optional[int] = None,
    ) -> Tuple[str, APIKeyRecord]:
        """Provision a new API key, storing only its salted PBKDF2 hash."""
        prefix = f"cp_{secrets.token_hex(4)}"
        secret_part = secrets.token_urlsafe(24)
        raw_key = f"{prefix}.{secret_part}"

        salt = secrets.token_bytes(16)
        key_hash = _hash_secret(raw_key, salt)
        expires_at = (
            datetime.now(timezone.utc) + timedelta(days=expires_in_days)
            if expires_in_days
            else None
        )
        record = APIKeyRecord(
            name=name,
            key_prefix=prefix,
            role=role,
            owner=owner,
            expires_at=expires_at,
        )
        with self._lock:
            self._keys[record.key_id] = _StoredAPIKey(record=record, salt=salt, key_hash=key_hash)
            self._by_prefix[prefix] = record.key_id
        return raw_key, record

    def verify_key(self, raw_key: str) -> AuthenticatedPrincipal:
        """Verify raw API key using constant-time PBKDF2 comparison."""
        cleaned = raw_key.strip()
        if "." not in cleaned:
            raise AuthenticationError("Malformed API key.")
        prefix = cleaned.split(".", 1)[0]

        with self._lock:
            key_id = self._by_prefix.get(prefix)
            stored = self._keys.get(key_id) if key_id else None
            if stored is None:
                raise AuthenticationError("Unknown API key.")
            if stored.record.revoked:
                raise AuthenticationError("API key has been revoked.")
            if stored.record.expires_at and datetime.now(timezone.utc) > stored.record.expires_at:
                raise AuthenticationError("API key has expired.")

            candidate_hash = _hash_secret(cleaned, stored.salt)
            if not hmac.compare_digest(candidate_hash, stored.key_hash):
                raise AuthenticationError("Invalid API key.")

            stored.record.last_used_at = datetime.now(timezone.utc)
            return AuthenticatedPrincipal(
                subject=f"apikey:{stored.record.name}",
                role=stored.record.role,
                auth_method="api_key",
                key_id=stored.record.key_id,
                expires_at=stored.record.expires_at,
            )

    def revoke_key(self, key_id: str) -> bool:
        """Mark an API key revoked immediately."""
        with self._lock:
            stored = self._keys.get(key_id)
            if stored is None:
                return False
            stored.record.revoked = True
            return True

    def list_keys(self) -> List[APIKeyRecord]:
        """Return non-secret API key metadata records."""
        with self._lock:
            return [s.record.model_copy() for s in self._keys.values()]


@dataclass
class _UserAccount:
    username: str
    role: Role
    salt: bytes
    password_hash: bytes


PUBLIC_PATHS = frozenset({
    "/",
    "/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/auth/token",
    "/prometheus/metrics",
})


class SecurityManager:
    """Unified RBAC, JWT, and API Key security controller for CloudPulse API."""

    def __init__(self, enforce_auth: Optional[bool] = None, jwt_secret: Optional[str] = None) -> None:
        if enforce_auth is None:
            env_flag = os.getenv("CLOUDPULSE_AUTH_ENABLED", "false").strip().lower()
            self.enforce_auth = env_flag in ("1", "true", "yes", "on")
        else:
            self.enforce_auth = enforce_auth

        self.jwt_manager = JWTManager(secret_key=jwt_secret)
        self.api_key_manager = APIKeyManager()
        self._users: Dict[str, _UserAccount] = {}
        self._lock = threading.RLock()

        # Bootstrap default local identities (overridable via environment variables)
        admin_pw = os.getenv("CLOUDPULSE_ADMIN_PASSWORD", "cloudpulse-admin")
        analyst_pw = os.getenv("CLOUDPULSE_ANALYST_PASSWORD", "cloudpulse-analyst")
        viewer_pw = os.getenv("CLOUDPULSE_VIEWER_PASSWORD", "cloudpulse-viewer")
        self.register_user("admin", admin_pw, Role.ADMIN)
        self.register_user("analyst", analyst_pw, Role.ANALYST)
        self.register_user("viewer", viewer_pw, Role.VIEWER)

    def register_user(self, username: str, password: str, role: Role) -> None:
        """Create or update a user account using PBKDF2-HMAC-SHA256 salted hashing."""
        salt = secrets.token_bytes(16)
        pw_hash = _hash_secret(password, salt)
        with self._lock:
            self._users[username] = _UserAccount(
                username=username,
                role=role,
                salt=salt,
                password_hash=pw_hash,
            )

    def authenticate_user(self, username: str, password: str) -> Tuple[str, Role, int]:
        """Verify username/password and mint a signed JWT Bearer token."""
        with self._lock:
            acct = self._users.get(username)
            if acct is None:
                raise AuthenticationError("Invalid username or password.")
            candidate = _hash_secret(password, acct.salt)
            if not hmac.compare_digest(candidate, acct.password_hash):
                raise AuthenticationError("Invalid username or password.")

        token, expires_in = self.jwt_manager.create_access_token(
            subject=acct.username,
            role=acct.role,
        )
        return token, acct.role, expires_in

    @staticmethod
    def required_role_for_request(method: str, path: str) -> Optional[Role]:
        """Resolve the minimum RBAC Role required for a given HTTP method and path."""
        if path in PUBLIC_PATHS:
            return None

        upper_method = method.upper()
        # Any authenticated principal may inspect or revoke their own token
        if path in ("/auth/me", "/auth/revoke"):
            return Role.VIEWER

        # Admin-only security, MLOps recalibration, attack injection, and live SOAR routes
        if path.startswith("/auth/keys"):
            return Role.ADMIN
        if path in ("/mlops/recalibrate", "/inject"):
            return Role.ADMIN
        if path.startswith("/soar/") and upper_method != "GET":
            return Role.ADMIN
        if path.startswith("/siem/") and upper_method != "GET":
            return Role.ADMIN

        # Analyst mutating operational ingestion & detection routes
        if upper_method != "GET":
            return Role.ANALYST

        # Read-only metrics, alerts, XAI, MITRE coverage, and audit logs
        return Role.VIEWER

    def authorize_headers(
        self,
        method: str,
        path: str,
        authorization_header: Optional[str],
        api_key_header: Optional[str],
    ) -> Optional[AuthenticatedPrincipal]:
        """Authenticate headers (if provided) and enforce RBAC policy for route."""
        required_role = self.required_role_for_request(method, path)
        if required_role is None:
            return None

        principal: Optional[AuthenticatedPrincipal] = None

        if authorization_header:
            if not authorization_header.lower().startswith("bearer "):
                raise AuthenticationError("Authorization header must use Bearer scheme.")
            raw_token = authorization_header[7:].strip()
            principal = self.jwt_manager.verify_token(raw_token)
        elif api_key_header:
            principal = self.api_key_manager.verify_key(api_key_header)

        if principal is None:
            if self.enforce_auth:
                raise AuthenticationError("Authentication required: provide Bearer JWT or X-API-Key.")
            # Unenforced local demo / backward-compatible mode
            return AuthenticatedPrincipal(
                subject="local-offline-operator",
                role=Role.ADMIN,
                auth_method="local-dev-bypass",
            )

        if ROLE_RANK[principal.role] < ROLE_RANK[required_role]:
            raise AuthorizationError(
                f"Role '{principal.role.value}' lacks required permission '{required_role.value}' for {method} {path}."
            )
        return principal
