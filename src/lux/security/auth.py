"""Authentication, Argon2id password hashing, rate limiting, CSRF, and scoped API tokens."""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

_HASHER = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)
_DUMMY_HASH = _HASHER.hash("lux-dummy-timing-guard-password")

VALID_API_SCOPES = frozenset({"fleet:read", "fleet:scan", "fleet:run", "fleet:breakglass"})
VALID_FED_SCOPES = frozenset({"fed:read", "fed:scan", "fed:run"})


def hash_password(password: str) -> str:
    return _HASHER.hash(password)


def verify_password(password_hash: str, candidate: str) -> bool:
    if not password_hash or not candidate:
        return False
    try:
        return _HASHER.verify(password_hash, candidate)
    except (VerifyMismatchError, Exception):
        return False


def verify_password_constant_time(password_hash: str | None, candidate: str) -> bool:
    """Verify password against hash, running a dummy Argon2id verify if no hash exists to prevent user enumeration."""
    if not candidate:
        return False
    if not password_hash:
        try:
            _HASHER.verify(_DUMMY_HASH, candidate)
        except Exception:
            pass
        return False
    return verify_password(password_hash, candidate)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_prefixed_token(prefix: str) -> tuple[str, str, str]:
    """Generate (full_token, display_prefix, sha256_hash)."""
    short_id = secrets.token_urlsafe(6).replace("-", "").replace("_", "")[:8]
    secret_part = secrets.token_urlsafe(32)
    full = f"{prefix}_{short_id}_{secret_part}"
    display_prefix = f"{prefix}_{short_id}"
    return full, display_prefix, hash_token(full)


class SessionSigner:
    """Signed session cookies and CSRF tokens using itsdangerous."""

    def __init__(self, secret: str) -> None:
        self._session = URLSafeTimedSerializer(secret, salt="lux-admin-session")
        self._csrf = URLSafeTimedSerializer(secret, salt="lux-csrf-token")

    def create_session_cookie(self, username: str = "admin", role: str = "admin", *, session_version: int = 1) -> str:
        return self._session.dumps({"u": username, "r": role, "sv": int(session_version), "n": secrets.token_hex(8)})

    def verify_session_cookie_data(
        self, cookie: str | None, max_age: int = 86400 * 7
    ) -> tuple[str, str, int | None] | None:
        if not cookie:
            return None
        try:
            data = self._session.loads(cookie, max_age=max_age)
            sv_raw = data.get("sv")
            sv = int(sv_raw) if sv_raw is not None else None
            return str(data.get("u", "admin")), str(data.get("r", "admin")), sv
        except (BadSignature, SignatureExpired, TypeError, ValueError):
            return None

    def verify_session_cookie_full(self, cookie: str | None, max_age: int = 86400 * 7) -> tuple[str, str] | None:
        res = self.verify_session_cookie_data(cookie, max_age=max_age)
        return (res[0], res[1]) if res else None

    def verify_session_cookie(self, cookie: str | None, max_age: int = 86400 * 7) -> str | None:
        res = self.verify_session_cookie_full(cookie, max_age=max_age)
        return res[0] if res else None

    def create_csrf_token(self, session_marker: str) -> str:
        return self._csrf.dumps({"s": session_marker})

    def verify_csrf_token(self, token: str | None, session_marker: str, max_age: int = 86400) -> bool:
        if not token:
            return False
        try:
            data = self._csrf.loads(token, max_age=max_age)
            return secrets.compare_digest(str(data.get("s", "")), session_marker)
        except (BadSignature, SignatureExpired):
            return False


@dataclass
class _RateRecord:
    failures: int = 0
    locked_until: float = 0.0
    last_seen: float = 0.0


class LoginRateLimiter:
    """Bounded per-(IP, username) exponential backoff rate limiter for login."""

    def __init__(
        self,
        max_free_attempts: int = 5,
        base_lock_seconds: float = 15.0,
        max_entries: int = 4096,
        entry_ttl: float = 3600.0,
    ) -> None:
        self._max_free = max_free_attempts
        self._base_lock = base_lock_seconds
        self._max_entries = max_entries
        self._entry_ttl = entry_ttl
        self._records: dict[str, _RateRecord] = {}

    @staticmethod
    def _make_key(ip: str, username: str = "") -> str:
        clean_ip = (ip or "unknown").strip()
        clean_user = (username or "").strip().lower()
        return f"{clean_ip}|{clean_user}" if clean_user else clean_ip

    def _evict_if_needed(self, now: float) -> None:
        if len(self._records) <= self._max_entries:
            return
        stale = [k for k, rec in self._records.items() if now - rec.last_seen > self._entry_ttl and rec.locked_until <= now]
        for k in stale:
            self._records.pop(k, None)
        if len(self._records) > self._max_entries:
            oldest = sorted(self._records.items(), key=lambda kv: kv[1].last_seen)[: len(self._records) - self._max_entries]
            for k, _ in oldest:
                self._records.pop(k, None)

    def check_retry_after(self, ip: str, username: str = "") -> int:
        rec = self._records.get(self._make_key(ip, username))
        if not rec:
            return 0
        remaining = rec.locked_until - time.monotonic()
        return max(0, int(remaining)) if remaining > 0 else 0

    def record_failure(self, ip: str, username: str = "") -> int:
        now = time.monotonic()
        key = self._make_key(ip, username)
        rec = self._records.setdefault(key, _RateRecord())
        rec.failures += 1
        rec.last_seen = now
        self._evict_if_needed(now)
        if rec.failures >= self._max_free:
            exponent = min(rec.failures - self._max_free, 6)
            lock_secs = self._base_lock * (2**exponent)
            rec.locked_until = now + lock_secs
            return int(lock_secs)
        return 0

    def record_success(self, ip: str, username: str = "") -> None:
        self._records.pop(self._make_key(ip, username), None)


class OneTimeSecretStore:
    """Short-lived in-memory store for Post/Redirect/Get one-time token display."""

    def __init__(self, ttl_seconds: int = 120) -> None:
        self._ttl = ttl_seconds
        self._items: dict[str, tuple[float, str, dict[str, str]]] = {}

    def put(self, payload: dict[str, str], *, owner: str = "") -> str:
        self._prune()
        key = secrets.token_urlsafe(16)
        self._items[key] = (time.monotonic() + self._ttl, owner, payload)
        return key

    def pop(self, key: str | None, *, owner: str | None = None) -> dict[str, str] | None:
        self._prune()
        if not key:
            return None
        entry = self._items.get(key)
        if not entry:
            return None
        _, entry_owner, payload = entry
        if entry_owner and owner is not None and entry_owner != owner:
            return None
        self._items.pop(key, None)
        return payload

    def _prune(self) -> None:
        now = time.monotonic()
        expired = [k for k, (exp, _, _) in self._items.items() if exp <= now]
        for k in expired:
            self._items.pop(k, None)
