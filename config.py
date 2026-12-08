"""Environment configuration and persistent secret bootstrap for qr_app."""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from security import hash_secret


@dataclass
class AppConfig:
    data_dir: Path
    db_path: Path
    uploads_dir: Path
    secrets_path: Path
    public_url: str
    host: str
    port: int
    trust_proxy: bool
    trust_cloudflare: bool
    trusted_proxies: tuple[str, ...]
    strict_public_url: bool
    hmac_secret: str
    admin_password_hash: str
    session_ttl_seconds: int = 12 * 3600
    max_upload_bytes: int = 10 * 1024 * 1024


def _write_secrets_file(path: Path, data: dict[str, str]) -> None:
    """Atomically write secrets JSON with 0o600 permissions from creation."""
    payload = json.dumps(data, indent=2).encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_config(data_dir_override: str | Path | None = None) -> AppConfig:
    """Load runtime config from env and bootstrap DATA_DIR/.secrets.json on first run."""
    base_dir = Path(__file__).resolve().parent
    data_dir = Path(data_dir_override or os.environ.get("DATA_DIR", str(base_dir / "data"))).resolve()
    uploads_dir = data_dir / "uploads"
    data_dir.mkdir(parents=True, exist_ok=True)
    uploads_dir.mkdir(parents=True, exist_ok=True)
    for d in (data_dir, uploads_dir):
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass

    db_path = data_dir / "vault.db"
    secrets_path = data_dir / ".secrets.json"

    env_hmac = os.environ.get("HMAC_SECRET", "").strip()
    env_pass = os.environ.get("ADMIN_PASSWORD", "").strip()

    stored: dict[str, str] = {}
    if secrets_path.exists():
        stored = json.loads(secrets_path.read_text(encoding="utf-8"))

    changed = False
    hmac_secret = env_hmac or stored.get("hmac_secret", "")
    if not hmac_secret:
        hmac_secret = secrets.token_hex(32)
        stored["hmac_secret"] = hmac_secret
        changed = True

    if env_pass:
        admin_hash = hash_secret(env_pass)
    elif stored.get("admin_password_hash"):
        admin_hash = stored["admin_password_hash"]
    else:
        initial_pw = secrets.token_urlsafe(12)
        admin_hash = hash_secret(initial_pw)
        stored["admin_password_hash"] = admin_hash
        changed = True
        print("=" * 64)
        print("FIRST-RUN INITIAL ADMIN PASSWORD (save this now!):")
        print(f"  Password: {initial_pw}")
        print(f"  (Change anytime with: python app.py --set-password)")
        print("=" * 64)

    if changed or not secrets_path.exists():
        _write_secrets_file(secrets_path, stored)

    return AppConfig(
        data_dir=data_dir,
        db_path=db_path,
        uploads_dir=uploads_dir,
        secrets_path=secrets_path,
        public_url=os.environ.get("PUBLIC_URL", "https://scan.poopmaster.org").strip().rstrip("/"),
        host=os.environ.get("HOST", "127.0.0.1").strip(),
        port=int(os.environ.get("PORT", "8080")),
        trust_proxy=os.environ.get("TRUST_PROXY", "0").strip() == "1",
        trust_cloudflare=os.environ.get("TRUST_CLOUDFLARE", "0").strip() == "1",
        trusted_proxies=tuple(
            p.strip() for p in os.environ.get("TRUSTED_PROXIES", "127.0.0.1,::1").split(",") if p.strip()
        ),
        strict_public_url=os.environ.get("STRICT_PUBLIC_URL", "0").strip() == "1",
        hmac_secret=hmac_secret,
        admin_password_hash=admin_hash,
    )


def update_admin_password(cfg: AppConfig, new_password: str) -> None:
    """Persist a new scrypt-hashed admin password into .secrets.json."""
    if len(new_password) < 12:
        raise ValueError("Password must be at least 12 characters.")
    if len(new_password) > 256:
        raise ValueError("Password must be at most 256 characters.")
    stored = {}
    if cfg.secrets_path.exists():
        stored = json.loads(cfg.secrets_path.read_text(encoding="utf-8"))
    stored["hmac_secret"] = stored.get("hmac_secret") or cfg.hmac_secret
    new_hash = hash_secret(new_password)
    stored["admin_password_hash"] = new_hash
    _write_secrets_file(cfg.secrets_path, stored)
    cfg.admin_password_hash = new_hash
