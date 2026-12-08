"""Environment configuration and persistent secret bootstrap for qr_app."""

from __future__ import annotations

import ipaddress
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
    trusted_proxy_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    admin_password_from_env: bool = False
    secrets_mtime_ns: int = 0
    session_ttl_seconds: int = 12 * 3600
    max_upload_bytes: int = 10 * 1024 * 1024
    log_level: str = "INFO"
    log_max_rows: int = 50_000
    log_retention_days: int = 90


def _parse_trusted_proxy_networks(
    entries: tuple[str, ...],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse trusted proxy IP/CIDR strings into network objects."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in entries:
        if not entry:
            continue
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return tuple(nets)


def _write_secrets_file(path: Path, data: dict[str, str]) -> None:
    """Atomically write secrets JSON with 0o600 permissions from creation."""
    payload = json.dumps(data, indent=2).encode("utf-8")
    tmp_path = path.parent / f".secrets.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            view = memoryview(payload)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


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
    elif secrets_path.exists():
        try:
            os.chmod(secrets_path, 0o600)
        except OSError:
            pass

    trusted_proxies = tuple(
        p.strip() for p in os.environ.get("TRUSTED_PROXIES", "127.0.0.1,::1").split(",") if p.strip()
    )
    try:
        secrets_mtime_ns = secrets_path.stat().st_mtime_ns if secrets_path.exists() else 0
    except OSError:
        secrets_mtime_ns = 0

    raw_log_level = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
    log_level = raw_log_level if raw_log_level in {"DEBUG", "INFO", "WARNING", "ERROR"} else "INFO"

    try:
        log_max_rows = max(10, min(500_000, int(os.environ.get("LOG_MAX_ROWS", "50000").strip())))
    except ValueError:
        log_max_rows = 50_000

    try:
        log_retention_days = max(1, min(3650, int(os.environ.get("LOG_RETENTION_DAYS", "90").strip())))
    except ValueError:
        log_retention_days = 90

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
        trusted_proxies=trusted_proxies,
        trusted_proxy_networks=_parse_trusted_proxy_networks(trusted_proxies),
        strict_public_url=os.environ.get("STRICT_PUBLIC_URL", "0").strip() == "1",
        hmac_secret=hmac_secret,
        admin_password_hash=admin_hash,
        admin_password_from_env=bool(env_pass),
        secrets_mtime_ns=secrets_mtime_ns,
        log_level=log_level,
        log_max_rows=log_max_rows,
        log_retention_days=log_retention_days,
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
    try:
        cfg.secrets_mtime_ns = cfg.secrets_path.stat().st_mtime_ns
    except OSError:
        pass


def get_admin_password_hash(cfg: AppConfig) -> str:
    """Return active admin password hash, reloading from .secrets.json if updated on disk."""
    if not cfg.admin_password_from_env and cfg.secrets_path.exists():
        try:
            st_mtime_ns = cfg.secrets_path.stat().st_mtime_ns
            if st_mtime_ns != cfg.secrets_mtime_ns:
                stored = json.loads(cfg.secrets_path.read_text(encoding="utf-8"))
                disk_hash = stored.get("admin_password_hash")
                if isinstance(disk_hash, str) and disk_hash:
                    cfg.admin_password_hash = disk_hash
                    cfg.secrets_mtime_ns = st_mtime_ns
        except (OSError, ValueError):
            pass
    return cfg.admin_password_hash
