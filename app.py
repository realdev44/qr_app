"""Self-hosted Dual-Layer QR Messaging server (aiohttp + SQLite + local disk)."""

from __future__ import annotations

import argparse
import asyncio
import copy
import getpass
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from aiohttp import web
from PIL import Image, ImageOps

Image.MAX_IMAGE_PIXELS = 25_000_000

# Ensure sibling imports work whether launched from repo root or qr_app/
APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from config import AppConfig, get_admin_password_hash, load_config, update_admin_password
from db import VaultDB
from qr_gen import COLOR_PALETTES, list_palette_options, render_dual_qr_png_bytes, render_dual_qr_svg_str
from security import (
    _UUID_RE,
    RateLimiter,
    hash_secret,
    hash_session_token,
    mint_signed_key,
    sanitize_document,
    sign_media_token,
    validate_public_url,
    verify_media_token,
    verify_secret,
    verify_signed_key,
)

COOKIE_NAME = "qr_admin_session"
logger = logging.getLogger("qr_app")


def _parse_ip(raw: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not raw:
        return None
    try:
        addr = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def _ip_in_trusted_proxies(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    cfg: AppConfig,
) -> bool:
    if addr is None:
        return False
    return any(addr.version == net.version and addr in net for net in cfg.trusted_proxy_networks)


def _is_trusted_proxy(request: web.Request, cfg: AppConfig) -> bool:
    return bool(cfg.trust_proxy and _ip_in_trusted_proxies(_parse_ip(request.remote), cfg))


def _get_client_ip(request: web.Request, cfg: AppConfig) -> str:
    peer_ip = _parse_ip(request.remote)
    peer = str(peer_ip) if peer_ip else (request.remote or "unknown")
    if _is_trusted_proxy(request, cfg):
        if cfg.trust_cloudflare:
            cf_addr = _parse_ip(request.headers.get("CF-Connecting-IP"))
            if cf_addr is not None:
                return str(cf_addr)
        xff = request.headers.get("X-Forwarded-For")
        if xff:
            valid_hops = [hop for raw in xff.split(",") if (hop := _parse_ip(raw)) is not None]
            for hop in reversed(valid_hops):
                if not _ip_in_trusted_proxies(hop, cfg):
                    return str(hop)
            if valid_hops:
                return str(valid_hops[0])
    return peer


async def _read_json_object(request: web.Request, max_bytes: int) -> tuple[dict[str, Any] | None, web.Response | None]:
    if request.content_length is not None and request.content_length > max_bytes:
        return None, web.json_response({"ok": False, "error": "Payload too large"}, status=413)
    buf = bytearray()
    while True:
        chunk = await request.content.read(8192)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return None, web.json_response({"ok": False, "error": "Payload too large"}, status=413)
    try:
        body = json.loads(buf.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None, web.json_response({"ok": False, "error": "Invalid JSON body"}, status=400)
    if not isinstance(body, dict):
        return None, web.json_response({"ok": False, "error": "Invalid JSON body"}, status=400)
    return body, None


async def _strip_server_header(_request: web.Request, response: web.StreamResponse) -> None:
    response.headers.pop("Server", None)


def _is_https_request(request: web.Request, cfg: AppConfig) -> bool:
    if request.secure:
        return True
    if _is_trusted_proxy(request, cfg):
        proto = request.headers.get("X-Forwarded-Proto", "").lower()
        if proto == "https":
            return True
    return False


def _is_admin_authenticated(request: web.Request, db: VaultDB) -> bool:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return False
    return db.has_valid_session(hash_session_token(token))


def _parse_optional_int(val: Any) -> int | None:
    if val is None or val == "" or val == 0:
        return None
    n = int(val)
    return n if n > 0 else None


def _attach_media_urls(doc: dict[str, Any], hmac_secret: str, admin_mode: bool = False) -> dict[str, Any]:
    out = copy.deepcopy(doc)
    for blk in out.get("blocks", []):
        if blk.get("type") == "image" and blk.get("media_id"):
            mid = blk["media_id"]
            if admin_mode:
                blk["media_url"] = f"/api/media/{mid}"
            else:
                tok, exp = sign_media_token(mid, hmac_secret, ttl_seconds=900)
                blk["media_url"] = f"/api/media/{mid}?token={tok}&exp={exp}"
    return out


_STATIC_ASSET_RE = re.compile(
    r'(/static/(?:js|css)/[A-Za-z0-9_.-]+?\.(?:js|css))(?:\?v=[A-Za-z0-9_.-]+)?'
)


def _compute_static_version(static_dir: Path) -> str:
    """Return a deterministic content hash for static assets."""
    digest = hashlib.sha256()
    if static_dir.exists():
        for p in sorted(static_dir.rglob("*")):
            if p.is_file():
                digest.update(p.relative_to(static_dir).as_posix().encode("utf-8"))
                digest.update(b"\0")
                digest.update(p.read_bytes())
                digest.update(b"\0")
    return digest.hexdigest()[:12]


def _render_template_html(template_name: str, asset_version: str) -> str:
    """Load an HTML template and append the active asset version hash."""
    html = (APP_DIR / "templates" / template_name).read_text(encoding="utf-8")
    return _STATIC_ASSET_RE.sub(rf"\1?v={asset_version}", html)


# ---------------------------------------------------------------------------
# Middlewares
# ---------------------------------------------------------------------------
@web.middleware
async def security_headers_middleware(request: web.Request, handler) -> web.StreamResponse:
    try:
        resp = await handler(request)
    except web.HTTPException as ex:
        resp = ex
    except Exception:
        logger.exception("Unhandled error on %s", request.path)
        resp = web.json_response({"ok": False, "error": "Internal server error"}, status=500)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' blob: data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'",
    )
    cfg: AppConfig = request.app["cfg"]
    if _is_https_request(request, cfg):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith("/admin") or request.path.startswith("/api/admin") or request.path == "/api/scan":
        resp.headers["Cache-Control"] = "no-store"
    elif request.path == "/":
        resp.headers.setdefault("Cache-Control", "no-cache")
    elif request.path.startswith("/static/"):
        if request.query.get("v") == request.app.get("asset_version"):
            resp.headers.setdefault("Cache-Control", "public, max-age=31536000, immutable")
        else:
            resp.headers.setdefault("Cache-Control", "no-cache")
    if request.path.startswith("/admin") or request.path.startswith("/api/admin"):
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


@web.middleware
async def admin_guard_middleware(request: web.Request, handler) -> web.StreamResponse:
    if request.path.startswith("/api/admin/"):
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if request.headers.get("X-Requested-With") not in ("XMLHttpRequest", "fetch"):
                return web.json_response({"ok": False, "error": "Missing CSRF header"}, status=403)
        if request.path not in ("/api/admin/login", "/api/admin/session"):
            db: VaultDB = request.app["db"]
            if not _is_admin_authenticated(request, db):
                return web.json_response({"ok": False, "error": "Unauthorized"}, status=401)
    return await handler(request)


# ---------------------------------------------------------------------------
# Public Routes
# ---------------------------------------------------------------------------
async def handle_index(request: web.Request) -> web.Response:
    html = _render_template_html("index.html", request.app["asset_version"])
    return web.Response(text=html, content_type="text/html")


async def handle_health(_request: web.Request) -> web.Response:
    return web.json_response({"status": "ok"})


async def handle_scan(request: web.Request) -> web.Response:
    cfg: AppConfig = request.app["cfg"]
    db: VaultDB = request.app["db"]
    limiter: RateLimiter = request.app["limiter"]
    ip = _get_client_ip(request, cfg)

    allowed, retry = limiter.check_and_hit("scan", ip, limit=30, window_seconds=60)
    if not allowed:
        return web.json_response(
            {"ok": False, "error": f"Too many scans. Please wait {retry}s."},
            status=429,
        )

    body, err_resp = await _read_json_object(request, max_bytes=4096)
    if err_resp is not None or body is None:
        return err_resp

    for field in ("hidden_key", "public_url", "pin"):
        val = body.get(field)
        if val is not None and not isinstance(val, str):
            return web.json_response({"ok": False, "error": f"{field} must be a string"}, status=400)

    hidden_key = (body.get("hidden_key") or "").strip()
    public_url = (body.get("public_url") or "").strip()
    pin = (body.get("pin") or "").strip()

    msg_id = verify_signed_key(hidden_key, cfg.hmac_secret)
    if not msg_id:
        return web.json_response(
            {"ok": False, "code": "invalid_signature", "error": "Not an official signed secret QR code."},
            status=404,
        )

    if cfg.strict_public_url:
        expected_host = urlparse(cfg.public_url).netloc.lower()
        got_host = urlparse(public_url).netloc.lower() if public_url else ""
        if not expected_host or got_host != expected_host:
            return web.json_response(
                {"ok": False, "code": "wrong_domain", "error": "QR code belongs to a different domain."},
                status=403,
            )

    raw_row = db.get_message_raw(msg_id)
    now = int(time.time())
    if not raw_row:
        return web.json_response({"ok": False, "code": "not_found", "error": "Secret message not found."}, status=404)
    if raw_row["revoked"]:
        return web.json_response({"ok": False, "code": "revoked", "error": "This QR message has been revoked."}, status=410)
    if raw_row["expires_at"] is not None and raw_row["expires_at"] <= now:
        return web.json_response({"ok": False, "code": "expired", "error": "This QR message has expired."}, status=410)
    if raw_row["max_scans"] is not None and raw_row["scan_count"] >= raw_row["max_scans"]:
        return web.json_response(
            {"ok": False, "code": "exhausted", "error": "This message has reached its maximum view limit."},
            status=410,
        )

    if raw_row["pin_hash"]:
        blocked, pin_retry = limiter.is_blocked("pin", f"{ip}:{msg_id}", limit=8, window_seconds=600)
        msg_blocked, msg_retry = limiter.is_blocked("pin_msg", msg_id, limit=20, window_seconds=900)
        if blocked or msg_blocked:
            retry_wait = max(pin_retry, msg_retry)
            return web.json_response(
                {"ok": False, "code": "pin_locked", "error": f"Too many wrong PINs. Wait {retry_wait}s."},
                status=429,
            )
        if not pin:
            return web.json_response(
                {"ok": False, "pin_required": True},
                status=200,
            )
        limiter.record_failure("pin", f"{ip}:{msg_id}", window_seconds=600)
        limiter.record_failure("pin_msg", msg_id, window_seconds=900)
        if len(pin) > 128 or not await asyncio.to_thread(verify_secret, pin, raw_row["pin_hash"]):
            return web.json_response({"ok": False, "code": "wrong_pin", "error": "Incorrect PIN."}, status=403)
        limiter.reset("pin", f"{ip}:{msg_id}")
        limiter.reset("pin_msg", msg_id)

    status, msg = db.try_consume_scan(msg_id)
    if status != "ok" or msg is None:
        return web.json_response({"ok": False, "code": status, "error": "This message is no longer available."}, status=410)

    doc_with_urls = _attach_media_urls(msg["doc"], cfg.hmac_secret, admin_mode=False)
    remaining = None if msg["max_scans"] is None else max(0, msg["max_scans"] - msg["scan_count"])
    return web.json_response({
        "ok": True,
        "doc": doc_with_urls,
        "meta": {
            "scan_count": msg["scan_count"],
            "max_scans": msg["max_scans"],
            "remaining_scans": remaining,
            "expires_at": msg["expires_at"],
        },
    })


async def handle_media(request: web.Request) -> web.StreamResponse:
    cfg: AppConfig = request.app["cfg"]
    db: VaultDB = request.app["db"]
    media_id = request.match_info["media_id"]

    is_admin = _is_admin_authenticated(request, db)
    tok = request.query.get("token", "")
    exp = request.query.get("exp", "")
    if not is_admin and not verify_media_token(media_id, tok, exp, cfg.hmac_secret):
        return web.json_response({"ok": False, "error": "Forbidden"}, status=403)

    if not _UUID_RE.match(media_id):
        return web.json_response({"ok": False, "error": "Media not found"}, status=404)

    rec = db.get_media(media_id)
    if not rec:
        return web.json_response({"ok": False, "error": "Media not found"}, status=404)

    uploads_root = cfg.uploads_dir.resolve()
    file_path = (uploads_root / rec["filename"]).resolve()
    if not file_path.is_relative_to(uploads_root) or not file_path.exists():
        return web.json_response({"ok": False, "error": "File missing"}, status=404)

    return web.FileResponse(
        file_path,
        headers={"Content-Type": rec["mime"], "Cache-Control": "private, no-store"},
    )


# ---------------------------------------------------------------------------
# Hidden Admin Routes
# ---------------------------------------------------------------------------
async def handle_admin_page(request: web.Request) -> web.Response:
    html = _render_template_html("admin.html", request.app["asset_version"])
    return web.Response(text=html, content_type="text/html")


async def handle_admin_session(request: web.Request) -> web.Response:
    cfg: AppConfig = request.app["cfg"]
    db: VaultDB = request.app["db"]
    authed = _is_admin_authenticated(request, db)
    payload: dict[str, Any] = {"authenticated": authed}
    if authed:
        payload["public_url"] = cfg.public_url
        payload["palettes"] = list_palette_options()
    return web.json_response(payload)


async def handle_admin_login(request: web.Request) -> web.Response:
    cfg: AppConfig = request.app["cfg"]
    db: VaultDB = request.app["db"]
    limiter: RateLimiter = request.app["limiter"]
    ip = _get_client_ip(request, cfg)

    blocked, retry = limiter.is_blocked("admin_login", ip, limit=5, window_seconds=900)
    if blocked:
        return web.json_response(
            {"ok": False, "error": f"Too many failed logins. Try again in {retry}s."},
            status=429,
        )

    body, err_resp = await _read_json_object(request, max_bytes=4096)
    if err_resp is not None or body is None:
        return err_resp

    pw_val = body.get("password")
    if pw_val is not None and not isinstance(pw_val, str):
        return web.json_response({"ok": False, "error": "password must be a string"}, status=400)
    pw = pw_val or ""

    allowed, retry = limiter.check_and_hit("admin_login", ip, limit=5, window_seconds=900)
    if not allowed:
        return web.json_response(
            {"ok": False, "error": f"Too many failed logins. Try again in {retry}s."},
            status=429,
        )

    if not pw or len(pw) > 256:
        return web.json_response({"ok": False, "error": "Invalid password"}, status=401)

    ok = await asyncio.to_thread(verify_secret, pw, get_admin_password_hash(cfg))
    if not ok:
        return web.json_response({"ok": False, "error": "Invalid password"}, status=401)

    limiter.reset("admin_login", ip)
    old_tok = request.cookies.get(COOKIE_NAME)
    if old_tok:
        db.delete_session(hash_session_token(old_tok))
    raw_token = secrets.token_urlsafe(32)
    db.create_session(hash_session_token(raw_token), cfg.session_ttl_seconds)

    resp = web.json_response({"ok": True, "public_url": cfg.public_url, "palettes": list_palette_options()})
    resp.set_cookie(
        COOKIE_NAME,
        raw_token,
        max_age=cfg.session_ttl_seconds,
        httponly=True,
        samesite="Strict",
        secure=_is_https_request(request, cfg),
        path="/",
    )
    return resp


async def handle_admin_logout(request: web.Request) -> web.Response:
    cfg: AppConfig = request.app["cfg"]
    db: VaultDB = request.app["db"]
    tok = request.cookies.get(COOKIE_NAME)
    if tok:
        db.delete_session(hash_session_token(tok))
    resp = web.json_response({"ok": True})
    resp.del_cookie(
        COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="Strict",
        secure=_is_https_request(request, cfg),
    )
    return resp


async def handle_admin_list_messages(request: web.Request) -> web.Response:
    cfg: AppConfig = request.app["cfg"]
    db: VaultDB = request.app["db"]
    msgs = db.list_messages()
    for m in msgs:
        m["doc"] = _attach_media_urls(m["doc"], cfg.hmac_secret, admin_mode=True)
    return web.json_response({"ok": True, "messages": msgs})


async def handle_admin_get_message(request: web.Request) -> web.Response:
    cfg: AppConfig = request.app["cfg"]
    db: VaultDB = request.app["db"]
    msg = db.get_message(request.match_info["id"])
    if not msg:
        return web.json_response({"ok": False, "error": "Not found"}, status=404)
    msg["doc"] = _attach_media_urls(msg["doc"], cfg.hmac_secret, admin_mode=True)
    return web.json_response({"ok": True, "message": msg})


async def handle_admin_create_message(request: web.Request) -> web.Response:
    cfg: AppConfig = request.app["cfg"]
    db: VaultDB = request.app["db"]
    body, err_resp = await _read_json_object(request, max_bytes=512 * 1024)
    if err_resp is not None or body is None:
        return err_resp
    try:
        doc = sanitize_document(body.get("doc", {}))
        public_url = validate_public_url(body.get("public_url") or "", cfg.public_url)
        max_scans = _parse_optional_int(body.get("max_scans"))
        expires_at = _parse_optional_int(body.get("expires_at"))
        pin_raw = str(body.get("pin", "")).strip()
        if len(pin_raw) > 128:
            raise ValueError("PIN must be at most 128 characters.")
    except ValueError as exc:
        return web.json_response({"ok": False, "error": str(exc)}, status=400)
    except Exception:
        return web.json_response({"ok": False, "error": "Invalid request payload"}, status=400)

    palette = str(body.get("palette") or "sweet_crimson_cobalt").strip()
    if palette not in COLOR_PALETTES:
        palette = "sweet_crimson_cobalt"

    pin_hash = await asyncio.to_thread(hash_secret, pin_raw) if pin_raw else None

    msg_id, signed_key = mint_signed_key(cfg.hmac_secret)
    while db.get_message_raw(msg_id) is not None:
        msg_id, signed_key = mint_signed_key(cfg.hmac_secret)

    msg = db.create_message(msg_id, signed_key, public_url, palette, doc, pin_hash, max_scans, expires_at)
    msg["doc"] = _attach_media_urls(msg["doc"], cfg.hmac_secret, admin_mode=True)
    return web.json_response({"ok": True, "message": msg}, status=201)


async def handle_admin_update_message(request: web.Request) -> web.Response:
    cfg: AppConfig = request.app["cfg"]
    db: VaultDB = request.app["db"]
    msg_id = request.match_info["id"]
    body, err_resp = await _read_json_object(request, max_bytes=512 * 1024)
    if err_resp is not None or body is None:
        return err_resp
    try:
        doc = sanitize_document(body.get("doc", {}))
        public_url = validate_public_url(body.get("public_url") or "", cfg.public_url)
        max_scans = _parse_optional_int(body.get("max_scans"))
        expires_at = _parse_optional_int(body.get("expires_at"))
        pin_raw = str(body.get("pin", "")).strip()
        if len(pin_raw) > 128:
            raise ValueError("PIN must be at most 128 characters.")
    except ValueError as exc:
        return web.json_response({"ok": False, "error": str(exc)}, status=400)
    except Exception:
        return web.json_response({"ok": False, "error": "Invalid request payload"}, status=400)

    palette = str(body.get("palette") or "sweet_crimson_cobalt").strip()
    if palette not in COLOR_PALETTES:
        palette = "sweet_crimson_cobalt"

    clear_pin = bool(body.get("clear_pin", False))
    pin_hash = await asyncio.to_thread(hash_secret, pin_raw) if pin_raw else None
    revoked = bool(body.get("revoked", False))

    msg = db.update_message(msg_id, public_url, palette, doc, pin_hash, clear_pin, max_scans, expires_at, revoked)
    if not msg:
        return web.json_response({"ok": False, "error": "Not found"}, status=404)
    msg["doc"] = _attach_media_urls(msg["doc"], cfg.hmac_secret, admin_mode=True)
    return web.json_response({"ok": True, "message": msg})


async def handle_admin_delete_message(request: web.Request) -> web.Response:
    db: VaultDB = request.app["db"]
    ok = db.delete_message(request.match_info["id"])
    if not ok:
        return web.json_response({"ok": False, "error": "Not found"}, status=404)
    return web.json_response({"ok": True})


def _process_uploaded_image(raw_bytes: bytes) -> tuple[bytes, str, str, int, int]:
    """Validate, strip EXIF, resize, and re-encode an uploaded image."""
    with Image.open(io.BytesIO(raw_bytes)) as im:
        if im.format not in {"JPEG", "PNG", "WEBP", "GIF"}:
            raise ValueError("Unsupported image format")
        im.verify()
    with Image.open(io.BytesIO(raw_bytes)) as im2:
        im_fixed = ImageOps.exif_transpose(im2)
        has_alpha = im_fixed.mode in ("RGBA", "LA") or ("transparency" in im_fixed.info)
        if has_alpha:
            im_clean = im_fixed.convert("RGBA")
            out_fmt, ext, mime = "PNG", "png", "image/png"
        else:
            im_clean = im_fixed.convert("RGB")
            out_fmt, ext, mime = "JPEG", "jpg", "image/jpeg"

        im_clean.thumbnail((1600, 1600), Image.Resampling.LANCZOS)
        w, h = im_clean.size
        out_buf = io.BytesIO()
        if out_fmt == "JPEG":
            im_clean.save(out_buf, format="JPEG", quality=88, optimize=True)
        else:
            im_clean.save(out_buf, format="PNG", optimize=True)
        return out_buf.getvalue(), ext, mime, w, h


async def handle_admin_upload(request: web.Request) -> web.Response:
    cfg: AppConfig = request.app["cfg"]
    db: VaultDB = request.app["db"]

    try:
        reader = await request.multipart()
    except Exception:
        return web.json_response({"ok": False, "error": "Expected multipart/form-data"}, status=400)
    field = await reader.next()
    while field is not None and field.name != "file":
        field = await reader.next()
    if field is None:
        return web.json_response({"ok": False, "error": "Missing file field"}, status=400)

    raw_chunks = bytearray()
    while True:
        chunk = await field.read_chunk(65536)
        if not chunk:
            break
        raw_chunks.extend(chunk)
        if len(raw_chunks) > cfg.max_upload_bytes:
            return web.json_response({"ok": False, "error": "Image exceeds 10MB limit"}, status=413)

    try:
        out_bytes, ext, mime, w, h = await asyncio.to_thread(_process_uploaded_image, bytes(raw_chunks))
    except Exception:
        return web.json_response({"ok": False, "error": "Invalid or unsupported image file"}, status=400)

    media_id = uuid.uuid4().hex
    filename = f"{media_id}.{ext}"
    dest = cfg.uploads_dir / filename
    tmp_dest = cfg.uploads_dir / f".upload.{media_id}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp_dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            view = memoryview(out_bytes)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
        finally:
            os.close(fd)
        try:
            os.chmod(tmp_dest, 0o600)
        except OSError:
            pass
        os.replace(tmp_dest, dest)
    except BaseException:
        try:
            tmp_dest.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    db.save_media(media_id, filename, mime, w, h, len(out_bytes))

    return web.json_response({
        "ok": True,
        "media_id": media_id,
        "url": f"/api/media/{media_id}",
        "width": w,
        "height": h,
    })


async def handle_admin_qr_png(request: web.Request) -> web.Response:
    db: VaultDB = request.app["db"]
    msg = db.get_message(request.match_info["id"])
    if not msg:
        return web.json_response({"ok": False, "error": "Not found"}, status=404)
    png_bytes = await asyncio.to_thread(render_dual_qr_png_bytes, msg["public_url"], msg["signed_key"], msg["palette"])
    headers = {"Cache-Control": "no-store"}
    if request.query.get("download") == "1":
        headers["Content-Disposition"] = f'attachment; filename="secret_qr_{msg["id"]}.png"'
    return web.Response(body=png_bytes, content_type="image/png", headers=headers)


async def handle_admin_qr_svg(request: web.Request) -> web.Response:
    db: VaultDB = request.app["db"]
    msg = db.get_message(request.match_info["id"])
    if not msg:
        return web.json_response({"ok": False, "error": "Not found"}, status=404)
    svg_str = await asyncio.to_thread(render_dual_qr_svg_str, msg["public_url"], msg["signed_key"], msg["palette"])
    headers = {
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; sandbox",
    }
    if request.query.get("download") == "1":
        headers["Content-Disposition"] = f'attachment; filename="secret_qr_{msg["id"]}.svg"'
    return web.Response(text=svg_str, content_type="image/svg+xml", headers=headers)


# ---------------------------------------------------------------------------
# App Factory & Entrypoint
# ---------------------------------------------------------------------------
def create_app(cfg: AppConfig | None = None) -> web.Application:
    if cfg is None:
        cfg = load_config()
    db = VaultDB(cfg.db_path, cfg.uploads_dir)
    app = web.Application(
        middlewares=[security_headers_middleware, admin_guard_middleware],
        client_max_size=cfg.max_upload_bytes + 1024 * 1024,
    )
    app.on_response_prepare.append(_strip_server_header)
    app["cfg"] = cfg
    app["db"] = db
    app["limiter"] = RateLimiter()
    app["asset_version"] = _compute_static_version(APP_DIR / "static")

    app.router.add_get("/", handle_index)
    app.router.add_get("/api/health", handle_health)
    app.router.add_post("/api/scan", handle_scan)
    app.router.add_get("/api/media/{media_id}", handle_media)

    app.router.add_get("/admin", handle_admin_page)
    app.router.add_get("/api/admin/session", handle_admin_session)
    app.router.add_post("/api/admin/login", handle_admin_login)
    app.router.add_post("/api/admin/logout", handle_admin_logout)
    app.router.add_get("/api/admin/messages", handle_admin_list_messages)
    app.router.add_post("/api/admin/messages", handle_admin_create_message)
    app.router.add_get("/api/admin/messages/{id}", handle_admin_get_message)
    app.router.add_put("/api/admin/messages/{id}", handle_admin_update_message)
    app.router.add_delete("/api/admin/messages/{id}", handle_admin_delete_message)
    app.router.add_post("/api/admin/upload", handle_admin_upload)
    app.router.add_get("/api/admin/messages/{id}/qr.png", handle_admin_qr_png)
    app.router.add_get("/api/admin/messages/{id}/qr.svg", handle_admin_qr_svg)

    app.router.add_static("/static", APP_DIR / "static", show_index=False)
    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Self-hosted Dual-Layer QR Messaging Server")
    parser.add_argument("--set-password", action="store_true", help="Set a new admin password and exit")
    args = parser.parse_args()

    cfg = load_config()
    if args.set_password:
        pw1 = getpass.getpass("New admin password (min 12 chars): ")
        pw2 = getpass.getpass("Confirm admin password: ")
        if pw1 != pw2:
            print("Passwords do not match.", file=sys.stderr)
            sys.exit(1)
        update_admin_password(cfg, pw1)
        cleared = VaultDB(cfg.db_path, cfg.uploads_dir).delete_all_sessions()
        print(f"Admin password updated successfully. Revoked {cleared} active session(s).")
        return

    print(f"Starting Dual-Layer QR Server at http://{cfg.host}:{cfg.port} (PUBLIC_URL={cfg.public_url})")
    web.run_app(create_app(cfg), host=cfg.host, port=cfg.port)


if __name__ == "__main__":
    main()
