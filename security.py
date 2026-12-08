"""Cryptographic helpers, rate limiting, signed keys/media tokens, and strict doc sanitization."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from collections import defaultdict, deque
from typing import Any
from urllib.parse import urlparse

# Unambiguous Base32 alphabet (valid in QR Alphanumeric mode -> fits V3 29x29!)
KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{32}$")

VALID_THEMES = {"midnight", "warm_letter", "cotton_pink", "emerald_note", "polaroid"}
VALID_EFFECTS = {"confetti", "sparkle", "envelope", "none"}
VALID_FONTS = {"sans", "serif", "hand", "mono"}
VALID_ALIGNS = {"left", "center", "right"}
VALID_WIDTHS = {"full", "medium", "small"}
VALID_TONES = {"info", "love", "warn", "mint"}


# ---------------------------------------------------------------------------
# Password & PIN Hashing (scrypt + constant-time verify)
# ---------------------------------------------------------------------------
def hash_secret(plain: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(plain.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${dk.hex()}"


def verify_secret(plain: str, stored: str) -> bool:
    try:
        alg, n_s, r_s, p_s, salt_hex, dk_hex = stored.split("$")
        if alg != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
        derived = hashlib.scrypt(
            plain.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# HMAC-Signed QR Keys (Only keys minted by YOUR secret pass verification)
# ---------------------------------------------------------------------------
def _encode_base32_tag(raw: bytes, length: int = 8) -> str:
    val = int.from_bytes(raw[:8], "big")
    chars = []
    for _ in range(length):
        chars.append(KEY_ALPHABET[val % 32])
        val //= 32
    return "".join(chars)


def mint_signed_key(hmac_secret: str) -> tuple[str, str]:
    """Return (id_part, full_signed_key) e.g. ('A7K9M2P4', 'A7K9M2P4-9X3F8Q1B')."""
    msg_id = "".join(secrets.choice(KEY_ALPHABET) for _ in range(8))
    mac = hmac.new(hmac_secret.encode("utf-8"), f"qrkey:{msg_id}".encode("utf-8"), hashlib.sha256).digest()
    tag = _encode_base32_tag(mac, 8)
    return msg_id, f"{msg_id}-{tag}"


def verify_signed_key(key: str, hmac_secret: str) -> str | None:
    """Validate HMAC tag on a scanned key in constant time; return msg_id if authentic."""
    clean = key.strip().upper()
    parts = clean.split("-")
    if len(parts) != 2:
        return None
    msg_id, tag = parts
    if len(msg_id) != 8 or len(tag) != 8:
        return None
    if any(ch not in KEY_ALPHABET for ch in msg_id + tag):
        return None
    mac = hmac.new(hmac_secret.encode("utf-8"), f"qrkey:{msg_id}".encode("utf-8"), hashlib.sha256).digest()
    expected_tag = _encode_base32_tag(mac, 8)
    if hmac.compare_digest(tag, expected_tag):
        return msg_id
    return None


# ---------------------------------------------------------------------------
# Short-Lived Signed Media Tokens
# ---------------------------------------------------------------------------
def sign_media_token(media_id: str, hmac_secret: str, ttl_seconds: int = 900) -> tuple[str, int]:
    exp = int(time.time()) + ttl_seconds
    mac = hmac.new(hmac_secret.encode("utf-8"), f"media:{media_id}:{exp}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return mac, exp


def verify_media_token(media_id: str, token: str, exp_str: str, hmac_secret: str) -> bool:
    try:
        exp = int(exp_str)
    except (TypeError, ValueError):
        return False
    if exp < int(time.time()):
        return False
    expected = hmac.new(hmac_secret.encode("utf-8"), f"media:{media_id}:{exp}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return hmac.compare_digest(token or "", expected)


# ---------------------------------------------------------------------------
# Sliding-Window Rate Limiter
# ---------------------------------------------------------------------------
class RateLimiter:
    """Sliding-window rate limiter with bounded key storage."""

    def __init__(self, max_keys: int = 10_000) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._max_keys = max(1, max_keys)
        self._ops = 0

    def _prune(self, now: float) -> None:
        stale = []
        bucket_counts: dict[str, int] = defaultdict(int)
        for k, dq in self._hits.items():
            while dq and dq[0] <= now:
                dq.popleft()
            if not dq:
                stale.append(k)
            else:
                bucket_counts[k[0]] += 1
        for k in stale:
            del self._hits[k]

        over_buckets = {b for b, cnt in bucket_counts.items() if cnt > self._max_keys}
        if over_buckets:
            to_evict = []
            for k in self._hits:
                b = k[0]
                if bucket_counts.get(b, 0) > self._max_keys:
                    to_evict.append(k)
                    bucket_counts[b] -= 1
            for k in to_evict:
                del self._hits[k]

    def _maybe_prune(self, now: float) -> None:
        self._ops += 1
        if self._ops >= 256 or len(self._hits) > self._max_keys:
            self._ops = 0
            self._prune(now)

    def check_and_hit(self, bucket: str, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Record an event and return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        dq = self._hits[(bucket, key)]
        while dq and dq[0] <= now:
            dq.popleft()
        if len(dq) >= limit:
            retry_after = max(1, int(dq[0] - now))
            return False, retry_after
        dq.append(now + window_seconds)
        self._maybe_prune(now)
        return True, 0

    def is_blocked(self, bucket: str, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        now = time.monotonic()
        dq = self._hits.get((bucket, key))
        if not dq:
            return False, 0
        while dq and dq[0] <= now:
            dq.popleft()
        if not dq:
            del self._hits[(bucket, key)]
            return False, 0
        if len(dq) >= limit:
            return True, max(1, int(dq[0] - now))
        return False, 0

    def record_failure(self, bucket: str, key: str, window_seconds: int) -> None:
        now = time.monotonic()
        dq = self._hits[(bucket, key)]
        while dq and dq[0] <= now:
            dq.popleft()
        dq.append(now + window_seconds)
        self._maybe_prune(now)

    def reset(self, bucket: str, key: str) -> None:
        self._hits.pop((bucket, key), None)


def validate_public_url(url: str, fallback: str) -> str:
    """Validate and normalize a Layer-1 public URL."""
    candidate = str(url or "").strip() or str(fallback or "").strip()
    if len(candidate) > 256 or any(ch.isspace() or ord(ch) < 32 for ch in candidate):
        raise ValueError("Public URL must be a valid http(s) URL (max 256 chars).")
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError("Public URL must be a valid http(s) URL (max 256 chars).")
    return candidate


# ---------------------------------------------------------------------------
# Strict Google-Docs-Style Document Sanitizer (Zero HTML/JS Injection)
# ---------------------------------------------------------------------------
def _clean_str(val: Any, max_len: int) -> str:
    if not isinstance(val, str):
        return ""
    return val[:max_len]


def _clean_color(val: Any) -> str:
    if isinstance(val, str) and _HEX_COLOR_RE.match(val.strip()):
        return val.strip().lower()
    return ""


def sanitize_document(raw: Any) -> dict[str, Any]:
    """Validate and normalize a structured Google-Docs-style message document."""
    if not isinstance(raw, dict):
        raise ValueError("Document must be a JSON object.")

    title = _clean_str(raw.get("title", "Untitled Secret"), 120).strip() or "Secret Message"
    theme = raw.get("theme", "midnight")
    if theme not in VALID_THEMES:
        theme = "midnight"
    effect = raw.get("effect", "confetti")
    if effect not in VALID_EFFECTS:
        effect = "confetti"
    font = raw.get("font", "sans")
    if font not in VALID_FONTS:
        font = "sans"

    raw_blocks = raw.get("blocks", [])
    if not isinstance(raw_blocks, list):
        raise ValueError("blocks must be a list.")

    blocks: list[dict[str, Any]] = []
    for blk in raw_blocks[:100]:
        if not isinstance(blk, dict):
            continue
        btype = blk.get("type")

        if btype == "heading":
            level = 2 if blk.get("level") == 2 else 1
            align = blk.get("align", "left")
            if align not in VALID_ALIGNS:
                align = "left"
            blocks.append({
                "type": "heading",
                "level": level,
                "align": align,
                "text": _clean_str(blk.get("text", ""), 300),
            })

        elif btype == "paragraph":
            align = blk.get("align", "left")
            if align not in VALID_ALIGNS:
                align = "left"
            raw_runs = blk.get("runs", [])
            runs = []
            if isinstance(raw_runs, list):
                for r in raw_runs[:200]:
                    if not isinstance(r, dict):
                        continue
                    txt = _clean_str(r.get("text", ""), 4000)
                    if not txt:
                        continue
                    runs.append({
                        "text": txt,
                        "bold": bool(r.get("bold", False)),
                        "italic": bool(r.get("italic", False)),
                        "underline": bool(r.get("underline", False)),
                        "strike": bool(r.get("strike", False)),
                        "color": _clean_color(r.get("color", "")),
                        "highlight": _clean_color(r.get("highlight", "")),
                    })
            blocks.append({"type": "paragraph", "align": align, "runs": runs})

        elif btype == "image":
            mid = str(blk.get("media_id", "")).strip()
            if not _UUID_RE.match(mid):
                continue
            width = blk.get("width", "full")
            if width not in VALID_WIDTHS:
                width = "full"
            blocks.append({
                "type": "image",
                "media_id": mid,
                "caption": _clean_str(blk.get("caption", ""), 240),
                "width": width,
                "rounded": bool(blk.get("rounded", True)),
            })

        elif btype == "callout":
            tone = blk.get("tone", "info")
            if tone not in VALID_TONES:
                tone = "info"
            blocks.append({
                "type": "callout",
                "emoji": _clean_str(blk.get("emoji", "✨"), 8) or "✨",
                "tone": tone,
                "text": _clean_str(blk.get("text", ""), 2000),
            })

        elif btype == "quote":
            blocks.append({
                "type": "quote",
                "text": _clean_str(blk.get("text", ""), 2000),
                "author": _clean_str(blk.get("author", ""), 120),
            })

        elif btype == "checklist":
            raw_items = blk.get("items", [])
            items = []
            if isinstance(raw_items, list):
                for it in raw_items[:50]:
                    if not isinstance(it, dict):
                        continue
                    items.append({
                        "text": _clean_str(it.get("text", ""), 300),
                        "checked": bool(it.get("checked", False)),
                    })
            blocks.append({"type": "checklist", "items": items})

        elif btype == "divider":
            blocks.append({"type": "divider"})

    return {
        "title": title,
        "theme": theme,
        "effect": effect,
        "font": font,
        "blocks": blocks,
    }
