"""End-to-end backend, security, and real Dual-Layer QR round-trip tests for qr_app."""

from __future__ import annotations

import asyncio
import io
import os
import sys
import tempfile
import time
from pathlib import Path

from aiohttp import FormData
from aiohttp.test_utils import TestClient, TestServer
from PIL import Image

ROOT_DIR = Path(__file__).resolve().parent.parent
APP_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(APP_DIR))

import test_dual_qr  # noqa: E402
from app import create_app  # noqa: E402
from config import load_config  # noqa: E402
from security import RateLimiter  # noqa: E402


async def run_all_tests() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["ADMIN_PASSWORD"] = "super-secret-pass-2026"
        os.environ["PUBLIC_URL"] = "https://scan.poopmaster.org"
        cfg = load_config(data_dir_override=tmp)
        app = create_app(cfg)

        async with TestClient(TestServer(app)) as client:
            # 1. Public "/" has ZERO mentions of /admin or admin
            r_idx = await client.get("/")
            assert r_idx.status == 200
            idx_html = await r_idx.text()
            assert "admin" not in idx_html.lower(), "Public index.html must not mention admin!"
            assert "cdn.jsdelivr.net" not in idx_html, "External CDN should not be referenced!"
            assert r_idx.headers.get("X-Content-Type-Options") == "nosniff"
            assert r_idx.headers.get("X-Frame-Options") == "DENY"
            csp = r_idx.headers.get("Content-Security-Policy", "")
            assert "script-src 'self'" in csp
            assert "form-action 'self'" in csp

            # Check public JS/CSS also have zero admin references
            for asset in ("/static/js/jsQR.min.js", "/static/js/doc_renderer.js", "/static/js/scanner.js", "/static/css/app.css"):
                ra = await client.get(asset)
                assert ra.status == 200
                if asset != "/static/js/jsQR.min.js":
                    assert "admin" not in (await ra.text()).lower(), f"Public asset {asset} mentions admin!"
            print("[OK] 1. Public page & assets expose zero /admin references + security headers verified")

            # 2. Unauthenticated admin API access blocked (401)
            r_unauth = await client.get("/api/admin/messages")
            assert r_unauth.status == 401
            r_unauth_up = await client.post("/api/admin/upload", headers={"X-Requested-With": "fetch"})
            assert r_unauth_up.status == 401
            print("[OK] 2. Unauthenticated admin endpoints return 401")

            # 3. Rate limiting on wrong login attempts (5 fails -> 6th blocked with 429) + spoofed proxy header immunity
            for i in range(5):
                rw = await client.post(
                    "/api/admin/login",
                    json={"password": f"wrong-{i}"},
                    headers={
                        "X-Requested-With": "fetch",
                        "CF-Connecting-IP": f"198.51.100.{i + 1}",
                        "X-Forwarded-For": f"198.51.100.{i + 1}",
                    },
                )
                assert rw.status == 401
            r_locked = await client.post(
                "/api/admin/login",
                json={"password": "super-secret-pass-2026"},
                headers={
                    "X-Requested-With": "fetch",
                    "CF-Connecting-IP": "198.51.100.99",
                    "X-Forwarded-For": "198.51.100.99",
                },
            )
            assert r_locked.status == 429
            # Reset login limiter for test IP so we can test valid login next
            app["limiter"].reset("admin_login", "127.0.0.1")
            app["limiter"].reset("admin_login", "unknown")
            print("[OK] 3. Brute-force login rate limiter triggers 429 & ignores spoofed proxy headers by default")

            # 4. CSRF header enforcement + Valid Login
            r_csrf = await client.post("/api/admin/login", json={"password": "super-secret-pass-2026"})
            assert r_csrf.status == 403

            r_login = await client.post(
                "/api/admin/login",
                json={"password": "super-secret-pass-2026"},
                headers={"X-Requested-With": "fetch"},
            )
            assert r_login.status == 200
            set_cookie = r_login.headers.get("Set-Cookie", "")
            assert "HttpOnly" in set_cookie and "SameSite=Strict" in set_cookie
            print("[OK] 4. CSRF guard + HttpOnly SameSite=Strict login verified")

            # 5. Image upload validation + EXIF stripping + signed media gate
            fake_form = FormData()
            fake_form.add_field("file", b"not-an-image-at-all", filename="evil.png", content_type="image/png")
            r_bad_img = await client.post("/api/admin/upload", data=fake_form, headers={"X-Requested-With": "fetch"})
            assert r_bad_img.status == 400

            # Valid image with EXIF tag (Orientation / Software) -> should strip EXIF
            img_buf = io.BytesIO()
            im_test = Image.new("RGB", (300, 200), (235, 90, 140))
            exif = im_test.getexif()
            exif[0x0131] = "SecretCameraGPS"
            im_test.save(img_buf, format="JPEG", exif=exif)
            good_form = FormData()
            good_form.add_field("file", img_buf.getvalue(), filename="photo.jpg", content_type="image/jpeg")
            r_up = await client.post("/api/admin/upload", data=good_form, headers={"X-Requested-With": "fetch"})
            assert r_up.status == 200
            up_data = await r_up.json()
            media_id = up_data["media_id"]

            # Saved JPEG on disk must have EXIF stripped
            saved_path = cfg.uploads_dir / f"{media_id}.jpg"
            assert saved_path.exists()
            with Image.open(saved_path) as clean_im:
                assert len(clean_im.getexif()) == 0, "EXIF metadata was not stripped!"

            # Unauthenticated fetch without signed token -> 403
            async with TestClient(TestServer(app)) as anon_client:
                r_no_tok = await anon_client.get(f"/api/media/{media_id}")
                assert r_no_tok.status == 403
            print("[OK] 5. Image upload validation, EXIF stripping, and media auth gate verified")

            # 6. Create Google-Docs-style rich message (with XSS string inside text) + generate QR PNG & SVG
            rich_doc = {
                "title": "Secret Birthday Invite",
                "theme": "cotton_pink",
                "font": "serif",
                "effect": "confetti",
                "blocks": [
                    {"type": "heading", "level": 1, "align": "center", "text": "You're Invited!"},
                    {
                        "type": "paragraph",
                        "align": "left",
                        "runs": [
                            {"text": "<script>alert(1)</script> Meet at ", "bold": True, "color": "#ec4899"},
                            {"text": "7:30 PM!", "italic": True, "highlight": "#fde68a"},
                        ],
                    },
                    {"type": "image", "media_id": media_id, "caption": "Secret spot", "width": "medium", "rounded": True},
                    {"type": "callout", "emoji": "🎉", "tone": "love", "text": "Bring snacks!"},
                    {"type": "checklist", "items": [{"text": "Snacks", "checked": True}, {"text": "Jacket", "checked": False}]},
                    {"type": "divider"},
                ],
            }
            r_create = await client.post(
                "/api/admin/messages",
                json={"doc": rich_doc, "palette": "sweet_pink_blue", "public_url": "https://scan.poopmaster.org"},
                headers={"X-Requested-With": "fetch"},
            )
            assert r_create.status == 201
            msg = (await r_create.json())["message"]
            msg_id = msg["id"]
            signed_key = msg["signed_key"]

            r_png = await client.get(f"/api/admin/messages/{msg_id}/qr.png")
            assert r_png.status == 200
            png_bytes = await r_png.read()

            r_svg = await client.get(f"/api/admin/messages/{msg_id}/qr.svg")
            assert r_svg.status == 200
            svg_txt = await r_svg.text()
            assert "<svg" in svg_txt and "</svg>" in svg_txt
            print(f"[OK] 6. Created rich doc & generated official Dual-Layer QR (key={signed_key})")

            # 7. Real Dual-Layer QR Round-Trip via libzbar + K-Means chroma extraction!
            qr_im = Image.open(io.BytesIO(png_bytes))
            decoded = test_dual_qr.decode_dual_layer(qr_im, expected_url="https://scan.poopmaster.org", swatch_offset=None)
            assert decoded["l1_pass"], f"Layer 1 failed: {decoded}"
            assert decoded["l2_pass"] and decoded["l2_text"] == signed_key, f"Layer 2 mismatch: {decoded}"

            async with TestClient(TestServer(app)) as anon_client:
                r_scan = await anon_client.post(
                    "/api/scan",
                    json={"public_url": "https://scan.poopmaster.org", "hidden_key": decoded["l2_text"]},
                )
                assert r_scan.status == 200
                assert "no-store" in r_scan.headers.get("Cache-Control", "")
                scan_data = await r_scan.json()
                assert scan_data["ok"] is True
                assert scan_data["doc"]["title"] == "Secret Birthday Invite"
                img_blk = next(b for b in scan_data["doc"]["blocks"] if b["type"] == "image")
                r_signed_media = await anon_client.get(img_blk["media_url"])
                assert r_signed_media.status == 200
                print("[OK] 7. Real Dual-Layer QR round-trip (PNG -> libzbar + K-Means -> /api/scan -> signed media) passed")

                # 8. Forged / un-signed Layer 2 key rejected (404)
                r_forge = await anon_client.post(
                    "/api/scan",
                    json={"public_url": "https://scan.poopmaster.org", "hidden_key": "ABCD2345-ZZZZ9999"},
                )
                assert r_forge.status == 404
                print("[OK] 8. Forged/unsigned QR key rejected with 404")

            # 9. PIN-protected + Burn-after-1-scan message
            r_pin_msg = await client.post(
                "/api/admin/messages",
                json={
                    "doc": {"title": "Burn Note", "theme": "midnight", "font": "mono", "effect": "none", "blocks": []},
                    "pin": "4242",
                    "max_scans": 1,
                },
                headers={"X-Requested-With": "fetch"},
            )
            assert r_pin_msg.status == 201
            burn_msg = (await r_pin_msg.json())["message"]

            async with TestClient(TestServer(app)) as anon_client:
                # Missing PIN -> pin_required=True without leaking title (does NOT consume scan!)
                r_no_pin = await anon_client.post("/api/scan", json={"hidden_key": burn_msg["signed_key"]})
                assert r_no_pin.status == 200
                no_pin_data = await r_no_pin.json()
                assert no_pin_data["pin_required"] is True
                assert "title" not in no_pin_data, "pin_required response must not leak title!"

                # Wrong PIN -> 403 (does NOT consume scan!)
                r_bad_pin = await anon_client.post("/api/scan", json={"hidden_key": burn_msg["signed_key"], "pin": "0000"})
                assert r_bad_pin.status == 403

                # Correct PIN -> 200 (consumes scan 1 of 1)
                r_ok_pin = await anon_client.post("/api/scan", json={"hidden_key": burn_msg["signed_key"], "pin": "4242"})
                assert r_ok_pin.status == 200
                assert (await r_ok_pin.json())["meta"]["remaining_scans"] == 0

                # Scan #2 -> 410 exhausted
                r_burned = await anon_client.post("/api/scan", json={"hidden_key": burn_msg["signed_key"], "pin": "4242"})
                assert r_burned.status == 410
                print("[OK] 9. PIN verification + Burn-after-1-scan enforcement verified")

            # 10. Deleting message cleans up orphaned uploaded image file
            r_del = await client.delete(f"/api/admin/messages/{msg_id}", headers={"X-Requested-With": "fetch"})
            assert r_del.status == 200
            assert not saved_path.exists(), "Orphaned media file should be deleted when message is deleted!"
            print("[OK] 10. Deleting message automatically cleans up orphaned media from disk")

            # 11. Admin input validation (bad public_url & non-numeric max_scans return 400)
            r_bad_url = await client.post(
                "/api/admin/messages",
                json={"doc": {"title": "Bad URL", "blocks": []}, "public_url": "javascript:alert(1)"},
                headers={"X-Requested-With": "fetch"},
            )
            assert r_bad_url.status == 400
            r_bad_int = await client.post(
                "/api/admin/messages",
                json={"doc": {"title": "Bad Int", "blocks": []}, "max_scans": "abc"},
                headers={"X-Requested-With": "fetch"},
            )
            assert r_bad_int.status == 400
            print("[OK] 11. Admin endpoint input validation rejects invalid public_url and max_scans with 400")

            # 12. delete_all_sessions revokes active session immediately
            revoked_count = app["db"].delete_all_sessions()
            assert revoked_count >= 1
            r_after_revoke = await client.get("/api/admin/messages")
            assert r_after_revoke.status == 401
            print("[OK] 12. Admin session revocation invalidates existing session cookies")

    # 13. Trusted-proxy rules (CF-Connecting-IP gated, HSTS on forwarded HTTPS, global PIN lockout) & STRICT_PUBLIC_URL
    with tempfile.TemporaryDirectory() as tmp2:
        old_env = {k: os.environ.get(k) for k in ("TRUST_PROXY", "TRUST_CLOUDFLARE", "STRICT_PUBLIC_URL", "ADMIN_PASSWORD", "PUBLIC_URL")}
        try:
            os.environ["ADMIN_PASSWORD"] = "super-secret-pass-2026"
            os.environ["PUBLIC_URL"] = "https://scan.poopmaster.org"
            os.environ["TRUST_PROXY"] = "1"
            os.environ["TRUST_CLOUDFLARE"] = "0"
            os.environ["STRICT_PUBLIC_URL"] = "1"
            cfg2 = load_config(data_dir_override=tmp2)
            assert cfg2.host == "127.0.0.1"
            assert (Path(tmp2).stat().st_mode & 0o777) == 0o700
            assert (cfg2.secrets_path.stat().st_mode & 0o777) == 0o600
            app2 = create_app(cfg2)
            assert (cfg2.db_path.stat().st_mode & 0o777) == 0o600
            async with TestClient(TestServer(app2)) as client2:
                # HSTS header when trusted proxy forwards X-Forwarded-Proto: https
                r_hsts = await client2.get("/", headers={"X-Forwarded-Proto": "https"})
                assert "max-age=" in r_hsts.headers.get("Strict-Transport-Security", "")

                # TRUST_CLOUDFLARE=0 must ignore spoofed CF-Connecting-IP even when TRUST_PROXY=1
                for i in range(5):
                    rw = await client2.post(
                        "/api/admin/login",
                        json={"password": f"bad-{i}"},
                        headers={"X-Requested-With": "fetch", "CF-Connecting-IP": f"203.0.113.{i + 1}"},
                    )
                    assert rw.status == 401
                r_cf_locked = await client2.post(
                    "/api/admin/login",
                    json={"password": "super-secret-pass-2026"},
                    headers={"X-Requested-With": "fetch", "CF-Connecting-IP": "203.0.113.250"},
                )
                assert r_cf_locked.status == 429
                app2["limiter"].reset("admin_login", "127.0.0.1")

                # Log in, mint PIN-protected message, test STRICT_PUBLIC_URL empty rejection & global PIN lockout
                r_l2 = await client2.post(
                    "/api/admin/login",
                    json={"password": "super-secret-pass-2026"},
                    headers={"X-Requested-With": "fetch"},
                )
                assert r_l2.status == 200
                r_m2 = await client2.post(
                    "/api/admin/messages",
                    json={"doc": {"title": "Pinned", "blocks": []}, "pin": "9876"},
                    headers={"X-Requested-With": "fetch"},
                )
                assert r_m2.status == 201
                key2 = (await r_m2.json())["message"]["signed_key"]

                async with TestClient(TestServer(app2)) as anon2:
                    # STRICT_PUBLIC_URL=1 rejects missing/empty public_url
                    r_empty_url = await anon2.post("/api/scan", json={"hidden_key": key2, "pin": "9876"})
                    assert r_empty_url.status == 403

                    # Global per-message PIN limit triggers even across 20 distinct X-Forwarded-For IPs
                    for i in range(20):
                        r_pin_fail = await anon2.post(
                            "/api/scan",
                            json={"public_url": "https://scan.poopmaster.org", "hidden_key": key2, "pin": "0000"},
                            headers={"X-Forwarded-For": f"198.51.100.{i + 10}"},
                        )
                        assert r_pin_fail.status == 403
                    r_pin_global_lock = await anon2.post(
                        "/api/scan",
                        json={"public_url": "https://scan.poopmaster.org", "hidden_key": key2, "pin": "9876"},
                        headers={"X-Forwarded-For": "198.51.100.200"},
                    )
                    assert r_pin_global_lock.status == 429
            print("[OK] 13. Trusted proxy gating, HSTS, strict file permissions, STRICT_PUBLIC_URL & global PIN lockout verified")
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    # 14. RateLimiter bounded key memory & expired entry eviction
    rl = RateLimiter(max_keys=5)
    for i in range(10):
        rl.check_and_hit("b", f"k{i}", limit=2, window_seconds=60)
    assert len(rl._hits) <= 5
    rl_exp = RateLimiter(max_keys=10)
    rl_exp.record_failure("b", "expired", window_seconds=-1)
    blocked, _ = rl_exp.is_blocked("b", "expired", limit=1, window_seconds=60)
    assert not blocked and ("b", "expired") not in rl_exp._hits
    print("[OK] 14. RateLimiter enforces max_keys bound and prunes expired keys")

    print("\nALL BACKEND, SECURITY & DUAL-LAYER QR TESTS PASSED!")


if __name__ == "__main__":
    asyncio.run(run_all_tests())
