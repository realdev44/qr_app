"""Dual-Layer Luminance + Chroma QR code generator (PNG & SVG, swatch-free N+8 layout)."""

from __future__ import annotations

import io
from typing import Any

import qrcode
from PIL import Image, ImageDraw

# Ranked palettes ordered by 100-test realistic quality & environment benchmarks
COLOR_PALETTES: dict[str, dict[str, Any]] = {
    "sweet_crimson_cobalt": {
        "label": "Sweet Crimson & Cobalt (84/100 • Best Overall / Print / Glare)",
        "colors": {
            (False, False): (238, 186, 152),
            (False, True): (148, 210, 240),
            (True, False): (132, 16, 24),
            (True, True): (12, 46, 148),
        },
    },
    "sweet_pink_blue": {
        "label": "Sweet Pink & Cobalt (84/100 • Best Pink & Blue / Compression)",
        "colors": {
            (False, False): (240, 168, 206),
            (False, True): (156, 204, 244),
            (True, False): (132, 16, 84),
            (True, True): (14, 48, 152),
        },
    },
    "sweet_amber_indigo": {
        "label": "Sweet Amber & Indigo (84/100 • 10/10 Glare)",
        "colors": {
            (False, False): (236, 214, 134),
            (False, True): (164, 184, 242),
            (True, False): (102, 50, 6),
            (True, True): (24, 30, 140),
        },
    },
    "amber_indigo": {
        "label": "Amber & Indigo (85/100 • Max Contrast)",
        "colors": {
            (False, False): (250, 232, 160),
            (False, True): (196, 208, 254),
            (True, False): (128, 68, 10),
            (True, True): (38, 44, 168),
        },
    },
    "sweet_redorange_teal": {
        "label": "Sweet Red-Orange & Teal (84/100)",
        "colors": {
            (False, False): (240, 186, 140),
            (False, True): (142, 222, 220),
            (True, False): (138, 26, 10),
            (True, True): (6, 68, 102),
        },
    },
    "sweet_pink_teal": {
        "label": "Sweet Pink & Teal-Blue (82/100)",
        "colors": {
            (False, False): (240, 166, 204),
            (False, True): (144, 222, 232),
            (True, False): (134, 14, 78),
            (True, True): (6, 66, 114),
        },
    },
    "purple_emerald": {
        "label": "Purple & Emerald (78/100)",
        "colors": {
            (False, False): (230, 196, 252),
            (False, True): (184, 240, 204),
            (True, False): (106, 24, 148),
            (True, True): (14, 94, 48),
        },
    },
    "red_orange_teal": {
        "label": "Red-Orange & Teal (84/100)",
        "colors": {
            (False, False): (254, 206, 168),
            (False, True): (172, 238, 236),
            (True, False): (172, 38, 16),
            (True, True): (8, 84, 122),
        },
    },
}


def _in_public_finder(r: int, c: int, size: int) -> bool:
    return (r < 7 and c < 7) or (r < 7 and c >= size - 7) or (r >= size - 7 and c < 7)


def _rgb_hex(rgb: tuple[int, int, int]) -> str:
    return f"#{rgb[0]:02x}{rgb[1]:02x}{rgb[2]:02x}"


def _build_dual_matrices(url: str, signed_key: str) -> tuple[list[list[bool]], list[list[bool]]]:
    q_pub_probe = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_Q, box_size=1, border=0)
    q_pub_probe.add_data(url)
    q_pub_probe.make(fit=True)

    q_sec_probe = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_H, box_size=1, border=0)
    q_sec_probe.add_data(signed_key.upper())
    q_sec_probe.make(fit=True)

    shared_ver = max(q_pub_probe.version, q_sec_probe.version)

    qr_pub = qrcode.QRCode(version=shared_ver, error_correction=qrcode.constants.ERROR_CORRECT_Q, box_size=1, border=0)
    qr_pub.add_data(url)
    qr_pub.make(fit=False)

    qr_sec = qrcode.QRCode(version=shared_ver, error_correction=qrcode.constants.ERROR_CORRECT_H, box_size=1, border=0)
    qr_sec.add_data(signed_key.upper())
    qr_sec.make(fit=False)

    hid_mat = [row[::-1] for row in qr_sec.modules[::-1]]
    return qr_pub.modules, hid_mat


def render_dual_qr_png_bytes(
    url: str,
    signed_key: str,
    palette_name: str = "sweet_crimson_cobalt",
    target_px: int = 720,
) -> bytes:
    """Render swatch-free N+8 Dual-Layer QR as lossless PNG bytes."""
    pal_entry = COLOR_PALETTES.get(palette_name) or COLOR_PALETTES["sweet_crimson_cobalt"]
    colors = pal_entry["colors"]
    pub_mat, hid_mat = _build_dual_matrices(url, signed_key)
    size = len(pub_mat)
    outer_margin = 4
    box_size = max(12, round(target_px / (size + outer_margin * 2)))
    qr_origin = outer_margin * box_size
    total_px = (size + outer_margin * 2) * box_size

    img = Image.new("RGB", (total_px, total_px), "white")
    draw = ImageDraw.Draw(img)

    for r in range(size):
        for c in range(size):
            p_dark = pub_mat[r][c]
            h_dark = hid_mat[r][c]
            if p_dark and _in_public_finder(r, c, size):
                h_dark = True
            x0 = qr_origin + c * box_size
            y0 = qr_origin + r * box_size
            draw.rectangle([x0, y0, x0 + box_size - 1, y0 + box_size - 1], fill=colors[(p_dark, h_dark)])

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def render_dual_qr_svg_str(
    url: str,
    signed_key: str,
    palette_name: str = "sweet_crimson_cobalt",
) -> str:
    """Render swatch-free N+8 Dual-Layer QR as crisp vector SVG."""
    pal_entry = COLOR_PALETTES.get(palette_name) or COLOR_PALETTES["sweet_crimson_cobalt"]
    colors = pal_entry["colors"]
    pub_mat, hid_mat = _build_dual_matrices(url, signed_key)
    size = len(pub_mat)
    outer_margin = 4
    vb = size + outer_margin * 2

    rects: list[str] = []
    for r in range(size):
        for c in range(size):
            p_dark = pub_mat[r][c]
            h_dark = hid_mat[r][c]
            if p_dark and _in_public_finder(r, c, size):
                h_dark = True
            hex_c = _rgb_hex(colors[(p_dark, h_dark)])
            rects.append(f'<rect x="{outer_margin + c}" y="{outer_margin + r}" width="1" height="1" fill="{hex_c}"/>')

    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {vb} {vb}" shape-rendering="crispEdges">',
        f'<rect width="{vb}" height="{vb}" fill="#ffffff"/>',
        *rects,
        "</svg>",
    ])


def list_palette_options() -> list[dict[str, Any]]:
    return [
        {
            "id": pid,
            "label": info["label"],
            "swatches": [_rgb_hex(info["colors"][k]) for k in ((False, False), (False, True), (True, False), (True, True))],
        }
        for pid, info in COLOR_PALETTES.items()
    ]
