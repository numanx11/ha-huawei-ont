"""Render the neutral brand icon shipped in custom_components/huawei_ont_monitor/brand/.

The icon deliberately contains no vendor logo or trademark: a fiber strand
with light leaving its end. Run from the repository root with Pillow
installed (it comes with Home Assistant's test requirements):

    python scripts/generate_brand_icon.py
"""

from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

SCALE = 2048
BRAND_DIR = Path("custom_components/huawei_ont_monitor/brand")
SHEATH = (25, 118, 210, 255)
CORE = (144, 202, 249, 255)
LIGHT = (255, 213, 79)


def _bezier(
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    steps: int = 400,
) -> list[tuple[float, float]]:
    points = []
    for index in range(steps + 1):
        t = index / steps
        x = (1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t**2 * p2[0]
        y = (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t**2 * p2[1]
        points.append((x, y))
    return points


def _stroke(
    draw: ImageDraw.ImageDraw,
    points: list[tuple[float, float]],
    width: float,
    fill: tuple[int, int, int, int],
) -> None:
    radius = width / 2
    for x, y in points:
        draw.ellipse((x - radius, y - radius, x + radius, y + radius), fill=fill)


def render() -> Image.Image:
    """Render the icon at high resolution."""
    image = Image.new("RGBA", (SCALE, SCALE), (0, 0, 0, 0))
    tip = (1180.0, 860.0)
    curve = _bezier((250.0, 1800.0), (520.0, 1000.0), tip)

    glow = Image.new("RGBA", (SCALE, SCALE), (0, 0, 0, 0))
    glow_draw = ImageDraw.Draw(glow)
    for radius, alpha in ((520, 60), (380, 90), (250, 140), (150, 200)):
        glow_draw.ellipse(
            (tip[0] - radius, tip[1] - radius, tip[0] + radius, tip[1] + radius),
            fill=(*LIGHT, alpha),
        )
    glow = glow.filter(ImageFilter.GaussianBlur(60))
    image.alpha_composite(glow)

    draw = ImageDraw.Draw(image)
    direction = math.atan2(tip[1] - curve[-12][1], tip[0] - curve[-12][0])
    for offset in (-0.62, -0.31, 0.0, 0.31, 0.62):
        angle = direction + offset
        start = (tip[0] + 190 * math.cos(angle), tip[1] + 190 * math.sin(angle))
        end = (tip[0] + 640 * math.cos(angle), tip[1] + 640 * math.sin(angle))
        draw.line((start, end), fill=(*LIGHT, 255), width=70)
        for point in (start, end):
            draw.ellipse(
                (point[0] - 35, point[1] - 35, point[0] + 35, point[1] + 35),
                fill=(*LIGHT, 255),
            )

    _stroke(draw, curve, 230, SHEATH)
    _stroke(draw, curve[40:], 80, CORE)
    draw.ellipse(
        (tip[0] - 70, tip[1] - 70, tip[0] + 70, tip[1] + 70), fill=(255, 255, 255, 255)
    )

    bbox = image.getbbox()
    assert bbox is not None
    image = image.crop(bbox)
    side = max(image.size)
    square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    square.paste(image, ((side - image.width) // 2, (side - image.height) // 2))
    return square


def main() -> None:
    """Write icon.png (256 px) and icon@2x.png (512 px)."""
    BRAND_DIR.mkdir(parents=True, exist_ok=True)
    icon = render()
    for name, size in (("icon.png", 256), ("icon@2x.png", 512)):
        icon.resize((size, size), Image.Resampling.LANCZOS).save(
            BRAND_DIR / name, optimize=True
        )


if __name__ == "__main__":
    main()
