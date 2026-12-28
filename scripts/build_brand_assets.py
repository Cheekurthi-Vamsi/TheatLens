"""Generate every ThreatLens logo file from one geometric definition.

Outputs (all derived from the constants below, so they can never drift apart):

* ``docs/assets/logo.svg``        app icon: white lens mark on the dark rounded tile
* ``docs/assets/logo-mark.svg``   the mark alone in ``currentColor``, transparent background
* ``docs/assets/logo-512.png``    raster app icon for places that do not accept SVG
* ``packaging/threatlens.ico``    multi-size Windows icon embedded in ThreatLens.exe

Usage::

    pip install -e ".[brand]"        # Pillow, only needed to regenerate the assets
    python scripts/build_brand_assets.py
"""

from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "docs" / "assets"
ICON = ROOT / "packaging" / "threatlens.ico"

INK = "#1D1D1B"
PAPER = "#FFFFFF"

# Geometry in logo units, origin at the centre of the tile, y pointing down.
TILE = 176.88  # edge length of the rounded tile
TILE_RADIUS = 41.6
BODY = 51.2  # outer radius of the lens body, and half the edge of its square corner
LENS = 32.2  # radius of the glass
HANDLE_UPPER, HANDLE_LOWER = 14.3, 11.33  # handle edges: x - y = upper, y - x = lower
NECK_UPPER, NECK_LOWER = 7.5, 4.0  # neck edges, same convention
COLLAR_Y, COLLAR_X = 21.6, 23.53  # flat shoulders where the neck widens into the handle
GLINT_OUTER, GLINT_INNER = 21.8, 15.9
GLINT = ((-20.75, -3.5), (-0.1, -21.8), (1.1, -15.86), (-15.8, -1.75))

Point = tuple[float, float]


def _on_lens(offset: float) -> tuple[float, float]:
    """Solve ``a - b = offset`` on the lens circle, in the lower-right quadrant."""
    b = (-offset + math.sqrt(2 * LENS**2 - offset**2)) / 2
    return b + offset, b


_UX, _UY = _on_lens(NECK_UPPER)
_LY, _LX = _on_lens(NECK_LOWER)
NECK_TOP: Point = (_UX, _UY)
NECK_BOTTOM: Point = (_LX, _LY)
HANDLE_TOP: tuple[Point, ...] = (
    (BODY, BODY - HANDLE_UPPER),
    (COLLAR_Y + HANDLE_UPPER, COLLAR_Y),
    (COLLAR_Y + NECK_UPPER, COLLAR_Y),
)
HANDLE_BOTTOM: tuple[Point, ...] = (
    (COLLAR_X, COLLAR_X + NECK_LOWER),
    (COLLAR_X, COLLAR_X + HANDLE_LOWER),
    (BODY - HANDLE_LOWER, BODY),
)


def _arc(radius: float, start: Point, end: Point, *, clockwise: bool) -> list[Point]:
    """Points on an origin-centred arc (screen coordinates: clockwise = increasing angle)."""
    a, b = math.atan2(start[1], start[0]), math.atan2(end[1], end[0])
    if clockwise and b < a:
        b += math.tau
    if not clockwise and b > a:
        b -= math.tau
    steps = 240
    return [
        (radius * math.cos(a + (b - a) * i / steps), radius * math.sin(a + (b - a) * i / steps))
        for i in range(steps + 1)
    ]


def mark_polygons() -> list[list[Point]]:
    body = [
        *_arc(BODY, (0, BODY), (BODY, 0), clockwise=True),
        *HANDLE_TOP,
        *_arc(LENS, NECK_TOP, NECK_BOTTOM, clockwise=False),
        *HANDLE_BOTTOM,
    ]
    left, top, top_inner, left_inner = GLINT
    glint = [
        *_arc(GLINT_OUTER, left, top, clockwise=True),
        *_arc(GLINT_INNER, top_inner, left_inner, clockwise=False),
    ]
    return [body, glint]


def mark_path() -> str:
    """The same shapes as :func:`mark_polygons`, as true SVG arcs."""

    def p(point: Point) -> str:
        return f"{point[0]:.2f} {point[1]:.2f}"

    def line(points: tuple[Point, ...]) -> str:
        return "".join(f"L{p(q)}" for q in points)

    left, top, top_inner, left_inner = GLINT
    return (
        f"M0 {BODY}A{BODY} {BODY} 0 1 1 {BODY} 0{line(HANDLE_TOP)}L{p(NECK_TOP)}"
        f"A{LENS} {LENS} 0 1 0 {p(NECK_BOTTOM)}{line(HANDLE_BOTTOM)}Z"
        f"M{p(left)}A{GLINT_OUTER} {GLINT_OUTER} 0 0 1 {p(top)}L{p(top_inner)}"
        f"A{GLINT_INNER} {GLINT_INNER} 0 0 0 {p(left_inner)}Z"
    )


def tile_svg() -> str:
    half = TILE / 2
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{-half} {-half} {TILE} {TILE}" '
        f'width="512" height="512" role="img" aria-label="ThreatLens">\n'
        f'  <rect x="{-half}" y="{-half}" width="{TILE}" height="{TILE}" rx="{TILE_RADIUS}" '
        f'fill="{INK}"/>\n'
        f'  <path fill="{PAPER}" d="{mark_path()}"/>\n'
        "</svg>\n"
    )


def mark_svg() -> str:
    side = 2 * BODY
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{-BODY} {-BODY} {side} {side}" '
        f'width="512" height="512" role="img" aria-label="ThreatLens">\n'
        f'  <path fill="currentColor" d="{mark_path()}"/>\n'
        "</svg>\n"
    )


def render_tile(size: int, *, mark_scale: float = 1.0) -> Image.Image:
    """Rasterise the tile with 8x supersampling. ``mark_scale`` enlarges the mark in the tile."""
    big = size * 8
    unit = big / TILE
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((0, 0, big - 1, big - 1), radius=TILE_RADIUS * unit, fill=INK)
    for polygon in mark_polygons():
        draw.polygon(
            [
                (big / 2 + x * unit * mark_scale, big / 2 + y * unit * mark_scale)
                for x, y in polygon
            ],
            fill=PAPER,
        )
    return image.resize((size, size), Image.Resampling.LANCZOS)


def write_icon(path: Path) -> None:
    # Below 48 px the mark is enlarged inside the tile so the lens stays readable in the taskbar.
    sizes = {16: 1.4, 20: 1.4, 24: 1.35, 32: 1.3, 40: 1.2, 48: 1.1, 64: 1.0, 128: 1.0, 256: 1.0}
    frames = [render_tile(size, mark_scale=scale) for size, scale in sizes.items()]
    frames[-1].save(path, format="ICO", append_images=frames[:-1], sizes=[(s, s) for s in sizes])


def main() -> int:
    ASSETS.mkdir(parents=True, exist_ok=True)
    (ASSETS / "logo.svg").write_text(tile_svg(), encoding="utf-8", newline="\n")
    (ASSETS / "logo-mark.svg").write_text(mark_svg(), encoding="utf-8", newline="\n")
    render_tile(512).save(ASSETS / "logo-512.png", optimize=True)
    write_icon(ICON)
    print(f"wrote logo.svg, logo-mark.svg, logo-512.png to {ASSETS} and {ICON.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
