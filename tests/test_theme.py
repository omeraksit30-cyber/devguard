"""The colour palette lives in one place per theme and stays readable (WCAG AA, 4.5:1 for text)."""

import re
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parent.parent / "devguard" / "static"
CSS = (STATIC / "css" / "app.css").read_text(encoding="utf-8")
SEVERITIES = ("critical", "high", "medium", "low", "informational")
# (text, background) pairs that really occur on screen
PAIRS = ([(s, f"{s}-bg") for s in SEVERITIES]
         + [("ok", "ok-bg"), ("warn", "warn-bg"), ("danger", "danger-bg"), ("primary-text", "primary"), ("primary", "primary-bg")]
         + [(t, b) for t in ("text", "muted", "link") for b in ("bg", "surface", "surface-2", "ok-bg", "warn-bg")]
         + [("ok", "surface"), ("danger", "surface"), ("warn", "surface"), ("primary", "surface")])


def palette(selector):
    blocks = re.findall(re.escape(selector) + r"\s*\{([^}]*)\}", CSS)
    return dict(re.findall(r"--([\w-]+):\s*(#[0-9a-f]{6})", " ".join(blocks)))


def luminance(colour):
    channels = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("selector", [":root", ':root[data-theme="dark"]'])
def test_text_contrast_is_at_least_4_5(selector):
    colours = palette(selector)
    low = {f"{t} on {b}": round(contrast(colours[t], colours[b]), 2)
           for t, b in PAIRS if contrast(colours[t], colours[b]) < 4.5}
    assert not low
    assert contrast(colours["control-border"], colours["surface"]) >= 3      # edge of an input field


def test_both_themes_define_the_same_colours_and_every_used_one_exists():
    light, dark = palette(":root"), palette(':root[data-theme="dark"]')
    assert light.keys() == dark.keys()
    used = set(re.findall(r"var\(--([\w-]+)\)", CSS))
    defined = set(re.findall(r"--([\w-]+):", CSS))
    assert used <= defined, used - defined


def test_theme_is_set_before_the_stylesheet_loads():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert '<script src="/static/js/theme.js"></script>' in html
    assert html.index("theme.js") < html.index("app.css")
