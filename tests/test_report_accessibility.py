"""Screen and print exports retain readable, named status indicators without JavaScript."""

import re

import pytest

from suveren.catalog import BY_ID
from suveren.checks import Check, Status
from suveren.models import Report
from suveren.report import render_html, render_summary_html


@pytest.fixture(scope="module")
def site_report():
    checks = [
        Check(BY_ID[key].group, BY_ID[key].title, status)
        for key, status in (
            ("SUV-PD-001", Status.UNKNOWN),
            ("SUV-PD-002", Status.FAIL),
            ("SUV-PD-006", Status.WARN),
        )
    ]
    return Report("fixture.invalid", checks=checks)


def _rgb(value):
    return [int(value[i : i + 2], 16) / 255 for i in (0, 2, 4)]


def _luminance(rgb):
    def linear(channel):
        return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4

    return sum(k * linear(c) for k, c in zip((0.2126, 0.7152, 0.0722), rgb, strict=True))


def _contrast(c1, c2):
    dark, light = sorted((_luminance(c1), _luminance(c2)))
    return (light + 0.05) / (dark + 0.05)


def test_normal_text_contrast_on_actual_badge_fill(site_report):
    css = render_html(site_report).split("<style>", 1)[1].split("</style>", 1)[0]
    light = re.search(r":root\s*\{([^}]*)\}", css)[1]
    dark = re.search(r"prefers-color-scheme:\s*dark\)\s*\{\s*:root\s*\{([^}]*)\}", css)[1]
    fill = re.search(r"\.badge\s*\{[^}]*color-mix\(in srgb, currentColor (\d+)%", css)
    proportion = int(fill[1]) / 100
    for theme in (light, dark):
        palette = dict(re.findall(r"--([\w-]+):\s*#([0-9a-f]{6})\b", theme))
        surface = _rgb(palette["surface"])
        for token in ("info", "low", "medium", "high", "grade-a", "grade-f"):
            fg = _rgb(palette[token])
            bg = [a * proportion + b * (1 - proportion) for a, b in zip(fg, surface, strict=True)]
            assert _contrast(fg, bg) >= 4.5, (token, theme)


def test_badges_scale_with_reader_font_size(site_report):
    css = render_html(site_report).split("<style>", 1)[1].split("</style>", 1)[0]
    for selector in ("badge", "badge-sm"):
        size = re.search(rf"\.{selector}\s*\{{[^}}]*font-size:\s*([.\d]+)rem\b", css)
        assert size and float(size[1]) >= 0.75


def test_status_is_announced_once_as_words(site_report):
    html = render_html(site_report)
    for status in (Status.UNKNOWN, Status.FAIL, Status.WARN):
        assert f'class="icon st-{status.value}" aria-hidden="true"' in html
        assert f'class="badge badge-sm st-{status.value}"><span>{status.ru}</span>' in html
    assert 'aria-label="Suveren" role="img"' in html
    assert html.count("<main ") == render_summary_html(site_report).count("<main ") == 1
