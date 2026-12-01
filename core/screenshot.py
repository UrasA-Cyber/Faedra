# Uras AKAS | urasakas.com
"""Faedra Pro - Screenshot Evidence Capture.
Headless browser screenshot capture for report evidence.
Author: Uras AKAS | urasakas.com
"""

from __future__ import annotations

import base64
import logging
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

try:
    from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False


def capture_screenshot(url: str, timeout_ms: int = 15000) -> Optional[str]:
    """Return base64-encoded PNG of the URL, or None on failure."""
    if not HAS_PLAYWRIGHT:
        log.debug("playwright not installed, skipping screenshot")
        return None
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            ctx = browser.new_context(
                viewport={"width": 1280, "height": 720},
                ignore_https_errors=True,
            )
            page = ctx.new_page()
            try:
                page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
                page.wait_for_timeout(500)
            except PWTimeout:
                log.warning(f"Screenshot timeout: {url}")
            png = page.screenshot(full_page=False, type="png")
            browser.close()
            return base64.b64encode(png).decode("ascii")
    except Exception as e:
        log.warning(f"Screenshot failed for {url}: {e}")
        return None


def save_screenshot(url: str, output_path: Path, timeout_ms: int = 15000) -> bool:
    """Save PNG to disk. Returns True if successful."""
    b64 = capture_screenshot(url, timeout_ms)
    if not b64:
        return False
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(base64.b64decode(b64))
    return True