"""Screenshot evidence tests."""
from core.screenshot import capture_screenshot, HAS_PLAYWRIGHT


def test_graceful_without_playwright(monkeypatch):
    import core.screenshot as s
    monkeypatch.setattr(s, "HAS_PLAYWRIGHT", False)
    result = capture_screenshot("https://example.com")
    assert result is None  # graceful