"""Multi-program monitoring tests."""
from core.monitor import ProgramMonitor
import tempfile


def test_monitor_new_assets():
    with tempfile.TemporaryDirectory() as tmp:
        m = ProgramMonitor(tmp)
        m.update("test-program", {"a.com", "b.com"}, {"a.com"})
        diff = m.diff("test-program", {"a.com", "b.com", "c.com"}, {"a.com", "c.com"})
        assert "c.com" in diff.new_assets
        assert "c.com" in diff.new_subdomains
        assert diff.removed_assets == []