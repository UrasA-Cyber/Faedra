import pytest
from unittest.mock import MagicMock

from core.config import load_config
from core.orchestrator import Orchestrator


@pytest.fixture
def orchestrator():
    config = load_config()
    config.app.teaching_mode = False
    orch = Orchestrator.__new__(Orchestrator)
    orch.config = config
    orch.scope = MagicMock()
    orch.scope.is_in_scope.return_value = True
    return orch


@pytest.fixture
def mock_module():
    mod = MagicMock()
    mod.execute = MagicMock(return_value=None)
    return mod


def test_out_of_scope_target_is_blocked(orchestrator, mock_module):
    orchestrator.scope.out_of_scope = ["evil.com"]
    orchestrator.scope.is_in_scope.side_effect = lambda t: t != "evil.com"
    result = orchestrator.run_module(mock_module, "evil.com")
    assert result is None
    mock_module.execute.assert_not_called()


def test_in_scope_target_runs_without_restriction(orchestrator, mock_module):
    orchestrator.scope.is_in_scope.return_value = True
    orchestrator.run_module(mock_module, "api.github.com")
    mock_module.execute.assert_called_once_with("api.github.com")