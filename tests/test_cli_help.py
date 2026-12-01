import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run(*args):
    return subprocess.run(
        [sys.executable, "faedra.py", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=15,
    )


def test_slash_help_command_displays_operator_guide():
    result = _run("/help")
    assert result.returncode == 0
    assert "FAEDRA 5.0" in result.stdout
    assert "Güvenlik notları" in result.stdout


def test_help_alias_displays_operator_guide():
    result = _run("help")
    assert result.returncode == 0
    assert "python faedra.py /help" in result.stdout


def test_native_cli_help_lists_help_commands():
    result = _run("--help")
    assert result.returncode == 0
    assert "/help" in result.stdout


def test_full_command_exposes_batch_options():
    result = _run("full", "--help")
    assert result.returncode == 0
    assert "--from-scope" in result.stdout
    assert "--targets-file" in result.stdout
    assert "--concurrency" in result.stdout
