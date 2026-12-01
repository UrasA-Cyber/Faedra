"""Bounded, cancellation-safe runner for authorized external tools.

Commands are always executed without a shell. Output is drained continuously but
only a bounded prefix of each stream is retained, preventing child-process
output from exhausting the scanner process memory.
"""
from __future__ import annotations

import asyncio
import math
import os
import signal
import time
from datetime import datetime, timezone
from contextvars import ContextVar
from typing import Sequence

MAX_OUTPUT_BYTES = 5 * 1024 * 1024
_READ_CHUNK = 64 * 1024
_COMMAND_AUDIT: list[dict] = []
_COMMAND_AUDIT_CONTEXT: ContextVar[list[dict] | None] = ContextVar("faedra_command_audit", default=None)


def clear_command_audit() -> None:
    """Start a fresh audit buffer for this synchronous/async execution context."""
    _COMMAND_AUDIT_CONTEXT.set([])


def get_command_audit() -> list[dict]:
    current = _COMMAND_AUDIT_CONTEXT.get()
    return [dict(item) for item in (current if current is not None else _COMMAND_AUDIT)]


def _append_command_audit(item: dict) -> None:
    current = _COMMAND_AUDIT_CONTEXT.get()
    (current if current is not None else _COMMAND_AUDIT).append(item)


def _safe_argv(args: Sequence[str]) -> list[str]:
    """Redact common secret-bearing arguments before writing command audit."""
    result = []
    redact_next = False
    for arg in args:
        if redact_next:
            result.append("[REDACTED]")
            redact_next = False
            continue
        if arg.lower() in {"-h", "--header", "--headers", "--token", "--api-key", "--password"}:
            result.append(arg)
            redact_next = True
        elif any(secret in arg.lower() for secret in ("authorization:", "cookie:", "api_key=", "token=")):
            result.append("[REDACTED]")
        else:
            result.append(arg)
    return result


class ToolTimeout(asyncio.TimeoutError):
    """Raised when an external tool exceeded its time budget and was killed."""


async def _capture_limited(stream: asyncio.StreamReader, limit: int) -> bytes:
    kept = bytearray()
    while True:
        chunk = await stream.read(_READ_CHUNK)
        if not chunk:
            break
        remaining = limit - len(kept)
        if remaining > 0:
            kept.extend(chunk[:remaining])
    return bytes(kept)


def _kill_process_tree(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except ProcessLookupError:
        pass


async def run_tool(
    args: Sequence[str],
    timeout: float,
    max_output: int = MAX_OUTPUT_BYTES,
    tracker=None,
    description: str = "",
    target: str = "",
) -> tuple[int, str, str]:
    """Run argv without a shell; return exit code and bounded stdout/stderr."""
    if isinstance(args, (str, bytes)) or not args:
        raise ValueError("args must be a non-empty sequence of argument strings")
    if any(not isinstance(arg, str) or not arg for arg in args):
        raise ValueError("command arguments must be non-empty strings")
    if not math.isfinite(float(timeout)) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number")
    if isinstance(max_output, bool) or not isinstance(max_output, int) or max_output < 0:
        raise ValueError("max_output must be a non-negative integer")

    kwargs = {"stdout": asyncio.subprocess.PIPE, "stderr": asyncio.subprocess.PIPE}
    if os.name == "posix":
        kwargs["start_new_session"] = True
    started = time.time()
    audit = {"argv": _safe_argv(args), "timeout_seconds": float(timeout), "started_at": datetime.now(timezone.utc).isoformat(), "status": "running"}
    _append_command_audit(audit)
    try:
        proc = await asyncio.create_subprocess_exec(*args, **kwargs)
    except Exception as exc:
        audit.update({"status": "spawn_failed", "error": f"{type(exc).__name__}: {str(exc)[:160]}",
                      "duration_seconds": round(time.time() - started, 3)})
        raise
    assert proc.stdout is not None and proc.stderr is not None
    stdout_task = asyncio.create_task(_capture_limited(proc.stdout, max_output))
    stderr_task = asyncio.create_task(_capture_limited(proc.stderr, max_output))
    wait_task = asyncio.create_task(proc.wait())
    try:
        await asyncio.wait_for(asyncio.shield(wait_task), timeout=float(timeout))
        out, err = await asyncio.gather(stdout_task, stderr_task)
    except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
        _kill_process_tree(proc)
        try:
            await asyncio.wait_for(asyncio.shield(wait_task), timeout=5)
        except (asyncio.TimeoutError, Exception):
            pass
        audit.update({"status": "cancelled" if isinstance(exc, asyncio.CancelledError) else "timeout",
                      "duration_seconds": round(time.time() - started, 3)})
        for task in (stdout_task, stderr_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        if isinstance(exc, asyncio.CancelledError):
            raise
        raise ToolTimeout(f"{args[0]} exceeded {timeout:.0f}s and was killed") from exc
    finally:
        if not wait_task.done():
            wait_task.cancel()
        code = proc.returncode if proc.returncode is not None else -1
    duration = round(time.time() - started, 3)
    audit.update({"exit_code": code, "duration_seconds": duration, "status": "completed" if code == 0 else "nonzero"})
    out_str = out.decode(errors="replace")
    err_str = err.decode(errors="replace")
    if tracker is not None:
        try:
            tracker.record(
                cmd=list(args),
                description=description or f"run_tool: {args[0]}",
                target=target or "",
                exit_code=code,
                output=(out_str or err_str)[:50000],
                duration_seconds=duration,
            )
        except Exception:
            pass
    return (code, out_str, err_str)
