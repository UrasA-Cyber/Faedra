# Uras AKAS | urasakas.com
# core/command_tracker.py
import time, json, subprocess
from dataclasses import dataclass, asdict, field
from typing import List, Dict, Any
from pathlib import Path


@dataclass
class CommandRecord:
    command: str
    description: str
    target: str
    output: str
    exit_code: int
    duration_seconds: float
    timestamp: float
    finding_ids: List[str] = field(default_factory=list)


class CommandTracker:
    """Her dış komutu kaydeder. Raporun 'Kullanılan Komutlar' bölümünü besler."""

    def __init__(self):
        self.records: List[CommandRecord] = []

    def execute(self, cmd: List[str], description: str, target: str,
                timeout: int = 300) -> CommandRecord:
        start = time.time()
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            out, code = (r.stdout or r.stderr), r.returncode
        except subprocess.TimeoutExpired:
            out, code = f"<TIMEOUT after {timeout}s>", -1
        rec = CommandRecord(
            command=" ".join(cmd),
            description=description,
            target=target,
            output=out,
            exit_code=code,
            duration_seconds=round(time.time() - start, 2),
            timestamp=time.time(),
        )
        self.records.append(rec)
        return rec

    def record(self, cmd: List[str], description: str, target: str,
               exit_code: int, output: str, duration_seconds: float) -> CommandRecord:
        """Record an externally-executed command (e.g. via utils.proc.run_tool).
        Unlike execute(), this does NOT run the command — it just persists the audit record."""
        rec = CommandRecord(
            command=" ".join(cmd),
            description=description,
            target=target,
            output=output,
            exit_code=exit_code,
            duration_seconds=round(duration_seconds, 2),
            timestamp=time.time(),
        )
        self.records.append(rec)
        return rec

    def link_finding(self, cmd_record: CommandRecord, finding_id: str):
        cmd_record.finding_ids.append(finding_id)

    def to_dict(self) -> List[Dict[str, Any]]:
        return [asdict(r) for r in self.records]

    def export(self, path: Path):
        path.write_text(json.dumps(self.to_dict(), indent=2))