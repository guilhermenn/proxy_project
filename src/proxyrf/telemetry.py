"""Registro de eventos e tempos por etapa (JSONL), com escrita fora do caminho crítico."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path


class Telemetry:
    """Acumula eventos em memória; ``flush`` grava em JSONL (chamado fora das medições)."""

    def __init__(self, path: Path | None = None, enabled: bool = True):
        self.path = Path(path) if path else None
        self.enabled = enabled
        self.events: list[dict] = []
        self._lock = threading.Lock()
        self.t0_ns = time.perf_counter_ns()
        self.wall0 = time.time()

    def record(self, ev: dict) -> None:
        if self.enabled:
            self.events.append(ev)  # list.append é atômico no CPython

    def flush(self, path: Path | None = None, reset: bool = True) -> int:
        p = Path(path) if path else self.path
        with self._lock:
            evs, n = self.events, len(self.events)
            if reset:
                self.events = []
        if p is not None and evs:
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "a", encoding="utf-8") as f:
                for e in evs:
                    f.write(json.dumps(e, separators=(",", ":")) + "\n")
        return n


def read_jsonl(path: Path) -> list[dict]:
    out = []
    p = Path(path)
    if not p.exists():
        return out
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out
