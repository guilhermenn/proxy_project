"""Utilidades comuns dos experimentos: configuração, resumo, figuras e processos do laboratório."""
from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from proxyrf.config import ROOT, load_config, results_dir  # noqa: F401

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

PY = sys.executable

# Paleta categórica de referência validada (skill dataviz: validate_palette.js, modo claro, todas as checagens
# PASS). Contraste < 3:1 de alguns tons é compensado com hachuras/marcadores e rótulos diretos, que também
# tornam as figuras legíveis em tons de cinza.
PALETTE = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
HATCHES = ["", "//", "..", "xx", "\\\\", "++", "oo", "--"]
MARKERS = ["o", "s", "^", "D", "v", "P", "X", "*"]
TEXT = "#191919"
TEXT2 = "#666666"
FIG_W_IN = 15 / 2.54  # 15 cm


def cfg():
    return load_config()


# ------------------------------------------------------------------------------ resumo
def update_summary(c: dict, key: str, payload: dict) -> None:
    p = c["paths"]["results"] / "summary.json"
    data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    data[key] = payload
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=_json_default), encoding="utf-8")


def _json_default(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return None if np.isnan(o) else float(o)
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, Path):
        return o.as_posix()
    if isinstance(o, pd.Timestamp):
        return o.isoformat()
    return str(o)


def write_table(df: pd.DataFrame, path_csv: Path, floatfmt: str = ".4f") -> None:
    """Grava CSV e uma versão Markdown ao lado."""
    df.to_csv(path_csv, index=False)
    md = path_csv.with_suffix(".md")
    cols = list(df.columns)
    lines = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        cells = []
        for v in r.values:
            if isinstance(v, (float, np.floating)):
                cells.append("" if np.isnan(v) else format(v, floatfmt))
            else:
                cells.append(str(v))
        lines.append("| " + " | ".join(cells) + " |")
    md.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ------------------------------------------------------------------------------ figuras
def mpl():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "font.size": 9.5, "axes.titlesize": 10, "axes.labelsize": 9.5, "xtick.labelsize": 9,
        "ytick.labelsize": 9, "legend.fontsize": 9, "font.family": "DejaVu Sans",
        "axes.edgecolor": TEXT2, "axes.labelcolor": TEXT, "xtick.color": TEXT2, "ytick.color": TEXT2,
        "text.color": TEXT, "axes.spines.top": False, "axes.spines.right": False,
        "axes.grid": True, "grid.color": "#e6e6e6", "grid.linewidth": 0.6, "axes.axisbelow": True,
        "lines.linewidth": 2.0, "lines.markersize": 6, "savefig.dpi": 300, "figure.dpi": 100,
        "hatch.linewidth": 0.8, "legend.frameon": False,
    })
    return plt


def savefig(fig, c: dict, name: str) -> Path:
    out = c["paths"]["figures"] / f"{name}.png"
    fig.savefig(out, dpi=300, bbox_inches="tight", facecolor="white")
    import matplotlib.pyplot as plt
    plt.close(fig)
    return out


# ------------------------------------------------------------------------------ processos do laboratório
def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait_port(port: int, timeout: float = 60.0) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"porta {port} não abriu")


class LabServers:
    """Sinkhole + origem simulada em um processo separado."""

    def __init__(self):
        self.sink_port, self.origin_port = free_port(), free_port()
        self.proc = subprocess.Popen([PY, "-m", "proxyrf.sinkhole", "--sinkhole-port", str(self.sink_port),
                                      "--origin-port", str(self.origin_port)],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.proc.stdout.readline()
        _wait_port(self.origin_port)

    def stats(self) -> dict:
        import urllib.request
        out = {}
        for role, port in (("sinkhole", self.sink_port), ("origin", self.origin_port)):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/__stats", timeout=10) as r:
                out[role] = json.loads(r.read())
        return out

    def route(self, malset):
        def f(domain):
            return ("127.0.0.1", self.sink_port if malset.matches(domain) else self.origin_port)
        return f

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


class ProxyProc:
    """Proxy (asyncio ou mitmproxy) em processo separado, para medir CPU/memória e não dividir o GIL."""

    def __init__(self, impl: str, mode: str, lab: LabServers, telemetry: Path | None = None,
                 model: str = "rf_random", blocklist: str = "blocklist_random", budget_ms: float | None = None,
                 tau: float | None = None, resolver: str = "replay"):
        self.impl, self.mode = impl, mode
        self.port = free_port()
        env = dict(os.environ)
        if impl == "asyncio":
            cmd = [PY, "-m", "proxyrf.proxy_asyncio", "--mode", mode, "--model", model, "--blocklist", blocklist,
                   "--port", str(self.port), "--sinkhole-port", str(lab.sink_port),
                   "--origin-port", str(lab.origin_port), "--resolver", resolver]
            if telemetry:
                cmd += ["--telemetry", str(telemetry)]
            if budget_ms is not None:
                cmd += ["--budget-ms", str(budget_ms)]
            if tau is not None:
                cmd += ["--tau", str(tau)]
        elif impl == "mitmproxy":
            exe = Path(PY).with_name("mitmdump.exe" if sys.platform == "win32" else "mitmdump")
            cmd = [str(exe), "-q", "-s", str(ROOT / "src/proxyrf/mitm_addon.py"), "--listen-host", "127.0.0.1",
                   "-p", str(self.port), "--set", "connection_strategy=lazy",
                   "--set", f"proxyrf_mode={mode}", "--set", f"proxyrf_model={model}",
                   "--set", f"proxyrf_blocklist={blocklist}",
                   "--set", f"proxyrf_sinkhole_port={lab.sink_port}", "--set", f"proxyrf_origin_port={lab.origin_port}",
                   "--set", f"proxyrf_resolver={resolver}"]
            if telemetry:
                cmd += ["--set", f"proxyrf_telemetry={telemetry}"]
            if budget_ms is not None:
                cmd += ["--set", f"proxyrf_budget_ms={budget_ms}"]
            if tau is not None:
                cmd += ["--set", f"proxyrf_tau={tau}"]
        else:
            raise ValueError(impl)
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        _wait_port(self.port, 120)
        import psutil
        self.ps = psutil.Process(self.proc.pid)

    @property
    def addr(self):
        return ("127.0.0.1", self.port)

    def control(self, path: str) -> dict:
        from proxyrf.loadgen import control
        return asyncio.run(control(self.addr, path))

    def close(self):
        try:
            self.control("/shutdown")
        except Exception:
            pass
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
