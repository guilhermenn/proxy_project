"""Registra o ambiente de execução em results/env.json."""
from __future__ import annotations

import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from importlib import metadata

import psutil

from proxyrf.config import load_config

LIBS = ["scikit-learn", "numpy", "pandas", "scipy", "joblib", "tldextract", "PyYAML", "psutil",
        "matplotlib", "mitmproxy", "playwright", "pytest", "python-docx", "requests"]


def _cpu_name() -> str:
    if sys.platform == "win32":
        try:
            out = subprocess.run(["powershell", "-NoProfile", "-Command",
                                  "(Get-CimInstance Win32_Processor).Name"],
                                 capture_output=True, text=True, timeout=30).stdout.strip()
            if out:
                return out
        except Exception:
            pass
    return platform.processor() or platform.machine()


def _power_plan() -> str | None:
    if sys.platform != "win32":
        return None
    try:
        return subprocess.run(["powercfg", "/getactivescheme"], capture_output=True, text=True,
                              encoding="oem", errors="replace", timeout=15).stdout.strip() or None
    except Exception:
        return None


def machine_load(sample_s: float = 1.0) -> dict:
    """Carga da máquina no instante (para registrar antes das medições de latência)."""
    cpu = psutil.cpu_percent(interval=sample_s)
    vm = psutil.virtual_memory()
    top = sorted(((p.info["cpu_percent"] or 0.0, p.info["name"]) for p in
                  psutil.process_iter(["name", "cpu_percent"])), reverse=True)[:5]
    return {"utc": datetime.now(timezone.utc).isoformat(), "cpu_percent": cpu,
            "mem_used_percent": vm.percent, "n_processes": len(psutil.pids()),
            "top_processes": [{"name": n, "cpu": c} for c, n in top]}


def collect() -> dict:
    bat = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
    vers = {}
    for lib in LIBS:
        try:
            vers[lib] = metadata.version(lib)
        except metadata.PackageNotFoundError:
            vers[lib] = None
    return {
        "collected_utc": datetime.now(timezone.utc).isoformat(),
        "os": platform.platform(),
        "os_release": platform.release(),
        "python": sys.version.split()[0],
        "python_impl": platform.python_implementation(),
        "cpu": _cpu_name(),
        "cores_physical": psutil.cpu_count(logical=False),
        "cores_logical": psutil.cpu_count(logical=True),
        "cpu_freq_mhz_max": getattr(psutil.cpu_freq(), "max", None),
        "memory_gb": round(psutil.virtual_memory().total / 2**30, 2),
        "on_ac_power": (bat.power_plugged if bat else None),
        "battery_present": bat is not None,
        "power_plan": _power_plan(),
        "libraries": vers,
        "load_at_collection": machine_load(),
    }


def main() -> int:
    cfg = load_config()
    env = collect()
    out = cfg["paths"]["results"] / "env.json"
    out.write_text(json.dumps(env, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: env[k] for k in ("os", "python", "cpu", "cores_logical", "memory_gb", "on_ac_power", "power_plan")}, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
