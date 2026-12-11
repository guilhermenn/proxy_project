"""Ponto de entrada único: executa todas as fases e experimentos, na ordem.

  python run_all.py --quick     teste rápido (resultados em results_quick/, figures_quick/)
  python run_all.py --full      experimento completo (results/, figures/, docs/)

Opções: --from <etapa> (retoma a partir de uma etapa), --only <etapa> (executa só uma), --skip-download.
Etapas: env, download, dga, dataset, model, tests, e1, e2, e3, e4, e6, e5, e7, e8, e9, report
(o E6 roda antes do E5 porque coleta o *trace* reproduzido no E5).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable

STEPS = [
    ("env", [PY, "-m", "proxyrf.envinfo"], ROOT),
    ("download", [PY, "-m", "proxyrf.data.download"], ROOT),
    ("dga", [PY, "-m", "proxyrf.data.dga"], ROOT),
    ("dataset", [PY, "-m", "proxyrf.data.build_dataset"], ROOT),
    ("model", [PY, "-m", "proxyrf.model"], ROOT),
    ("tests", None, ROOT),
    ("e1", [PY, "e1_offline.py"], ROOT / "experiments"),
    ("e2", [PY, "e2_generalization.py"], ROOT / "experiments"),
    ("e3", [PY, "e3_pareto.py"], ROOT / "experiments"),
    ("e4", [PY, "e4_components.py"], ROOT / "experiments"),
    ("e6", [PY, "e6_browsing.py"], ROOT / "experiments"),
    ("e5", [PY, "e5_replay.py"], ROOT / "experiments"),
    ("e7", [PY, "e7_online_detection.py"], ROOT / "experiments"),
    ("e8", [PY, "e8_throughput.py"], ROOT / "experiments"),
    ("e9", [PY, "e9_sensitivity.py"], ROOT / "experiments"),
    ("report", [PY, "make_report.py"], ROOT / "experiments"),
]


def run_tests(mode: str, env: dict) -> int:
    from proxyrf.config import load_config
    os.environ.update(env)
    res_dir = load_config(mode)["paths"]["results"]
    p = subprocess.run([PY, "-m", "pytest", "-v", "-rs", "--durations=5", str(ROOT / "tests")], cwd=ROOT,
                       env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    report = (f"# pytest — {datetime.now(timezone.utc).isoformat()}\n# código de saída: {p.returncode}\n\n"
              + p.stdout + ("\n--- stderr ---\n" + p.stderr if p.stderr.strip() else ""))
    (res_dir / "tests_report.txt").write_text(report, encoding="utf-8")
    print(p.stdout[-1500:])
    return p.returncode


def main() -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--quick", action="store_true")
    g.add_argument("--full", action="store_true")
    ap.add_argument("--from", dest="start", default=None)
    ap.add_argument("--only", default=None)
    ap.add_argument("--skip-download", action="store_true")
    args = ap.parse_args()
    mode = "full" if args.full else "quick"
    env = dict(os.environ, PROXYRF_MODE=mode, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    names = [s[0] for s in STEPS]
    steps = STEPS
    if args.only:
        steps = [s for s in STEPS if s[0] == args.only]
    elif args.start:
        steps = STEPS[names.index(args.start):]
    if args.skip_download:
        steps = [s for s in steps if s[0] != "download"]
    sys.path.insert(0, str(ROOT / "src"))
    from proxyrf.config import load_config
    res_dir = load_config(mode)["paths"]["results"]
    log_path = res_dir / "run_log.json"
    log = json.loads(log_path.read_text(encoding="utf-8")) if log_path.exists() else []
    t_all = time.time()
    for name, cmd, cwd in steps:
        print(f"\n===== [{mode}] etapa: {name} =====", flush=True)
        t0 = time.time()
        if name == "tests":
            code = run_tests(mode, env)
        else:
            code = subprocess.run(cmd, cwd=cwd, env=env).returncode
        dt = time.time() - t0
        log.append({"mode": mode, "step": name, "exit_code": code, "seconds": round(dt, 1),
                    "finished_utc": datetime.now(timezone.utc).isoformat()})
        log_path.write_text(json.dumps(log, indent=1), encoding="utf-8")
        print(f"----- {name}: código {code} em {dt:.0f} s", flush=True)
        if code != 0:
            print(f"ERRO na etapa {name}; interrompido. Retome com: python run_all.py --{mode} --from {name}")
            return code
    print(f"\nConcluído ({mode}) em {(time.time() - t_all) / 60:.1f} min.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
