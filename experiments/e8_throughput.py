"""E8 · Vazão e recursos: concorrência crescente até o p95 passar do limite ou surgirem erros.

Critério de sustentação (registrado): todas as requisições concluídas (erros = 0) e
p95(latência) <= p95(passthrough, mesma implementação, concorrência 1) + B.
CPU e memória do processo do proxy medidas com psutil durante cada nível.
"""
from __future__ import annotations

import asyncio
import time

import numpy as np
import pandas as pd

from common import (FIG_W_IN, MARKERS, PALETTE, TEXT2, LabServers, ProxyProc, cfg, mpl, results_dir, savefig,
                    update_summary, write_table)
from proxyrf.envinfo import machine_load
from proxyrf.loadgen import run_concurrent, run_sequential

MODES = ["passthrough", "rf_fast", "rf_fast_cache", "rf_budget_failopen", "rf_budget_failclosed"]


def main() -> int:
    c = cfg()
    out = results_dir(c, "e8")
    B = c["policy"]["budget_ms"]
    reqs0 = pd.read_csv(c["paths"]["results"] / "e5" / "raw" / "requests.csv").to_dict("records")
    n = c["e8"]["requests_per_level"]
    reqs = [{"domain": reqs0[i % len(reqs0)]["domain"], "scheme": reqs0[i % len(reqs0)]["scheme"]} for i in range(n)]
    warm = [{"domain": f"aquecimento-{i}.example", "scheme": "https"} for i in range(50)]
    load_before = machine_load()
    lab = LabServers()
    rows = []
    try:
        for impl in ["asyncio", "mitmproxy"]:
            base_p95 = None
            for mode in MODES:
                p = ProxyProc(impl, mode, lab)
                try:
                    asyncio.run(run_sequential(warm, p.addr))
                    for conc in c["e8"]["concurrency"]:
                        p.control("/reset")
                        p.ps.cpu_percent(None)
                        rss0 = p.ps.memory_info().rss
                        res, dur = asyncio.run(run_concurrent(reqs, p.addr, conc))
                        cpu = p.ps.cpu_percent(None)
                        rss = p.ps.memory_info().rss
                        st = p.control("/stats")
                        lat = np.array([r["latency_ms"] for r in res])
                        err = sum(r["result"] == "error" for r in res)
                        p95 = float(np.percentile(lat, 95))
                        if mode == "passthrough" and conc == c["e8"]["concurrency"][0]:
                            base_p95 = p95
                        limit = (base_p95 if base_p95 is not None else p95) + B
                        ok = err == 0 and p95 <= limit
                        eng = st.get("engine", {})
                        rows.append({"impl": impl, "mode": mode, "concurrency": conc, "requests": len(res),
                                     "duration_s": dur, "throughput_rps": len(res) / dur,
                                     "p50_ms": float(np.median(lat)), "p95_ms": p95, "p99_ms": float(np.percentile(lat, 99)),
                                     "errors": int(err), "cpu_percent": cpu, "rss_mb": rss / 2**20,
                                     "rss_delta_mb": (rss - rss0) / 2**20, "contingency": eng.get("contingency", 0),
                                     "limit_p95_ms": limit, "sustained": bool(ok)})
                        r = rows[-1]
                        print(f"{impl:9s} {mode:22s} c={conc:4d} {r['throughput_rps']:8.1f} req/s p95={p95:8.2f}ms "
                              f"err={err} cpu={cpu:5.1f}% rss={r['rss_mb']:.0f}MB ok={ok}", flush=True)
                        if not ok:
                            break
                finally:
                    p.close()
    finally:
        lab.close()
    raw = pd.DataFrame(rows)
    raw.to_csv(out / "raw" / "levels.csv", index=False)
    best = []
    for (impl, mode), g in raw.groupby(["impl", "mode"]):
        s = g[g["sustained"]]
        top = s.sort_values("throughput_rps").iloc[-1] if len(s) else None
        best.append({"impl": impl, "mode": mode,
                     "max_sustained_rps": float(top["throughput_rps"]) if top is not None else np.nan,
                     "at_concurrency": int(top["concurrency"]) if top is not None else np.nan,
                     "p95_ms_at_max": float(top["p95_ms"]) if top is not None else np.nan,
                     "cpu_percent_at_max": float(top["cpu_percent"]) if top is not None else np.nan,
                     "rss_mb_max": float(g["rss_mb"].max()),
                     "peak_rps_any": float(g["throughput_rps"].max())})
    best = pd.DataFrame(best)
    write_table(best, out / "summary.csv", ".2f")

    plt = mpl()
    fig, axes = plt.subplots(1, 2, figsize=(FIG_W_IN, FIG_W_IN * 0.45), sharey=True)
    for ax, impl in zip(axes, ["asyncio", "mitmproxy"]):
        for j, mode in enumerate(MODES):
            g = raw[(raw.impl == impl) & (raw["mode"] == mode)]
            ax.plot(g["concurrency"], g["throughput_rps"], marker=MARKERS[j], color=PALETTE[j], lw=1.6,
                    label=mode)
        ax.set_xscale("log", base=2)
        ax.set_title(impl)
        ax.set_xlabel("Concorrência (clientes simultâneos)")
    axes[0].set_ylabel("Vazão (requisições/s)")
    axes[1].legend(fontsize=7.5)
    savefig(fig, c, "fig_e8_throughput")

    update_summary(c, "E8", {"criterion": "erros = 0 e p95 <= p95(passthrough, c=1) + B",
                             "machine_load_before": load_before,
                             "best": {f"{r.impl}|{r.mode}": {k: (None if pd.isna(v) else float(v)) for k, v in r.items()
                                                             if k not in ("impl", "mode")} for _, r in best.iterrows()}})
    print(best.to_string())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
