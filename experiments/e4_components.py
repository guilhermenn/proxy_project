"""E4 · Custo por componente com o modelo e os dados reais, comparado ao microbenchmark da Unidade II.

Parte A (em processo): extração, predict_proba, percurso direto e consulta à cache, por domínio.
Parte B (proxy em processo separado, loopback): mesma configuração da Tabela 2 da Unidade II
(1.500 requisições sequenciais; todas encaminhadas, τ > 1; cache com 10% de domínios distintos).
"""
from __future__ import annotations

import asyncio
import time

import numpy as np
import pandas as pd

from common import (FIG_W_IN, HATCHES, PALETTE, TEXT, LabServers, ProxyProc, cfg, mpl, results_dir, savefig,
                    update_summary, write_table)
from proxyrf.cache import LRUCache
from proxyrf.envinfo import machine_load
from proxyrf.fastforest import FastForest
from proxyrf.lab_resolver import MaliciousSet
from proxyrf.loadgen import run_sequential
from proxyrf.model import load_bundle, load_dataset

# Unidade II (artigo, Seção 3.6 e Tabela 2): valores em ms
UNIT2 = {
    "direct": {"median": 0.31, "p95": 0.43, "p99": 0.54},
    "passthrough": {"median": 0.93, "p95": 1.17, "p99": 1.35},
    "rf_proba": {"median": 5.87, "p95": 8.61, "p99": 10.26},
    "rf_fast": {"median": 1.56, "p95": 2.64, "p99": 2.99},
    "rf_fast_cache": {"median": 1.10, "p95": 6.22, "p99": 7.98},
    "extract_us_median": 14.0, "extract_us_p95": 19.0, "predict_proba_100_trees_ms": 4.2,
}
LABEL = {"direct": "Acesso direto, sem proxy", "passthrough": "Proxy sem classificação",
         "rf_proba": "Proxy + RF (predict_proba)", "rf_fast": "Proxy + RF (percurso direto)",
         "rf_fast_cache": "Proxy + RF + cache LRU (10% distintos)"}


def components(c, domains, warmup=100):
    b = load_bundle(c, "rf_random")
    ext, rf = b["extractor"], b["model"]
    rf.n_jobs = 1
    ff = FastForest(rf)
    cache = LRUCache(c["policy"]["cache_size"])
    for d in domains:
        cache.put(d, ("allow", 0.0))
    pc = time.perf_counter_ns
    rec = []
    for i, d in enumerate(domains):
        t0 = pc()
        x = ext.extract(d)
        t1 = pc()
        rf.predict_proba(np.asarray([x], dtype=np.float64))
        t2 = pc()
        ff.predict_proba_one(x)
        t3 = pc()
        cache.get(d)
        t4 = pc()
        cache.get("miss-" + d)
        t5 = pc()
        if i >= warmup:
            rec.append({"extract_us": (t1 - t0) / 1e3, "predict_proba_us": (t2 - t1) / 1e3,
                        "fast_us": (t3 - t2) / 1e3, "cache_hit_us": (t4 - t3) / 1e3, "cache_miss_us": (t5 - t4) / 1e3})
    return pd.DataFrame(rec), b


def main() -> int:
    c = cfg()
    out = results_dir(c, "e4")
    df = load_dataset(c)
    val = df[df["split_random"] == "val"]
    rng = np.random.default_rng(c["seed"] + 4)
    doms = val["domain"].to_numpy()[rng.choice(len(val), min(len(val), 1600), replace=False)].tolist()
    load_before = machine_load()

    comp, b = components(c, doms)
    comp.to_csv(out / "raw" / "components.csv", index=False)
    crow = []
    for col in comp.columns:
        crow.append({"component": col, "median": comp[col].median(), "p95": comp[col].quantile(0.95),
                     "p99": comp[col].quantile(0.99), "mean": comp[col].mean()})
    ctab = pd.DataFrame(crow)
    write_table(ctab, out / "components_summary.csv", ".2f")

    # ---------------- Parte B: proxy (Tabela 2 da Unidade II), com o modelo selecionado e domínios reais
    n_req = 1500
    distinct = doms[:150]  # 10% de domínios distintos
    reqs = [{"domain": distinct[int(i)], "scheme": "http"} for i in rng.integers(0, len(distinct), n_req)]
    warm = [{"domain": f"aquecimento-{i}.example", "scheme": "http"} for i in range(100)]
    mal = MaliciousSet.from_file(c["paths"]["processed"] / "malicious_guard.txt")
    lab = LabServers()
    runs = c["e5"]["runs"]
    rows = []
    try:
        for run in range(runs):
            for mode in ["direct", "passthrough", "rf_proba", "rf_fast", "rf_fast_cache"]:
                if mode == "direct":
                    asyncio.run(run_sequential(warm, None, lab.route(mal)))
                    res = asyncio.run(run_sequential(reqs, None, lab.route(mal)))
                else:
                    p = ProxyProc("asyncio", mode, lab, tau=2.0)  # τ > 1: tudo encaminhado, como na Unidade II
                    try:
                        asyncio.run(run_sequential(warm, p.addr))
                        res = asyncio.run(run_sequential(reqs, p.addr))
                    finally:
                        p.close()
                for r in res:
                    rows.append({"run": run, "mode": mode, "i": r["i"], "latency_ms": r["latency_ms"],
                                 "result": r["result"]})
    finally:
        lab.close()
    raw = pd.DataFrame(rows)
    raw.to_csv(out / "raw" / "proxy_latency.csv", index=False)
    ok = raw[raw["result"] == "allowed"]
    tab = []
    base_med = ok[ok["mode"] == "passthrough"]["latency_ms"].median()
    for mode in ["direct", "passthrough", "rf_proba", "rf_fast", "rf_fast_cache"]:
        v = ok[ok["mode"] == mode]["latency_ms"]
        tab.append({"mode": mode, "label": LABEL[mode], "n": len(v), "median": v.median(), "p95": v.quantile(0.95),
                    "p99": v.quantile(0.99), "delta_median": (v.median() - base_med) if mode != "direct" else np.nan,
                    "unit2_median": UNIT2[mode]["median"], "unit2_p95": UNIT2[mode]["p95"],
                    "unit2_p99": UNIT2[mode]["p99"],
                    "errors": int((raw[raw["mode"] == mode]["result"] != "allowed").sum())})
    ptab = pd.DataFrame(tab)
    write_table(ptab, out / "summary.csv", ".3f")

    plt = mpl()
    fig, ax = plt.subplots(figsize=(FIG_W_IN, FIG_W_IN * 0.5))
    x = np.arange(len(ptab))
    for j, (col, lab_) in enumerate([("unit2_median", "Unidade II (sintético)"), ("median", "Unidade III (real)")]):
        ax.bar(x + (j - 0.5) * 0.38, ptab[col], 0.36, color=PALETTE[j], hatch=HATCHES[j], edgecolor="white",
               label=lab_)
        for xi, v in zip(x, ptab[col]):
            ax.text(xi + (j - 0.5) * 0.38, v + 0.08, f"{v:.2f}".replace(".", ","), ha="center", fontsize=7.5, color=TEXT)
    ax.set_xticks(x, ["Direto", "Sem\nclassificação", "RF\npredict_proba", "RF percurso\ndireto", "RF + cache"],
                  fontsize=8.5)
    ax.set_ylabel("Latência mediana por requisição (ms)")
    ax.grid(axis="x", visible=False)
    ax.legend()
    savefig(fig, c, "fig_e4_unit2_vs_unit3")

    med = ctab.set_index("component")
    summ = {"n_trees": int(b["params"]["n_estimators"]), "n_features": len(b["feature_names"]),
            "extract_us_median": float(med.loc["extract_us", "median"]), "extract_us_p95": float(med.loc["extract_us", "p95"]),
            "predict_proba_ms_median": float(med.loc["predict_proba_us", "median"]) / 1e3,
            "predict_proba_ms_p95": float(med.loc["predict_proba_us", "p95"]) / 1e3,
            "fast_ms_median": float(med.loc["fast_us", "median"]) / 1e3,
            "fast_ms_p95": float(med.loc["fast_us", "p95"]) / 1e3,
            "cache_hit_us_median": float(med.loc["cache_hit_us", "median"]),
            "speedup_fast_vs_proba": float(med.loc["predict_proba_us", "median"] / med.loc["fast_us", "median"]),
            "proxy_table": {r["mode"]: {k: float(r[k]) if not pd.isna(r[k]) else None
                                        for k in ["median", "p95", "p99", "delta_median"]} for _, r in ptab.iterrows()},
            "unit2": UNIT2, "machine_load_before": load_before, "runs": runs, "requests_per_run": n_req}
    update_summary(c, "E4", summ)
    print(ctab.to_string())
    print(ptab.to_string())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
