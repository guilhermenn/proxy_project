"""E5 · Latência em linha com *replay* (H2).

Reproduz o *trace* benigno coletado no E6 (ordem real de conexões por página), misturado a requisições
aos domínios maliciosos do teste (sempre para o sinkhole), por todos os modos, nas duas implementações.
Cada execução usa um processo de proxy novo, com aquecimento descartado (domínios da validação, fora do
*trace*). O *replay* é sequencial e sem os intervalos originais: mede o custo por requisição, não a
concorrência (ver E8). Tudo em *loopback*: não representa redes de longa distância.
"""
from __future__ import annotations

import asyncio
import json
import time

import numpy as np
import pandas as pd

from common import (FIG_W_IN, HATCHES, MARKERS, PALETTE, TEXT, TEXT2, LabServers, ProxyProc, cfg, mpl, results_dir,
                    savefig, update_summary, write_table)
from proxyrf.envinfo import machine_load
from proxyrf.lab_resolver import MaliciousSet
from proxyrf.loadgen import control, flush_path, run_sequential
from proxyrf.metrics import bootstrap_ci, wilcoxon_paired
from proxyrf.model import load_dataset
from proxyrf.telemetry import read_jsonl

ASYNC_MODES = ["direct", "passthrough", "blocklist_static", "rf_proba", "rf_fast", "rf_fast_cache",
               "rf_budget_inline", "rf_budget_failopen", "rf_budget_failclosed"]
MITM_MODES = [m for m in ASYNC_MODES if m != "direct"]
MODE_LABEL = {"direct": "Direto", "passthrough": "Sem classificação", "blocklist_static": "Lista estática",
              "rf_proba": "RF predict_proba", "rf_fast": "RF percurso direto", "rf_fast_cache": "RF + cache",
              "rf_budget_inline": "RF + cache + B (sem executor)", "rf_budget_failopen": "RF + cache + B fail-open",
              "rf_budget_failclosed": "RF + cache + B fail-closed"}


def build_requests(c, df: pd.DataFrame) -> tuple[list[dict], list[dict]]:
    e6 = c["paths"]["results"] / "e6" / "raw" / "trace.csv"
    tr = pd.read_csv(e6)
    tr = tr[~tr["malicious_listed"]].sort_values(["page", "t_rel_ms"])
    ben = tr.head(c["e5"]["benign_requests"])
    reqs = [{"domain": r.domain, "scheme": r.scheme, "label": 0, "cls": "benign", "page": int(r.page)}
            for r in ben.itertuples()]
    rng = np.random.default_rng(c["seed"] + 5)
    mal = df[(df["split_random"] == "test") & (df["label"] == 1)]
    n_mal = min(c["e5"]["malicious_requests"], len(mal))
    pick = mal.iloc[rng.choice(len(mal), n_mal, replace=False)]
    mal_reqs = [{"domain": r.domain, "scheme": "http" if r.cls == "malware" else "https", "label": 1,
                 "cls": r.cls, "page": -1} for r in pick.itertuples()]
    pos = np.sort(rng.integers(0, len(reqs) + 1, len(mal_reqs)))[::-1]
    for p, m in zip(pos, mal_reqs):
        reqs.insert(int(p), m)
    val = df[df["split_random"] == "val"]
    trace_doms = {r["domain"] for r in reqs}
    wdoms = [d for d in val["domain"].sample(frac=1, random_state=c["seed"]).tolist() if d not in trace_doms]
    warm = [{"domain": d, "scheme": "https"} for d in wdoms[:c["e5"]["warmup"]]]
    return reqs, warm


def run_all_modes(c, reqs, warm, out, mal, impls=("asyncio", "mitmproxy"), budgets=None, modes_override=None,
                  tag="e5") -> pd.DataFrame:
    lab = LabServers()
    rows = []
    rng = np.random.default_rng(c["seed"] + 55)
    tel_dir = out / "raw" / "telemetry"
    tel_dir.mkdir(parents=True, exist_ok=True)
    try:
        for run in range(c["e5"]["runs"]):
            configs = []
            for impl in impls:
                modes = modes_override or (ASYNC_MODES if impl == "asyncio" else MITM_MODES)
                for m in modes:
                    for b in (budgets or [None]):
                        configs.append((impl, m, b))
            for k in rng.permutation(len(configs)):
                impl, mode, budget = configs[k]
                t0 = time.time()
                if mode == "direct":
                    asyncio.run(run_sequential(warm, None, lab.route(mal)))
                    res = asyncio.run(run_sequential(reqs, None, lab.route(mal)))
                    tf = None
                else:
                    p = ProxyProc(impl, mode, lab, budget_ms=budget)
                    try:
                        asyncio.run(run_sequential(warm, p.addr))
                        p.control("/reset_keep_cache")  # zera estatísticas/telemetria, mantém só os domínios de aquecimento
                        res = asyncio.run(run_sequential(reqs, p.addr))
                        btag = "" if budget is None else f"_B{budget:g}"
                        tf = tel_dir / f"{tag}_{impl}_{mode}{btag}_run{run}.jsonl"
                        if tf.exists():
                            tf.unlink()
                        st = p.control("/stats")
                        asyncio.run(control(p.addr, flush_path(tf)))
                    finally:
                        p.close()
                for r, q in zip(res, reqs):
                    rows.append({"run": run, "impl": impl, "mode": mode, "budget_ms": budget, "i": r["i"],
                                 "domain": q["domain"], "label": q["label"], "cls": q["cls"], "scheme": q["scheme"],
                                 "latency_ms": r["latency_ms"], "result": r["result"], "code": r["code"]})
                print(f"run {run} {impl:9s} {mode:22s} B={budget} {time.time() - t0:5.1f}s "
                      f"med={np.median([r['latency_ms'] for r in res]):.3f}ms", flush=True)
    finally:
        lab.close()
    return pd.DataFrame(rows)


def analyze(c, out, raw: pd.DataFrame) -> dict:
    nboot, seed = c["stats"]["bootstrap"], c["seed"]
    B = c["policy"]["budget_ms"]
    raw = raw.copy()
    # latência por requisição: mediana entre execuções (pareamento por índice do trace)
    per_req = raw.groupby(["impl", "mode", "i", "label"], as_index=False)["latency_ms"].median()
    rows, tests = [], []
    for impl in raw["impl"].unique():
        base = per_req[(per_req.impl == impl) & (per_req["mode"] == "passthrough")].set_index("i")["latency_ms"]
        for mode in raw[raw.impl == impl]["mode"].unique():
            sub = per_req[(per_req.impl == impl) & (per_req["mode"] == mode)].set_index("i")
            pooled = raw[(raw.impl == impl) & (raw["mode"] == mode)]
            lat_b = sub[sub["label"] == 0]["latency_ms"]
            d = (lat_b - base.reindex(lat_b.index)).dropna().to_numpy()
            r = {"impl": impl, "mode": mode, "n_requests": int(len(sub)),
                 "median_ms": float(lat_b.median()), "p95_ms": float(lat_b.quantile(0.95)),
                 "p99_ms": float(lat_b.quantile(0.99)),
                 "errors": int((pooled["result"] == "error").sum()),
                 "blocked_benign": int(((pooled["result"] == "blocked") & (pooled["label"] == 0)).sum()),
                 "blocked_malicious": int(((pooled["result"] == "blocked") & (pooled["label"] == 1)).sum())}
            if mode not in ("passthrough", "direct") and len(d):
                med, lo, hi = bootstrap_ci(d, n_boot=nboot, seed=seed, stat=np.median)
                p95, p95lo, p95hi = bootstrap_ci(d, n_boot=nboot, seed=seed, stat=lambda x: np.percentile(x, 95))
                r.update({"dL_median_ms": med, "dL_median_ci_low": lo, "dL_median_ci_high": hi,
                          "dL_p95_ms": p95, "dL_p95_ci_low": p95lo, "dL_p95_ci_high": p95hi,
                          "dL_p99_ms": float(np.percentile(d, 99)),
                          "dL_p95_of_diff_le_B": bool(p95 <= B)})
                w = wilcoxon_paired(lat_b.to_numpy(), base.reindex(lat_b.index).to_numpy())
                tests.append({"impl": impl, "a": mode, "b": "passthrough", **w})
            rows.append(r)
    summ = pd.DataFrame(rows)

    # comparações-chave adicionais (pareadas por requisição benigna)
    def pair(impl_a, mode_a, impl_b, mode_b):
        a = per_req[(per_req.impl == impl_a) & (per_req["mode"] == mode_a) & (per_req.label == 0)].set_index("i")["latency_ms"]
        b = per_req[(per_req.impl == impl_b) & (per_req["mode"] == mode_b) & (per_req.label == 0)].set_index("i")["latency_ms"]
        idx = a.index.intersection(b.index)
        if len(idx) == 0:
            return None
        return {"impl": f"{impl_a} vs {impl_b}", "a": mode_a, "b": mode_b,
                **wilcoxon_paired(a.loc[idx].to_numpy(), b.loc[idx].to_numpy())}
    for spec in [("asyncio", "rf_proba", "asyncio", "rf_fast"), ("asyncio", "rf_fast", "asyncio", "rf_fast_cache"),
                 ("asyncio", "rf_budget_failopen", "asyncio", "rf_fast_cache"),
                 ("asyncio", "rf_budget_inline", "asyncio", "rf_fast_cache"),
                 ("asyncio", "rf_budget_failopen", "asyncio", "rf_budget_failclosed"),
                 ("mitmproxy", "passthrough", "asyncio", "passthrough"),
                 ("mitmproxy", "rf_fast_cache", "asyncio", "rf_fast_cache"),
                 ("asyncio", "passthrough", "asyncio", "direct")]:
        t = pair(*spec)
        if t:
            tests.append(t)
    tests = pd.DataFrame(tests)

    # telemetria: decomposição por etapa e taxa de contingência
    tel_rows, stage_rows = [], []
    for f in sorted((out / "raw" / "telemetry").glob("e5_*.jsonl")):
        parts = f.stem.split("_")
        impl = parts[1]
        mode = "_".join(parts[2:-1])
        run = int(parts[-1].replace("run", ""))
        for e in read_jsonl(f):
            if "host" not in e:
                continue
            tel_rows.append({"impl": impl, "mode": mode, "run": run, **{k: e.get(k) for k in [
                "host", "method", "action", "source", "budget_exceeded", "intercept_us", "cache_us", "extract_us",
                "infer_us", "wait_us", "policy_us", "decision_us", "connect_us", "total_us", "sni_mismatch"]}})
    tel = pd.DataFrame(tel_rows)
    if len(tel):
        tel.to_csv(out / "raw" / "telemetry_all.csv.gz", index=False, compression="gzip")
        for (impl, mode), g in tel.groupby(["impl", "mode"]):
            model = g[g["source"].isin(["model", "contingency"])]
            r = {"impl": impl, "mode": mode, "events": len(g),
                 "cache_hit_ratio": float((g["source"] == "cache").mean()),
                 "non_cache_decisions": int(len(model)),
                 "contingency": int((g["source"] == "contingency").sum()),
                 "budget_exceeded": int(g["budget_exceeded"].fillna(False).astype(bool).sum()),
                 "contingency_rate": float(g["budget_exceeded"].fillna(False).astype(bool).sum() / len(model))
                 if len(model) else 0.0,
                 "sni_mismatch": int(g["sni_mismatch"].fillna(False).astype(bool).sum())}
            for col in ["decision_us", "intercept_us", "cache_us", "extract_us", "infer_us", "wait_us", "policy_us",
                        "connect_us", "total_us"]:
                v = pd.to_numeric(g[col], errors="coerce").dropna()
                vm = pd.to_numeric(model[col], errors="coerce").dropna()
                r[f"{col}_median_all"] = float(v.median()) if len(v) else np.nan
                r[f"{col}_p95_all"] = float(v.quantile(0.95)) if len(v) else np.nan
                r[f"{col}_median_miss"] = float(vm.median()) if len(vm) else np.nan
                r[f"{col}_p95_miss"] = float(vm.quantile(0.95)) if len(vm) else np.nan
                r[f"{col}_p99_miss"] = float(vm.quantile(0.99)) if len(vm) else np.nan
            stage_rows.append(r)
    stages = pd.DataFrame(stage_rows)
    write_table(summ, out / "summary.csv")
    write_table(tests, out / "wilcoxon.csv", ".4g")
    write_table(stages, out / "stages.csv", ".2f")
    return {"summ": summ, "tests": tests, "stages": stages}


def figures(c, out, A) -> None:
    summ, stages = A["summ"], A["stages"]
    plt = mpl()
    order = [m for m in ASYNC_MODES if m not in ("direct", "passthrough")]
    fig, ax = plt.subplots(figsize=(FIG_W_IN, FIG_W_IN * 0.55))
    y = np.arange(len(order))
    for j, impl in enumerate(["asyncio", "mitmproxy"]):
        s = summ[summ.impl == impl].set_index("mode").reindex(order)
        if s["dL_p95_ms"].isna().all():
            continue
        v = s["dL_p95_ms"].to_numpy()
        err = np.vstack([v - s["dL_p95_ci_low"].to_numpy(), s["dL_p95_ci_high"].to_numpy() - v])
        ax.barh(y + (j - 0.5) * 0.38, v, 0.36, color=PALETTE[j], hatch=HATCHES[j], edgecolor="white",
                xerr=err, capsize=2, error_kw={"ecolor": TEXT, "lw": 0.8}, label=impl)
        for yi, vi in zip(y, v):
            if not np.isnan(vi):
                ax.text(max(vi, 0) + 0.15, yi + (j - 0.5) * 0.38, f"{vi:.2f}".replace(".", ","), va="center",
                        fontsize=7.5)
    ax.axvline(c["policy"]["budget_ms"], color=TEXT2, ls="-.", lw=1)
    ax.text(c["policy"]["budget_ms"], len(order) - 0.4, " B = 10 ms", color=TEXT2, fontsize=8.5)
    ax.set_yticks(y, [MODE_LABEL[m] for m in order], fontsize=8.5)
    ax.invert_yaxis()
    ax.set_xlabel("ΔL no p95 por requisição benigna (ms), IC 95% por bootstrap")
    ax.grid(axis="y", visible=False)
    ax.legend(loc="lower right")
    savefig(fig, c, "fig_e5_delta_latency")

    st = stages[(stages.impl == "asyncio")].set_index("mode").reindex(
        ["passthrough", "rf_proba", "rf_fast", "rf_fast_cache", "rf_budget_failopen"])
    comps = [("intercept_us", "interceptação"), ("cache_us", "cache"), ("extract_us", "extração"),
             ("infer_us", "inferência"), ("wait_us", "espera do executor (excesso)"), ("policy_us", "política"),
             ("connect_us", "conexão à origem")]
    fig, ax = plt.subplots(figsize=(FIG_W_IN, FIG_W_IN * 0.45))
    left = np.zeros(len(st))
    yy = np.arange(len(st))
    for k, (col, lab) in enumerate(comps):
        v = st[f"{col}_median_miss"].fillna(0).to_numpy() / 1e3
        if col == "wait_us":  # a espera inclui extração+inferência executadas na outra thread
            v = np.maximum(v - (st["extract_us_median_miss"].fillna(0) + st["infer_us_median_miss"].fillna(0)).to_numpy() / 1e3, 0)
        ax.barh(yy, v, left=left, color=PALETTE[k % len(PALETTE)], hatch=HATCHES[k % len(HATCHES)],
                edgecolor="white", height=0.6, label=lab)
        left += v
    ax.set_yticks(yy, [MODE_LABEL[m] for m in st.index], fontsize=8.5)
    ax.invert_yaxis()
    ax.set_xlabel("Tempo mediano no proxy por decisão sem cache (ms)")
    ax.grid(axis="y", visible=False)
    ax.legend(fontsize=7.5, ncol=2, loc="lower right")
    savefig(fig, c, "fig_e5_stages")


def main() -> int:
    c = cfg()
    out = results_dir(c, "e5")
    df = load_dataset(c)
    mal = MaliciousSet.from_file(c["paths"]["processed"] / "malicious_guard.txt")
    reqs, warm = build_requests(c, df)
    pd.DataFrame(reqs).to_csv(out / "raw" / "requests.csv", index=False)
    load_before = machine_load()
    raw = run_all_modes(c, reqs, warm, out, mal)
    raw.to_csv(out / "raw" / "latency.csv.gz", index=False, compression="gzip")
    A = analyze(c, out, raw)
    figures(c, out, A)
    summ, stages = A["summ"], A["stages"]

    def get(impl, mode, k, tab=summ):
        r = tab[(tab.impl == impl) & (tab["mode"] == mode)]
        return None if r.empty or k not in r or pd.isna(r[k].iloc[0]) else float(r[k].iloc[0])
    payload = {
        "n_requests": len(reqs), "n_benign": sum(1 for r in reqs if r["label"] == 0),
        "n_malicious": sum(1 for r in reqs if r["label"] == 1), "runs": c["e5"]["runs"], "warmup": len(warm),
        "machine_load_before": load_before,
        "modes": {f"{r.impl}|{r.mode}": {k: (None if pd.isna(v) else (bool(v) if isinstance(v, (bool, np.bool_)) else float(v)))
                                          for k, v in r.items() if k not in ("impl", "mode")}
                  for _, r in summ.iterrows()},
        "stages": {f"{r.impl}|{r.mode}": {k: (None if pd.isna(v) else float(v)) for k, v in r.items()
                                           if k not in ("impl", "mode")} for _, r in stages.iterrows()},
        "wilcoxon": A["tests"].to_dict(orient="records"),
    }
    h2_mode = "rf_budget_failopen"
    payload["h2_mode"] = h2_mode
    payload["h2_dL_p95_ms"] = get("asyncio", h2_mode, "dL_p95_ms")
    payload["h2_dL_p95_ci_high"] = get("asyncio", h2_mode, "dL_p95_ci_high")
    payload["h2_decision_p95_miss_ms"] = (get("asyncio", h2_mode, "decision_us_p95_miss", stages) or 0) / 1e3
    payload["h2_confirmed"] = bool(payload["h2_dL_p95_ms"] is not None and payload["h2_dL_p95_ms"] <= c["policy"]["budget_ms"]
                                   and payload["h2_decision_p95_miss_ms"] <= c["policy"]["budget_ms"])
    update_summary(c, "E5", payload)
    print(summ.to_string())
    print(stages[["impl", "mode", "cache_hit_ratio", "contingency_rate", "decision_us_median_miss",
                  "decision_us_p95_miss"]].to_string())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
