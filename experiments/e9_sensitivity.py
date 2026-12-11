"""E9 · Sensibilidade a τ (TFP × revocação e bloqueios indevidos por página) e ao orçamento B.

Parte A usa os escores do teste já calculados no E1 (análise de sensibilidade; τ não é escolhido aqui).
Parte B repete o *replay* do E5 no proxy asyncio com fail-open e fail-closed para cada B, medindo a taxa
de contingência e a perda de detecção. Valores de B abaixo de 5 ms foram acrescentados para expor o
mecanismo, já que a decisão sem cache custa menos de 1 ms (ver DIARIO.md).
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd

from common import (FIG_W_IN, MARKERS, PALETTE, TEXT2, cfg, mpl, results_dir, savefig, update_summary, write_table)
from e5_replay import run_all_modes
from proxyrf.lab_resolver import MaliciousSet
from proxyrf.metrics import classification_metrics
from proxyrf.model import load_dataset
from proxyrf.telemetry import read_jsonl


def main() -> int:
    c = cfg()
    out = results_dir(c, "e9")
    summary = json.loads((c["paths"]["results"] / "summary.json").read_text(encoding="utf-8"))
    e6 = summary.get("E6", {})
    n_new = e6.get("n_new_hosts_median") or c["policy"]["n_per_page_article"]
    n_all = e6.get("n_hosts_median") or c["policy"]["n_per_page_article"]
    n_new_mean = e6.get("n_new_hosts_mean") or n_new

    # ---------------- Parte A: τ
    sc = pd.read_csv(c["paths"]["results"] / "e1" / "raw" / "test_scores.csv")
    y, s = sc["label"].to_numpy(), sc["score_rf"].to_numpy()
    tau_cal = summary["E1"]["rf_tau"]
    taus = sorted(set(np.round(np.concatenate([np.linspace(0.05, 0.95, 19), np.linspace(0.96, 1.0, 9)]), 4)) | {tau_cal})
    rows = []
    for t in taus:
        m = classification_metrics(y, (s >= t).astype(int))
        rows.append({"tau": t, "calibrated": bool(t == tau_cal), "recall": m["recall"], "precision": m["precision"],
                     "f1": m["f1"], "tfp": m["tfp"], "FP": m["FP"],
                     "false_blocks_per_page_n_new_median": n_new * m["tfp"],
                     "false_blocks_per_page_n_new_mean": n_new_mean * m["tfp"],
                     "p_page_break_n_new_median": 1 - (1 - m["tfp"]) ** n_new,
                     "false_blocks_per_page_n28": c["policy"]["n_per_page_article"] * m["tfp"]})
    ta = pd.DataFrame(rows)
    write_table(ta, out / "tau_sweep.csv", ".5f")

    # ---------------- Parte B: B
    df = load_dataset(c)
    reqs = pd.read_csv(c["paths"]["results"] / "e5" / "raw" / "requests.csv").to_dict("records")
    val = df[df["split_random"] == "val"]
    doms = {r["domain"] for r in reqs}
    warm = [{"domain": d, "scheme": "https"} for d in val["domain"].tolist() if d not in doms][:c["e5"]["warmup"]]
    mal = MaliciousSet.from_file(c["paths"]["processed"] / "malicious_guard.txt")
    c2 = dict(c)
    c2["e5"] = dict(c["e5"], runs=max(1, min(3, c["e5"]["runs"])))
    raw = run_all_modes(c2, reqs, warm, out, mal, impls=("asyncio",),
                        modes_override=["rf_budget_failopen", "rf_budget_failclosed"],
                        budgets=c["e9"]["budgets_ms"], tag="e9")
    raw.to_csv(out / "raw" / "latency.csv.gz", index=False, compression="gzip")
    brow = []
    for (mode, b), g in raw.groupby(["mode", "budget_ms"]):
        g = g[g["result"] != "error"]
        m = classification_metrics(g["label"], (g["result"] == "blocked").astype(int))
        cont, nonc, waits = 0, 0, []
        for f in (out / "raw" / "telemetry").glob(f"e9_asyncio_{mode}_B{b:g}_run*.jsonl"):
            for e in read_jsonl(f):
                if e.get("source") in ("model", "contingency"):
                    nonc += 1
                    if e.get("source") == "contingency":
                        cont += 1
                        waits.append(e.get("wait_us", 0) / 1e3)
        ben = g[g["label"] == 0]["latency_ms"]
        brow.append({"mode": mode, "budget_ms": b, "recall": m["recall"], "tfp": m["tfp"], "f1": m["f1"],
                     "contingency_rate": cont / nonc if nonc else 0.0, "contingency": cont,
                     "effective_timeout_ms_median": float(np.median(waits)) if waits else np.nan,
                     "benign_latency_p95_ms": float(ben.quantile(0.95))})
    tb = pd.DataFrame(brow)
    e7 = summary.get("E7", {}).get("offline_same_set", {})
    if e7:
        tb["detection_loss_recall"] = e7["recall"] - tb["recall"]
    write_table(tb, out / "budget_sweep.csv", ".5f")

    plt = mpl()
    fig, axes = plt.subplots(1, 2, figsize=(FIG_W_IN, FIG_W_IN * 0.45))
    a = ta.sort_values("tau")
    axes[0].plot(a["tfp"].clip(lower=1e-6), a["recall"], marker="o", ms=4, color=PALETTE[0])
    cal = a[a["calibrated"]]
    axes[0].scatter(cal["tfp"].clip(lower=1e-6), cal["recall"], s=90, facecolor="none", edgecolor="#191919", zorder=5)
    axes[0].annotate("τ calibrado", (cal["tfp"].clip(lower=1e-6).iloc[0], cal["recall"].iloc[0]), xytext=(8, -14),
                     textcoords="offset points", fontsize=8)
    axes[0].set_xscale("log")
    axes[0].set_xlabel("TFP no teste (escala log)")
    axes[0].set_ylabel("Revocação no teste")
    axes[1].plot(a["tau"], a["false_blocks_per_page_n_new_median"].clip(lower=1e-5), marker="s", ms=4,
                 color=PALETTE[1], label=f"n medido (inéditos, mediana = {n_new:g})".replace(".", ","))
    axes[1].plot(a["tau"], a["false_blocks_per_page_n28"].clip(lower=1e-5), marker="^", ms=4, ls="--",
                 color=PALETTE[2], label="n = 28 (artigo)")
    axes[1].axhline(0.01, color=TEXT2, ls="-.", lw=1)
    axes[1].text(0.06, 0.012, "1 a cada 100 páginas", fontsize=8, color=TEXT2)
    axes[1].set_yscale("log")
    axes[1].set_xlabel("Limiar τ")
    axes[1].set_ylabel("Bloqueios indevidos por página")
    axes[1].legend(fontsize=7.5)
    savefig(fig, c, "fig_e9_tau")

    update_summary(c, "E9", {
        "n_new_median_used": n_new, "n_all_median": n_all, "tau_calibrated": tau_cal,
        "tau_sweep_at_calibrated": ta[ta["calibrated"]].iloc[0].to_dict(),
        "tau_sweep_at_0.5": ta.iloc[(ta["tau"] - 0.5).abs().argsort()[:1]].iloc[0].to_dict(),
        "max_tau_meeting_h3_with_n_new": None if ta[ta["false_blocks_per_page_n_new_median"] <= 0.01].empty else
        float(ta[ta["false_blocks_per_page_n_new_median"] <= 0.01]["tau"].min()),
        "budget_sweep": tb.to_dict(orient="records")})
    print(ta.to_string())
    print(tb.to_string())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
