"""E3 · Seleção orientada à latência: fronteira de Pareto F1 × p95 da decisão, nas duas formas de inferência."""
from __future__ import annotations

import json

import numpy as np
import pandas as pd

from common import FIG_W_IN, MARKERS, PALETTE, TEXT, TEXT2, cfg, mpl, results_dir, savefig, update_summary, write_table


def main() -> int:
    c = cfg()
    out = results_dir(c, "e3")
    grid = pd.read_csv(out / "raw" / "grid.csv")
    sel = json.loads((c["paths"]["results"] / "model_selection.json").read_text(encoding="utf-8"))
    B = c["policy"]["budget_ms"]
    cols = ["config", "n_estimators", "max_depth", "max_features", "cv_f1_mean", "cv_f1_std", "total_nodes",
            "extract_median_ms", "fast_median_ms", "fast_p95_ms", "proba_median_ms", "proba_p95_ms",
            "decision_fast_p95_ms", "decision_proba_p95_ms", "pareto_fast", "pareto_proba",
            "within_budget_fast", "within_budget_proba", "selected"]
    tab = grid[cols].sort_values(["n_estimators", "max_depth", "max_features"], na_position="last")
    write_table(tab, out / "summary.csv")

    plt = mpl()
    fig, ax = plt.subplots(figsize=(FIG_W_IN, FIG_W_IN * 0.6))
    for j, (form, col, pcol, lab) in enumerate([
            ("proba", "decision_proba_p95_ms", "pareto_proba", "predict_proba"),
            ("fast", "decision_fast_p95_ms", "pareto_fast", "percurso direto")]):
        ax.scatter(grid[col], grid["cv_f1_mean"], s=28, color=PALETTE[j], marker=MARKERS[j], alpha=0.55,
                   edgecolor="white", linewidth=0.5, label=f"{lab} (todas as configurações)")
        fr = grid[grid[pcol]].sort_values(col)
        ax.plot(fr[col], fr["cv_f1_mean"], color=PALETTE[j], lw=2, ls="-" if j else "--",
                marker=MARKERS[j], ms=6, label=f"{lab}: fronteira de Pareto")
    s = grid[grid["selected"]].iloc[0]
    ax.scatter([s["decision_fast_p95_ms"]], [s["cv_f1_mean"]], s=140, facecolor="none", edgecolor=TEXT, lw=1.6,
               zorder=5)
    ax.annotate(f"escolhida: {s['config']}", (s["decision_fast_p95_ms"], s["cv_f1_mean"]),
                xytext=(12, -22), textcoords="offset points", fontsize=8.5, color=TEXT,
                arrowprops={"arrowstyle": "-", "color": TEXT2, "lw": 0.8})
    ax.axvline(B, color=TEXT2, ls="-.", lw=1)
    ax.text(B * 1.05, ax.get_ylim()[0] + 0.002, f"B = {B:g} ms", color=TEXT2, fontsize=8.5)
    ax.set_xscale("log")
    ax.set_xlabel("p95 da decisão por domínio (extração + inferência), ms, escala log")
    ax.set_ylabel("F1 (validação cruzada no treino)")
    ax.legend(loc="lower right", fontsize=7.5)
    savefig(fig, c, "fig_e3_pareto")

    summ = {k: sel[k] for k in ["selected_config", "params", "selected_cv_f1", "selected_decision_fast_p95_ms",
                                "selected_decision_proba_p95_ms", "n_configs", "n_within_budget_fast",
                                "n_within_budget_proba", "best_cv_f1_any", "best_cv_f1_any_config"]}
    summ["pareto_fast_configs"] = grid[grid["pareto_fast"]]["config"].tolist()
    summ["pareto_proba_configs"] = grid[grid["pareto_proba"]]["config"].tolist()
    summ["max_decision_fast_p95_ms"] = float(grid["decision_fast_p95_ms"].max())
    summ["max_decision_proba_p95_ms"] = float(grid["decision_proba_p95_ms"].max())
    summ["cv_f1_range"] = [float(grid["cv_f1_mean"].min()), float(grid["cv_f1_mean"].max())]
    summ["speedup_fast_vs_proba_median"] = float(np.median(grid["proba_median_ms"] / grid["fast_median_ms"]))
    update_summary(c, "E3", summ)
    print(tab.to_string())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
