"""E2 · Generalização (H4): divisão temporal e famílias de DGA retidas, comparadas a E1."""
from __future__ import annotations

import numpy as np
import pandas as pd

from common import FIG_W_IN, HATCHES, PALETTE, TEXT, cfg, mpl, results_dir, savefig, update_summary, write_table
from proxyrf.metrics import bootstrap_confusion_ci, classification_metrics
from proxyrf.model import StaticBlocklist, load_bundle, load_dataset


def _eval(name, scenario, y, s, pred, nboot, seed, extra=None):
    m = classification_metrics(y, pred, s)
    m.update(bootstrap_confusion_ci(y, pred, n_boot=nboot, seed=seed))
    return {"scenario": scenario, "model": name, **(extra or {}), **m}


def figure(c, res) -> None:
    """Revocação e F1 da RF por cenário (τ = 0,5 e τ calibrado). Pode ser refeita a partir do summary.csv."""
    plt = mpl()
    res = res.copy()
    res["threshold"] = res["threshold"].astype(str)
    scen_order = [s for s in ["aleatorio", "temporal", "dga_vistas", "dga_retidas"] if s in set(res["scenario"])]
    lbl = {"aleatorio": "Aleatória\n(eTLD+1)", "temporal": "Temporal\n(phishing)", "dga_vistas": "DGA\nvistas",
           "dga_retidas": "DGA\nretidas"}
    fig, axes = plt.subplots(1, 2, figsize=(FIG_W_IN, FIG_W_IN * 0.5), sharey=True)
    for ax, metric, title in [(axes[0], "recall", "Revocação"), (axes[1], "f1", "F1")]:
        x = np.arange(len(scen_order))
        for j, thr in enumerate(["0.5", "tau"]):
            sub = res[(res.model == "rf") & (res.threshold == thr)].set_index("scenario").reindex(scen_order)
            v = sub[metric].to_numpy(dtype=float)
            hi = sub[f"{metric}_ci_high"].to_numpy(dtype=float)
            err = np.vstack([v - sub[f"{metric}_ci_low"].to_numpy(dtype=float), hi - v])
            ax.bar(x + (j - 0.5) * 0.4, v, 0.36, color=PALETTE[j], hatch=HATCHES[j], edgecolor="white",
                   yerr=err, capsize=2, error_kw={"ecolor": TEXT, "lw": 0.8},
                   label="τ = 0,5" if thr == "0.5" else "τ calibrado")
            for xi, vi, h in zip(x, v, hi):
                if not np.isnan(vi):
                    ax.text(xi + (j - 0.5) * 0.4, h + 0.02, f"{vi:.2f}".replace(".", ","), ha="center",
                            fontsize=6.5, color=TEXT)
        ax.set_xticks(x, [lbl[s] for s in scen_order], fontsize=7.5)
        ax.set_title(title)
        ax.set_ylim(0, 1.12)
        ax.grid(axis="x", visible=False)
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", ncol=2, fontsize=8, frameon=False, bbox_to_anchor=(0.5, 1.0))
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    savefig(fig, c, "fig_e2_scenarios")


def main() -> int:
    c = cfg()
    out = results_dir(c, "e2")
    nboot, seed = c["stats"]["bootstrap"], c["seed"]
    df = load_dataset(c)
    rows, fam_rows = [], []

    # ---------------- cenário 1 (referência, de E1) e cenário 3: famílias de DGA retidas + benignos do teste
    rf_r = load_bundle(c, "rf_random")
    ben_test = df[(df["split_random"] == "test") & (df["label"] == 0)]
    seen_test = df[df["split_random"] == "test"]
    held = df[df["split_random"] == "heldout_dga"]
    for kind in ["rf", "lr", "dt"]:
        b = rf_r if kind == "rf" else load_bundle(c, f"{kind}_random")
        for scen, sub in [("aleatorio", seen_test), ("dga_retidas", pd.concat([ben_test, held])),
                          ("dga_vistas", pd.concat([ben_test, seen_test[seen_test["cls"] == "dga"]]))]:
            s = b["model"].predict_proba(b["extractor"].transform(sub["domain"]))[:, 1]
            y = sub["label"].to_numpy()
            rows.append(_eval(kind, scen, y, s, (s >= b["tau"]).astype(int), nboot, seed, {"threshold": "tau"}))
            rows.append(_eval(kind, scen, y, s, (s >= 0.5).astype(int), nboot, seed, {"threshold": "0.5"}))
            if kind == "rf" and scen in ("dga_retidas", "dga_vistas"):
                fams = sub[sub["cls"] == "dga"].assign(score=s[(sub["cls"] == "dga").to_numpy()])
                for fam, g in fams.groupby("family"):
                    fam_rows.append({"scenario": scen, "family": fam, "n": len(g),
                                     "recall_tau": float((g["score"] >= b["tau"]).mean()),
                                     "recall_0.5": float((g["score"] >= 0.5).mean()),
                                     "mean_score": float(g["score"].mean())})

    # ---------------- cenário 2: divisão temporal
    meta = {}
    if df["split_temporal"].notna().any():
        tt = df[df["split_temporal"] == "test"]
        y = tt["label"].to_numpy()
        meta = {"temporal_test_n": int(len(tt)), "temporal_test_malicious": int(y.sum())}
        for kind in ["rf", "lr", "dt"]:
            b = load_bundle(c, f"{kind}_temporal")
            s = b["model"].predict_proba(b["extractor"].transform(tt["domain"]))[:, 1]
            for thr_name, thr in [("tau", b["tau"]), ("0.5", 0.5)]:
                pred = (s >= thr).astype(int)
                rows.append(_eval(kind, "temporal", y, s, pred, nboot, seed, {"threshold": thr_name}))
                # subconjunto com eTLD+1 nunca visto no treino temporal (sem vazamento por domínio registrado)
                if "temporal_seen_etld1" in tt:
                    unseen = (~tt["temporal_seen_etld1"].astype(bool)).to_numpy() | (y == 0)
                    rows.append(_eval(kind, "temporal_etld1_inedito", y[unseen], s[unseen], pred[unseen],
                                      nboot, seed, {"threshold": thr_name}))
        bl = StaticBlocklist(c["paths"]["models"] / "blocklist_temporal.json")
        pred = np.array([int(bl.blocks(d)) for d in tt["domain"]])
        rows.append(_eval("blocklist", "temporal", y, None, pred, nboot, seed, {"threshold": "lista"}))
    bl_r = StaticBlocklist(c["paths"]["models"] / "blocklist_random.json")
    for scen, sub in [("dga_retidas", pd.concat([ben_test, held]))]:
        pred = np.array([int(bl_r.blocks(d)) for d in sub["domain"]])
        rows.append(_eval("blocklist", scen, sub["label"].to_numpy(), None, pred, nboot, seed, {"threshold": "lista"}))

    res = pd.DataFrame(rows)
    write_table(res, out / "summary.csv")
    fam = pd.DataFrame(fam_rows)
    write_table(fam, out / "dga_family_recall.csv")

    figure(c, res)

    def g(model, scen, thr, k):
        r = res[(res.model == model) & (res.scenario == scen) & (res.threshold == thr)]
        return None if r.empty or pd.isna(r[k].iloc[0]) else float(r[k].iloc[0])

    summ = {**meta, "rows": {f"{r.model}|{r.scenario}|{r.threshold}": {
        k: (None if pd.isna(r[k]) else float(r[k])) for k in
        ["precision", "recall", "f1", "tfp", "auc", "f1_ci_low", "f1_ci_high", "recall_ci_low", "recall_ci_high", "n"]}
        for _, r in res.iterrows()},
        "dga_family_recall_tau": {f"{r.scenario}|{r.family}": r.recall_tau for _, r in fam.iterrows()}}
    base = g("rf", "aleatorio", "0.5", "recall")
    drops = {}
    for scen in ["temporal", "dga_retidas"]:
        v = g("rf", scen, "0.5", "recall")
        if v is not None and base is not None:
            drops[scen] = {"recall_0.5": v, "recall_random_0.5": base, "drop": base - v,
                           "ci_low": g("rf", scen, "0.5", "recall_ci_low"),
                           "ci_high": g("rf", scen, "0.5", "recall_ci_high"),
                           "random_ci_low": g("rf", "aleatorio", "0.5", "recall_ci_low"),
                           "random_ci_high": g("rf", "aleatorio", "0.5", "recall_ci_high")}
            drops[scen]["ci_disjoint"] = bool(drops[scen]["ci_high"] is not None and drops[scen]["random_ci_low"]
                                              is not None and drops[scen]["ci_high"] < drops[scen]["random_ci_low"])
    summ["h4_drops"] = drops
    update_summary(c, "E2", summ)
    print(res[["scenario", "model", "threshold", "recall", "f1", "tfp"]].to_string())
    print(fam.to_string())
    return 0


if __name__ == "__main__":
    import sys
    if "--fig-only" in sys.argv:  # refaz só a figura a partir de e2/summary.csv (não reavalia o teste)
        _c = cfg()
        figure(_c, pd.read_csv(results_dir(_c, "e2") / "summary.csv"))
        raise SystemExit(0)
    raise SystemExit(main())
