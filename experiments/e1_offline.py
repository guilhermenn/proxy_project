"""E1 · Qualidade offline (H1): RF selecionada e baselines na divisão aleatória por eTLD+1.

Usa o conjunto de teste uma única vez, com τ e hiperparâmetros já fixados na validação.
"""
from __future__ import annotations

import json
import time

import numpy as np
import pandas as pd
from sklearn.inspection import permutation_importance
from sklearn.metrics import roc_curve

from common import (MARKERS, PALETTE, TEXT2, cfg, mpl, results_dir, savefig, update_summary, write_table,
                    FIG_W_IN)
from proxyrf.metrics import bootstrap_confusion_ci, classification_metrics, tfp_limit
from proxyrf.model import StaticBlocklist, load_bundle, load_dataset

MODEL_LABEL = {"rf": "Random Forest", "lr": "Regressão logística", "dt": "Árvore de decisão",
               "blocklist": "Lista estática"}
CLASS_LABEL = {"phishing": "phishing", "malware": "malware/C2", "dga": "DGA"}


def evaluate(df_test, y, scores, pred, name, scenario, nboot, seed):
    rows = []
    m = classification_metrics(y, pred, scores)
    m.update(bootstrap_confusion_ci(y, pred, n_boot=nboot, seed=seed))
    rows.append({"scenario": scenario, "model": name, "subset": "global", **m})
    ben = (df_test["cls"] == "benign").to_numpy()
    for cls in ["phishing", "malware", "dga"]:
        sel = ben | (df_test["cls"] == cls).to_numpy()
        if (df_test["cls"] == cls).sum() == 0:
            continue
        mc = classification_metrics(y[sel], pred[sel], None if scores is None else scores[sel])
        mc.update(bootstrap_confusion_ci(y[sel], pred[sel], n_boot=nboot, seed=seed))
        rows.append({"scenario": scenario, "model": name, "subset": cls, **mc})
    return rows


def main() -> int:
    c = cfg()
    out = results_dir(c, "e1")
    nboot = c["stats"]["bootstrap"]
    df = load_dataset(c)
    test = df[df["split_random"] == "test"].reset_index(drop=True)
    y = test["label"].to_numpy()
    rows, raw = [], {"domain": test["domain"], "cls": test["cls"], "label": y, "rank_band": test["rank_band"],
                     "source": test["source"]}
    rocs = {}
    bundles = {}
    for kind in ["rf", "lr", "dt"]:
        b = load_bundle(c, f"{kind}_random")
        bundles[kind] = b
        X = b["extractor"].transform(test["domain"])
        s = b["model"].predict_proba(X)[:, 1]
        tau = b["tau"]
        raw[f"score_{kind}"] = s
        for thr_name, thr in [("tau", tau), ("0.5", 0.5)]:
            pred = (s >= thr).astype(int)
            raw[f"pred_{kind}_{thr_name}"] = pred
            for r in evaluate(test, y, s, pred, kind, f"random@{thr_name}", nboot, c["seed"]):
                r["threshold"] = thr
                rows.append(r)
        fpr, tpr, _ = roc_curve(y, s)
        rocs[kind] = (fpr, tpr)
    bl = StaticBlocklist(c["paths"]["models"] / "blocklist_random.json")
    pred_bl = np.array([int(bl.blocks(d)) for d in test["domain"]])
    raw["pred_blocklist"] = pred_bl
    for r in evaluate(test, y, None, pred_bl, "blocklist", "random@lista", nboot, c["seed"]):
        r["threshold"] = np.nan
        rows.append(r)
    res = pd.DataFrame(rows)
    write_table(res, out / "summary.csv")
    pd.DataFrame(raw).to_csv(out / "raw" / "test_scores.csv", index=False)

    # erros por faixa de ranking (benignos) e por fonte, RF com τ e com 0,5
    tb = pd.DataFrame(raw)
    ben = tb[tb["label"] == 0]
    band = []
    for (bnd, src), g in ben.groupby([ben["rank_band"].fillna("sem ranking"), "source"]):
        band.append({"rank_band": bnd, "source": src, "n": len(g),
                     "fp_tau": int(g["pred_rf_tau"].sum()), "tfp_tau": float(g["pred_rf_tau"].mean()),
                     "fp_0.5": int(g["pred_rf_0.5"].sum()), "tfp_0.5": float(g["pred_rf_0.5"].mean()),
                     "mean_score": float(g["score_rf"].mean())})
    band = pd.DataFrame(band)
    write_table(band, out / "errors_by_rank_band.csv", ".5f")

    # importância das características: MDI (treino) e permutação na VALIDAÇÃO (o teste não é reutilizado)
    rf = bundles["rf"]["model"]
    names = bundles["rf"]["feature_names"]
    val = df[df["split_random"] == "val"]
    Xv = bundles["rf"]["extractor"].transform(val["domain"])
    t0 = time.time()
    pi = permutation_importance(rf, Xv, val["label"].to_numpy(), scoring="f1", n_repeats=5,
                                random_state=c["seed"], n_jobs=-1)
    imp = pd.DataFrame({"feature": names, "mdi": rf.feature_importances_, "perm_f1_mean": pi.importances_mean,
                        "perm_f1_std": pi.importances_std}).sort_values("mdi", ascending=False)
    write_table(imp, out / "feature_importance.csv")

    # ---------------- figuras
    plt = mpl()
    fig, ax = plt.subplots(figsize=(FIG_W_IN, FIG_W_IN * 0.62))
    for i, kind in enumerate(["rf", "lr", "dt"]):
        fpr, tpr = rocs[kind]
        auc = res[(res.model == kind) & (res.subset == "global") & (res.scenario == "random@tau")]["auc"].iloc[0]
        ax.plot(fpr, tpr, color=PALETTE[i], marker=MARKERS[i], markevery=0.08, ms=5,
                linestyle=["-", "--", ":"][i], label=f"{MODEL_LABEL[kind]} (AUC = {auc:.3f})".replace(".", ","))
    ax.set_xscale("log")
    ax.set_xlim(1e-5, 1)
    ax.set_xlabel("Taxa de falsos positivos (escala log)")
    ax.set_ylabel("Revocação (taxa de verdadeiros positivos)")
    tfp_tau = res[(res.model == "rf") & (res.subset == "global") & (res.scenario == "random@tau")]["tfp"].iloc[0]
    ax.axvline(max(c["policy"]["max_false_blocks_per_page"] / c["policy"]["n_per_page_article"], 1e-5) * 1.0,
               color=TEXT2, lw=1, ls="-.")
    ax.text(0.00036 * 1.15, 0.05, "TFP-alvo\n(0,036%)", color=TEXT2, fontsize=8.5)
    ax.legend(loc="lower right")
    savefig(fig, c, "fig_e1_roc")

    top = imp.head(12).iloc[::-1]
    fig, ax = plt.subplots(figsize=(FIG_W_IN, FIG_W_IN * 0.55))
    ax.barh(top["feature"], top["mdi"], color=PALETTE[0], height=0.7)
    ax.set_xlabel("Importância média por redução de impureza (MDI)")
    ax.grid(axis="y", visible=False)
    savefig(fig, c, "fig_e1_importance")

    g = res[(res.subset == "global")].set_index(["model", "scenario"])
    summ = {
        "test_n": int(len(test)), "test_n_malicious": int(y.sum()), "test_n_benign": int((y == 0).sum()),
        "rf_tau": float(bundles["rf"]["tau"]),
        "metrics": {f"{m}|{s}": {k: (None if pd.isna(v) else float(v)) for k, v in r.items()
                                 if k in ("precision", "recall", "f1", "tfp", "tfn", "auc", "VP", "FP", "VN", "FN",
                                          "f1_ci_low", "f1_ci_high", "tfp_ci_low", "tfp_ci_high",
                                          "recall_ci_low", "recall_ci_high")}
                    for (m, s), r in g.iterrows()},
        "per_class_rf_tau": {r["subset"]: {"recall": r["recall"], "precision": r["precision"], "f1": r["f1"]}
                             for _, r in res[(res.model == "rf") & (res.scenario == "random@tau")].iterrows()},
        "per_class_rf_05": {r["subset"]: {"recall": r["recall"], "precision": r["precision"], "f1": r["f1"]}
                            for _, r in res[(res.model == "rf") & (res.scenario == "random@0.5")].iterrows()},
        "top_features_mdi": imp.head(5)["feature"].tolist(),
        "h1_threshold": 0.95,
    }
    rf_tau_f1 = summ["metrics"]["rf|random@tau"]["f1"]
    rf_05_f1 = summ["metrics"]["rf|random@0.5"]["f1"]
    summ["h1_f1_at_tau"] = rf_tau_f1
    summ["h1_f1_at_05"] = rf_05_f1
    summ["h1_confirmed_at_tau"] = bool(rf_tau_f1 >= 0.95)
    summ["h1_confirmed_at_05"] = bool(rf_05_f1 >= 0.95)
    update_summary(c, "E1", summ)
    print(res[res.subset == "global"][["scenario", "model", "precision", "recall", "f1", "tfp", "auc"]].to_string())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
