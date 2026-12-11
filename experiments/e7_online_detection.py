"""E7 · Detecção em linha: métricas sobre as decisões efetivamente tomadas pelo proxy no *replay* do E5
(inclusive as decididas pela contingência), comparadas às predições offline da mesma RF e τ sobre o
mesmo conjunto de domínios e ao E1. A diferença é a perda de detecção causada pela operação em tempo real.
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd

from common import cfg, results_dir, update_summary, write_table
from proxyrf.metrics import bootstrap_confusion_ci, classification_metrics
from proxyrf.model import StaticBlocklist, load_bundle


def main() -> int:
    c = cfg()
    out = results_dir(c, "e7")
    e5 = c["paths"]["results"] / "e5" / "raw"
    raw = pd.read_csv(e5 / "latency.csv.gz")
    reqs = pd.read_csv(e5 / "requests.csv")
    nboot, seed = c["stats"]["bootstrap"], c["seed"]

    # referência offline: mesma RF e τ, mesmos domínios (uma decisão por requisição)
    b = load_bundle(c, "rf_random")
    s = b["model"].predict_proba(b["extractor"].transform(reqs["domain"]))[:, 1]
    reqs["offline_pred"] = (s >= b["tau"]).astype(int)
    bl = StaticBlocklist(c["paths"]["models"] / "blocklist_random.json")
    reqs["offline_bl"] = [int(bl.blocks(d)) for d in reqs["domain"]]
    y = reqs["label"].to_numpy()
    rows = []
    for name, pred in [("offline_rf", reqs["offline_pred"].to_numpy()), ("offline_blocklist", reqs["offline_bl"].to_numpy())]:
        m = classification_metrics(y, pred)
        m.update(bootstrap_confusion_ci(y, pred, n_boot=nboot, seed=seed))
        rows.append({"impl": "-", "mode": name, "run": "-", **m})
    off = rows[0]

    # em linha: por execução e agregado (todas as execuções)
    raw = raw[raw["mode"] != "direct"]
    for (impl, mode), g in raw.groupby(["impl", "mode"]):
        g = g[g["result"] != "error"]
        yt = g["label"].to_numpy()
        yp = (g["result"] == "blocked").astype(int).to_numpy()
        m = classification_metrics(yt, yp)
        m.update(bootstrap_confusion_ci(yt, yp, n_boot=nboot, seed=seed))
        per_run = [classification_metrics(gg["label"], (gg["result"] == "blocked").astype(int))["recall"]
                   for _, gg in g.groupby("run")]
        rows.append({"impl": impl, "mode": mode, "run": "todas", **m,
                     "recall_run_min": float(np.min(per_run)), "recall_run_max": float(np.max(per_run)),
                     "detection_loss_recall": off["recall"] - m["recall"], "tfp_change": m["tfp"] - off["tfp"],
                     "errors": int((raw[(raw.impl == impl) & (raw["mode"] == mode)]["result"] == "error").sum())})
    res = pd.DataFrame(rows)
    write_table(res, out / "summary.csv", ".5f")

    # por classe (modos com RF, asyncio)
    cls_rows = []
    for (impl, mode), g in raw.groupby(["impl", "mode"]):
        for cls in ["phishing", "malware", "dga"]:
            gm = g[g["cls"] == cls]
            if len(gm):
                cls_rows.append({"impl": impl, "mode": mode, "cls": cls, "n": len(gm),
                                 "recall_online": float((gm["result"] == "blocked").mean())})
    for cls in ["phishing", "malware", "dga"]:
        rm = reqs[reqs["cls"] == cls]
        if len(rm):
            cls_rows.append({"impl": "-", "mode": "offline_rf", "cls": cls, "n": len(rm),
                             "recall_online": float(rm["offline_pred"].mean())})
    write_table(pd.DataFrame(cls_rows), out / "per_class.csv")

    e1 = json.loads((c["paths"]["results"] / "summary.json").read_text(encoding="utf-8")).get("E1", {})
    payload = {"offline_same_set": {k: off[k] for k in ["recall", "precision", "f1", "tfp"]},
               "e1_test_rf_tau": e1.get("metrics", {}).get("rf|random@tau"),
               "online": {f"{r.impl}|{r.mode}": {k: (None if pd.isna(r[k]) else float(r[k])) for k in
                                                 ["recall", "precision", "f1", "tfp", "detection_loss_recall",
                                                  "recall_ci_low", "recall_ci_high", "tfp_change"]}
                          for _, r in res[res.run == "todas"].iterrows()}}
    update_summary(c, "E7", payload)
    print(res[["impl", "mode", "recall", "precision", "f1", "tfp", "detection_loss_recall"]].to_string())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
