"""Treino, validação cruzada, latência por configuração, fronteira de Pareto, calibração de τ e baselines.

Uso: python -m proxyrf.model
Saídas: data/processed/models/*.joblib, results/e3/raw/grid.csv, results/model_selection.json
"""
from __future__ import annotations

import gc
import itertools
import json
import pickle
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from proxyrf.config import load_config, results_dir
from proxyrf.data.build_dataset import etld1
from proxyrf.fastforest import FastForest
from proxyrf.features import FeatureExtractor
from proxyrf.metrics import classification_metrics, tfp_limit


# ----------------------------------------------------------------------------- dados
def load_dataset(cfg) -> pd.DataFrame:
    df = pd.read_csv(cfg["paths"]["processed"] / "dataset.csv", low_memory=False)
    df["date"] = pd.to_datetime(df["date"], utc=True, errors="coerce")
    return df


def fit_extractor(train_df: pd.DataFrame, cfg: dict | None = None) -> FeatureExtractor:
    f = (cfg or load_config())["features"]
    ext = FeatureExtractor(use_url=False, min_word_len=f["dictionary_min_len"],
                           max_word_len=f["dictionary_max_len"], min_word_count=f["dictionary_min_df"])
    return ext.fit(train_df.loc[train_df["label"] == 0, "domain"])


# ----------------------------------------------------------------------------- classificador
class Classifier:
    """Envoltório de um *bundle* serializado: extrator + modelo + τ."""

    def __init__(self, bundle: dict):
        self.bundle = bundle
        self.kind = bundle["kind"]
        self.ext: FeatureExtractor = bundle["extractor"]
        self.model = bundle["model"]
        self.tau = float(bundle["tau"])
        self.fast = FastForest(self.model) if self.kind in ("rf", "dt") else None
        if hasattr(self.model, "n_jobs"):
            self.model.n_jobs = 1  # inferência de uma amostra: sem paralelismo do joblib

    def features(self, domain: str) -> list[float]:
        return self.ext.extract(domain)

    def score_fast(self, x) -> float:
        return self.fast.predict_proba_one(x)

    def score_proba(self, x) -> float:
        return float(self.model.predict_proba(np.asarray([x], dtype=np.float64))[0, 1])

    def scores(self, X) -> np.ndarray:
        return self.model.predict_proba(X)[:, 1]


def load_bundle(cfg, name: str) -> dict:
    return joblib.load(cfg["paths"]["models"] / f"{name}.joblib")


def calibrate_tau(scores_benign: np.ndarray, target_tfp: float) -> float:
    """Menor τ tal que a fração de benignos com escore >= τ seja <= target_tfp (regra: bloqueia se p >= τ)."""
    s = np.sort(np.asarray(scores_benign))[::-1]
    allowed = int(np.floor(target_tfp * len(s)))
    # candidatos: valores distintos de escore; τ logo acima do (allowed+1)-ésimo maior escore
    if allowed >= len(s):
        return 0.0
    thr = s[allowed]  # o (allowed+1)-ésimo maior: precisa ficar abaixo de τ
    tau = float(np.nextafter(thr, np.inf))
    return min(max(tau, 1e-9), 1.0 + 1e-9)


# ----------------------------------------------------------------------------- latência
def measure_latency(model, ext: FeatureExtractor, domains, warmup: int = 50) -> dict:
    """Mede, por amostra, extração, percurso direto e predict_proba (ns)."""
    ff = FastForest(model)
    if hasattr(model, "n_jobs"):
        old = model.n_jobs
        model.n_jobs = 1
    ext_ns, fast_ns, proba_ns = [], [], []
    pc = time.perf_counter_ns
    for i, d in enumerate(domains):
        t0 = pc()
        x = ext.extract(d)
        t1 = pc()
        ff.predict_proba_one(x)
        t2 = pc()
        model.predict_proba(np.asarray([x], dtype=np.float64))
        t3 = pc()
        if i >= warmup:
            ext_ns.append(t1 - t0)
            fast_ns.append(t2 - t1)
            proba_ns.append(t3 - t2)
    if hasattr(model, "n_jobs"):
        model.n_jobs = old
    e, f, p = (np.array(v) / 1e6 for v in (ext_ns, fast_ns, proba_ns))  # ms
    out = {}
    for name, arr in [("extract", e), ("fast", f), ("proba", p), ("decision_fast", e + f), ("decision_proba", e + p)]:
        out[f"{name}_median_ms"] = float(np.median(arr))
        out[f"{name}_p95_ms"] = float(np.percentile(arr, 95))
        out[f"{name}_p99_ms"] = float(np.percentile(arr, 99))
    return out


def pareto_front(df: pd.DataFrame, f1_col: str, lat_col: str) -> pd.Series:
    """Marca configurações não dominadas (maior F1, menor latência)."""
    flags = []
    for i, r in df.iterrows():
        dominated = ((df[f1_col] >= r[f1_col]) & (df[lat_col] <= r[lat_col]) &
                     ((df[f1_col] > r[f1_col]) | (df[lat_col] < r[lat_col]))).any()
        flags.append(not dominated)
    return pd.Series(flags, index=df.index)


# ----------------------------------------------------------------------------- treino principal
def _stratified_subsample(df: pd.DataFrame, n: int, seed: int) -> pd.DataFrame:
    if len(df) <= n:
        return df
    frac = n / len(df)
    return df.groupby("cls", group_keys=False).apply(
        lambda g: g.sample(n=max(1, int(round(len(g) * frac))), random_state=seed))


def _rf(params, cfg, n_jobs=-1):
    return RandomForestClassifier(n_estimators=params["n_estimators"], max_depth=params["max_depth"],
                                  max_features=params["max_features"], class_weight=cfg["model"]["class_weight"],
                                  random_state=cfg["seed"], n_jobs=n_jobs)


def grid_search(cfg, train: pd.DataFrame, X_train: np.ndarray, ext: FeatureExtractor,
                lat_domains: list[str]) -> pd.DataFrame:
    g = cfg["model"]["grid"]
    combos = [dict(n_estimators=n, max_depth=d, max_features=f)
              for n, d, f in itertools.product(g["n_estimators"], g["max_depth"], g["max_features"])]
    sub = _stratified_subsample(train, cfg["model"]["cv_max_samples"], cfg["seed"])
    idx = train.index.get_indexer(sub.index)
    Xs, ys, gs = X_train[idx], sub["label"].to_numpy(), sub["etld1"].to_numpy()
    cv = StratifiedGroupKFold(n_splits=cfg["model"]["cv_folds"], shuffle=True, random_state=cfg["seed"])
    folds = list(cv.split(Xs, ys, gs))
    rows = []
    for k, p in enumerate(combos):
        t0 = time.time()
        f1s = []
        for tr, va in folds:
            m = _rf(p, cfg).fit(Xs[tr], ys[tr])
            f1s.append(classification_metrics(ys[va], m.predict(Xs[va]))["f1"])
        full = _rf(p, cfg).fit(X_train, train["label"].to_numpy())
        nodes = int(sum(e.tree_.node_count for e in full.estimators_))
        lat = measure_latency(full, ext, lat_domains)
        row = {"config": f"n{p['n_estimators']}_d{p['max_depth']}_{p['max_features']}", **p,
               "cv_f1_mean": float(np.mean(f1s)), "cv_f1_std": float(np.std(f1s)), "total_nodes": nodes,
               "model_bytes": len(pickle.dumps(full)), **lat,
               "elapsed_s": time.time() - t0}
        rows.append(row)
        print(f"[{k+1}/{len(combos)}] {row['config']:22s} F1cv={row['cv_f1_mean']:.4f} "
              f"p95 fast={lat['decision_fast_p95_ms']:.3f}ms proba={lat['decision_proba_p95_ms']:.3f}ms "
              f"({row['elapsed_s']:.0f}s)", flush=True)
        del full
        gc.collect()
    return pd.DataFrame(rows)


def train_scenario(cfg, df: pd.DataFrame, split_col: str, params: dict, target_tfp: float,
                   name: str, with_baselines: bool) -> dict:
    """Treina RF (e baselines) com a divisão indicada; calibra τ na validação; serializa."""
    train = df[df[split_col] == "train"]
    val = df[df[split_col] == "val"]
    ext = fit_extractor(train, cfg)
    Xtr, Xva = ext.transform(train["domain"]), ext.transform(val["domain"])
    ytr, yva = train["label"].to_numpy(), val["label"].to_numpy()
    models_dir = cfg["paths"]["models"]
    info = {}
    cands = {"rf": _rf(params, cfg)}
    if with_baselines:
        cands["lr"] = make_pipeline(StandardScaler(), LogisticRegression(
            max_iter=3000, class_weight=cfg["model"]["class_weight"], random_state=cfg["seed"]))
        # árvore única: profundidade escolhida por F1 na validação entre {10, 20, None}
        best = None
        for d in [10, 20, None]:
            m = DecisionTreeClassifier(max_depth=d, class_weight=cfg["model"]["class_weight"],
                                       random_state=cfg["seed"]).fit(Xtr, ytr)
            f1 = classification_metrics(yva, m.predict(Xva))["f1"]
            if best is None or f1 > best[0]:
                best = (f1, d)
        cands["dt"] = DecisionTreeClassifier(max_depth=best[1], class_weight=cfg["model"]["class_weight"],
                                             random_state=cfg["seed"])
        info["dt_max_depth"] = best[1]
    for kind, m in cands.items():
        t0 = time.time()
        m.fit(Xtr, ytr)
        fit_s = time.time() - t0
        sva = m.predict_proba(Xva)[:, 1]
        tau = calibrate_tau(sva[yva == 0], target_tfp)
        val_tau = classification_metrics(yva, (sva >= tau).astype(int), sva)
        val_05 = classification_metrics(yva, (sva >= 0.5).astype(int), sva)
        bundle = {"kind": kind, "model": m, "extractor": ext, "tau": tau, "params": params if kind == "rf" else {},
                  "feature_names": ext.feature_names, "scenario": split_col, "target_tfp": target_tfp}
        joblib.dump(bundle, models_dir / f"{kind}_{name}.joblib", compress=3)
        info[kind] = {"tau": tau, "fit_s": fit_s, "val_at_tau": val_tau, "val_at_0.5": val_05}
        np.save(models_dir / f"valscores_{kind}_{name}.npy", np.vstack([yva, sva]))
        print(f"  {kind}_{name}: tau={tau:.4f} val F1@tau={val_tau['f1']:.4f} TFP@tau={val_tau['tfp']:.5f} "
              f"F1@0.5={val_05['f1']:.4f}", flush=True)
    # lista de bloqueio estática: hosts e eTLD+1 maliciosos do período de treino (treino + validação)
    known = df[df[split_col].isin(["train", "val"]) & (df["label"] == 1)]
    bl = {"hosts": sorted(set(known["domain"])), "etld1": sorted(set(known["etld1"]))}
    (models_dir / f"blocklist_{name}.json").write_text(json.dumps(bl), encoding="utf-8")
    info["blocklist_size"] = {"hosts": len(bl["hosts"]), "etld1": len(bl["etld1"])}
    return info


class StaticBlocklist:
    def __init__(self, path: Path):
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        self.hosts, self.etld1s = frozenset(d["hosts"]), frozenset(d["etld1"])

    def blocks(self, domain: str) -> bool:
        return domain in self.hosts or etld1(domain) in self.etld1s


def main() -> int:
    cfg = load_config()
    df = load_dataset(cfg)
    B = cfg["policy"]["budget_ms"]
    target_tfp = tfp_limit(cfg["policy"]["n_per_page_article"], cfg["policy"]["max_false_blocks_per_page"])
    train = df[df["split_random"] == "train"]
    val = df[df["split_random"] == "val"]
    ext = fit_extractor(train, cfg)
    t0 = time.time()
    X_train = ext.transform(train["domain"])
    print(f"features: {X_train.shape} em {time.time() - t0:.1f}s", flush=True)
    rng = np.random.default_rng(cfg["seed"])
    nlat = min(cfg["model"]["latency_samples"] + 50, len(val))
    lat_domains = val["domain"].to_numpy()[rng.choice(len(val), nlat, replace=False)].tolist()

    grid = grid_search(cfg, train, X_train, ext, lat_domains)
    grid["pareto_fast"] = pareto_front(grid, "cv_f1_mean", "decision_fast_p95_ms")
    grid["pareto_proba"] = pareto_front(grid, "cv_f1_mean", "decision_proba_p95_ms")
    grid["within_budget_fast"] = grid["decision_fast_p95_ms"] <= B
    grid["within_budget_proba"] = grid["decision_proba_p95_ms"] <= B
    ok = grid[grid["within_budget_fast"]]
    if ok.empty:
        raise RuntimeError("nenhuma configuração respeita o orçamento B no p95")
    best = ok.sort_values(["cv_f1_mean", "decision_fast_p95_ms"], ascending=[False, True]).iloc[0]
    grid["selected"] = grid["config"] == best["config"]
    e3 = results_dir(cfg, "e3")
    grid.to_csv(e3 / "raw" / "grid.csv", index=False)
    params = {"n_estimators": int(best["n_estimators"]),
              "max_depth": None if pd.isna(best["max_depth"]) else int(best["max_depth"]),
              "max_features": best["max_features"]}
    print(f"selecionada: {best['config']}  F1cv={best['cv_f1_mean']:.4f}", flush=True)

    sel = {"selected_config": best["config"], "params": params, "budget_ms": B,
           "target_tfp": target_tfp, "n_per_page_for_target": cfg["policy"]["n_per_page_article"],
           "selected_cv_f1": float(best["cv_f1_mean"]),
           "selected_decision_fast_p95_ms": float(best["decision_fast_p95_ms"]),
           "selected_decision_proba_p95_ms": float(best["decision_proba_p95_ms"]),
           "n_configs": int(len(grid)), "n_within_budget_fast": int(grid["within_budget_fast"].sum()),
           "n_within_budget_proba": int(grid["within_budget_proba"].sum()),
           "best_cv_f1_any": float(grid["cv_f1_mean"].max()),
           "best_cv_f1_any_config": grid.sort_values("cv_f1_mean").iloc[-1]["config"]}
    print("treino cenário aleatório (+ baselines)", flush=True)
    sel["random"] = train_scenario(cfg, df, "split_random", params, target_tfp, "random", with_baselines=True)
    if df["split_temporal"].notna().any():
        print("treino cenário temporal", flush=True)
        sel["temporal"] = train_scenario(cfg, df, "split_temporal", params, target_tfp, "temporal",
                                         with_baselines=True)
    (cfg["paths"]["results"] / "model_selection.json").write_text(
        json.dumps(sel, indent=2, ensure_ascii=False, default=float), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
