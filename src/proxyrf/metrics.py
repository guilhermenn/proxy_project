"""Métricas de classificação, intervalos por bootstrap e teste de Wilcoxon pareado."""
from __future__ import annotations

import math

import numpy as np
from scipy import stats
from sklearn.metrics import roc_auc_score


def confusion(y_true, y_pred) -> dict:
    y_true = np.asarray(y_true).astype(int)
    y_pred = np.asarray(y_pred).astype(int)
    vp = int(((y_true == 1) & (y_pred == 1)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    vn = int(((y_true == 0) & (y_pred == 0)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    return {"VP": vp, "FP": fp, "VN": vn, "FN": fn}


def _div(a, b):
    return a / b if b else float("nan")


def classification_metrics(y_true, y_pred, scores=None) -> dict:
    c = confusion(y_true, y_pred)
    prec = _div(c["VP"], c["VP"] + c["FP"])
    rec = _div(c["VP"], c["VP"] + c["FN"])
    if c["VP"] == 0:
        f1 = 0.0 if (c["FN"] + c["FP"]) > 0 else float("nan")  # convenção do scikit-learn
    else:
        f1 = 2 * prec * rec / (prec + rec)
    out = dict(c)
    out.update({
        "n": int(len(y_true)), "precision": prec, "recall": rec, "f1": f1,
        "tfp": _div(c["FP"], c["FP"] + c["VN"]), "tfn": _div(c["FN"], c["FN"] + c["VP"]),
        "accuracy": _div(c["VP"] + c["VN"], len(y_true)),
    })
    if scores is not None and len(set(np.asarray(y_true).tolist())) == 2:
        out["auc"] = float(roc_auc_score(y_true, scores))
    else:
        out["auc"] = float("nan")
    return out


def bootstrap_ci(values_or_fn, data=None, n_boot: int = 10000, alpha: float = 0.05, seed: int = 0,
                 stat=np.median) -> tuple[float, float, float]:
    """IC por bootstrap percentil.

    Forma 1: bootstrap_ci(amostra, stat=np.median) -> (estimativa, inf, sup)
    Forma 2: bootstrap_ci(fn, data=(arrays...)) reamostra índices e aplica fn(*arrays_reamostrados).
    """
    rng = np.random.default_rng(seed)
    if callable(values_or_fn) and data is not None:
        arrays = [np.asarray(a) for a in data]
        n = len(arrays[0])
        est = values_or_fn(*arrays)
        boots = np.empty(n_boot)
        for b in range(n_boot):
            idx = rng.integers(0, n, n)
            boots[b] = values_or_fn(*[a[idx] for a in arrays])
    else:
        x = np.asarray(values_or_fn, dtype=float)
        n = len(x)
        est = float(stat(x))
        idx = rng.integers(0, n, (n_boot, n))
        if stat is np.median:
            boots = np.median(x[idx], axis=1)
        elif stat is np.mean:
            boots = x[idx].mean(axis=1)
        else:
            boots = np.array([stat(x[i]) for i in idx])
    boots = boots[~np.isnan(boots)]
    if len(boots) == 0:
        return float(est), float("nan"), float("nan")
    lo, hi = np.percentile(boots, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return float(est), float(lo), float(hi)


def bootstrap_metric_ci(y_true, y_pred, metric: str, n_boot=10000, seed=0, alpha=0.05):
    """IC por bootstrap de uma métrica de classificação (f1, recall, tfp...)."""
    def fn(yt, yp):
        return classification_metrics(yt, yp)[metric]
    return bootstrap_ci(fn, data=(y_true, y_pred), n_boot=n_boot, seed=seed, alpha=alpha)


def bootstrap_confusion_ci(y_true, y_pred, n_boot: int = 10000, seed: int = 0, alpha: float = 0.05,
                           chunk: int = 250) -> dict:
    """IC por bootstrap percentil (reamostragem com reposição) de precisão, revocação, F1, TFP e TFN.

    Vetorizado em blocos; equivale a ``bootstrap_metric_ci`` aplicado a cada métrica com as mesmas reamostras.
    """
    yt = np.asarray(y_true).astype(bool)
    yp = np.asarray(y_pred).astype(bool)
    n = len(yt)
    rng = np.random.default_rng(seed)
    acc = {k: [] for k in ("precision", "recall", "f1", "tfp", "tfn")}
    done = 0
    with np.errstate(invalid="ignore", divide="ignore"):
        while done < n_boot:
            m = min(chunk, n_boot - done)
            idx = rng.integers(0, n, (m, n))
            t, p = yt[idx], yp[idx]
            vp = (t & p).sum(1)
            fp = (~t & p).sum(1)
            fn = (t & ~p).sum(1)
            vn = (~t & ~p).sum(1)
            prec = vp / (vp + fp)
            rec = vp / (vp + fn)
            f1 = np.where(vp > 0, 2 * prec * rec / (prec + rec), 0.0)
            acc["precision"].append(prec)
            acc["recall"].append(rec)
            acc["f1"].append(f1)
            acc["tfp"].append(fp / (fp + vn))
            acc["tfn"].append(fn / (fn + vp))
            done += m
    out = {}
    for k, v in acc.items():
        arr = np.concatenate(v)
        arr = arr[~np.isnan(arr)]
        if len(arr):
            lo, hi = np.percentile(arr, [100 * alpha / 2, 100 * (1 - alpha / 2)])
        else:
            lo = hi = float("nan")
        out[f"{k}_ci_low"], out[f"{k}_ci_high"] = float(lo), float(hi)
    return out


def wilcoxon_paired(a, b) -> dict:
    """Wilcoxon pareado (bilateral) com tamanho de efeito r = Z / sqrt(N) e diferença mediana."""
    a = np.asarray(a, dtype=float)
    b = np.asarray(b, dtype=float)
    d = a - b
    d = d[d != 0]
    n = len(d)
    if n < 10:
        return {"n": int(n), "statistic": float("nan"), "p_value": float("nan"), "effect_r": float("nan"),
                "median_diff": float(np.median(a - b)) if len(a) else float("nan")}
    res = stats.wilcoxon(a, b, zero_method="wilcox", alternative="two-sided", method="approx")
    z = getattr(res, "zstatistic", None)
    if z is None:
        mu = n * (n + 1) / 4
        sd = math.sqrt(n * (n + 1) * (2 * n + 1) / 24)
        z = (res.statistic - mu) / sd
    return {"n": int(n), "statistic": float(res.statistic), "p_value": float(res.pvalue),
            "effect_r": float(abs(z) / math.sqrt(n)), "median_diff": float(np.median(a - b))}


def tfp_limit(n: float, max_false_blocks_per_page: float = 0.01) -> float:
    """Maior TFP tal que 1 - (1 - TFP)^n <= alvo (probabilidade de >=1 bloqueio indevido por página)."""
    if n <= 0:
        return 1.0
    return 1.0 - (1.0 - max_false_blocks_per_page) ** (1.0 / n)


def percentiles(x, ps=(50, 95, 99)) -> dict:
    x = np.asarray(x, dtype=float)
    if len(x) == 0:
        return {f"p{p}": float("nan") for p in ps}
    return {f"p{p}": float(np.percentile(x, p)) for p in ps}
