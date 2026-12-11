"""Carregamento da configuração única (config/experiment.yaml) e caminhos do projeto."""
from __future__ import annotations

import copy
import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = ROOT / "config" / "experiment.yaml"


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load_config(mode: str | None = None) -> dict:
    """Retorna a configuração efetiva para o modo ('quick' ou 'full').

    Se ``mode`` for None, usa a variável de ambiente PROXYRF_MODE (padrão: quick).
    """
    mode = mode or os.environ.get("PROXYRF_MODE", "quick")
    raw = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))
    cfg = _merge(raw["common"], raw.get(mode, {}))
    cfg["mode"] = mode
    paths = {k: (ROOT / v) for k, v in cfg["paths"].items()}
    paths["processed"] = paths["processed"] / mode
    paths["models"] = paths["processed"] / "models"
    if mode != "full":
        # o modo rápido não sobrescreve os resultados do experimento completo
        paths["results"] = ROOT / f"results_{mode}"
        paths["figures"] = ROOT / f"figures_{mode}"
        paths["docs"] = paths["results"] / "docs"
    cfg["paths"] = paths
    for p in cfg["paths"].values():
        p.mkdir(parents=True, exist_ok=True)
    return cfg


def results_dir(cfg: dict, exp: str) -> Path:
    d = cfg["paths"]["results"] / exp
    (d / "raw").mkdir(parents=True, exist_ok=True)
    return d
