"""Normaliza, deduplica, rotula e divide o conjunto de dados.

Saídas:
  data/processed/dataset.csv          uma linha por nome de host, com rótulo, classe, fonte, família,
                                      faixa de ranking, data e as divisões (aleatória e temporal)
  data/processed/malicious_guard.txt  todos os hosts/IPs de qualquer fonte maliciosa (trava de segurança)
  results/dataset_stats.csv           contagens por classe, fonte, família, faixa e divisão
  results/dataset_meta.json           data de corte, descartes e parâmetros

Uso: python -m proxyrf.data.build_dataset
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pandas as pd
import tldextract

from proxyrf.config import load_config

# Lista de sufixos embutida no pacote (sem rede); sufixos privados (ddns.net, github.io...) contam
# como sufixo público, pois cada subdomínio pertence a um titular diferente.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True, cache_dir=None)
_HOST_RE = re.compile(r"^[a-z0-9_.-]+$")


def normalize_host(s: str) -> str | None:
    """Minúsculas, sem esquema, caminho, credenciais, porta e ponto final; IDN em punycode."""
    if not isinstance(s, str):
        return None
    s = s.strip().lower()
    if not s:
        return None
    if "://" not in s:
        s = "http://" + s
    try:
        host = urlsplit(s).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.strip(".")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not _HOST_RE.match(host) or ".." in host or len(host) > 253:
        return None
    return host


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def etld1(host: str) -> str:
    if is_ip(host):
        return host
    ext = _EXTRACT(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


def rank_band(rank: float, bands) -> str | None:
    if rank is None or (isinstance(rank, float) and np.isnan(rank)):
        return None
    for lo, hi in bands:
        if lo <= rank <= hi:
            return f"{lo}-{hi}"
    return None


# ------------------------------------------------------------------ leitura das fontes
def load_tranco(raw: Path) -> tuple[pd.DataFrame, str]:
    f = sorted((raw / "tranco").glob("tranco_*.csv"))[-1]
    df = pd.read_csv(f, header=None, names=["rank", "domain"])
    return df, f.stem.split("_", 1)[1]


def load_majestic(raw: Path) -> pd.DataFrame:
    df = pd.read_csv(raw / "majestic" / "majestic_million.csv", usecols=["GlobalRank", "Domain"])
    return df.rename(columns={"GlobalRank": "rank", "Domain": "domain"})


def load_phishtank(raw: Path) -> pd.DataFrame | None:
    f = raw / "phishtank" / "verified_online.csv"
    if not f.exists():
        return None
    df = pd.read_csv(f, usecols=["url", "submission_time", "target"])
    df["date"] = pd.to_datetime(df["submission_time"], utc=True, errors="coerce")
    df["family"] = df["target"].fillna("Other").astype(str)
    return df[["url", "date", "family"]]


def load_openphish(raw: Path, manifest: dict) -> pd.DataFrame:
    f = raw / "openphish" / "feed.txt"
    urls = [u.strip() for u in f.read_text(encoding="utf-8", errors="replace").splitlines() if u.strip()]
    d = pd.to_datetime(manifest["openphish"]["downloaded_utc"], utc=True)
    return pd.DataFrame({"url": urls, "date": d, "family": "unknown"})


def load_urlhaus(raw: Path, manifest: dict) -> pd.DataFrame:
    f = raw / "urlhaus_mirror" / "urlhaus-filter-domains.txt"
    lines = [l.strip() for l in f.read_text(encoding="utf-8", errors="replace").splitlines()]
    hosts = [l for l in lines if l and not l.startswith("#")]
    return pd.DataFrame({"url": hosts, "date": pd.NaT, "family": "unknown"})


# ------------------------------------------------------------------ divisões
def group_split(df: pd.DataFrame, rng: np.random.Generator, val_frac: float, test_frac: float) -> pd.Series:
    """Divisão aleatória estratificada por classe, em que a unidade é o eTLD+1."""
    g = df.groupby("etld1")["cls"].agg(lambda s: s.value_counts().index[0])
    split = {}
    for cls, groups in g.groupby(g):
        names = groups.index.to_numpy().copy()
        rng.shuffle(names)
        n = len(names)
        n_test, n_val = int(round(n * test_frac)), int(round(n * val_frac))
        for i, name in enumerate(names):
            split[name] = "test" if i < n_test else ("val" if i < n_test + n_val else "train")
    return df["etld1"].map(split)


def main() -> int:
    cfg = load_config()
    dcfg = cfg["dataset"]
    raw, proc = cfg["paths"]["raw"], cfg["paths"]["processed"]
    rng = np.random.default_rng(cfg["seed"])
    manifest = json.loads((raw / "manifest.json").read_text(encoding="utf-8"))
    meta: dict = {"built_utc": datetime.now(timezone.utc).isoformat(), "mode": cfg["mode"], "drops": {}}

    # ---------------- maliciosos
    parts = []
    pt = load_phishtank(raw)
    meta["phishtank_available"] = pt is not None
    if pt is not None:
        parts.append(pt.assign(cls="phishing", source="phishtank"))
    parts.append(load_openphish(raw, manifest).assign(cls="phishing", source="openphish"))
    parts.append(load_urlhaus(raw, manifest).assign(cls="malware", source="urlhaus_mirror"))
    dga = pd.read_csv(proc / "dga_domains.csv")
    parts.append(pd.DataFrame({"url": dga["domain"], "date": pd.NaT, "family": dga["family"],
                               "cls": "dga", "source": "dga_reimpl"}))
    mal = pd.concat(parts, ignore_index=True)
    mal["domain"] = mal["url"].map(normalize_host)
    meta["drops"]["malicious_unparseable"] = int(mal["domain"].isna().sum())
    mal = mal.dropna(subset=["domain"])

    # trava de segurança: todo host/IP malicioso de qualquer fonte, antes de qualquer filtro
    guard = sorted(set(mal["domain"]))
    (proc / "malicious_guard.txt").write_text("\n".join(guard) + "\n", encoding="utf-8")
    meta["guard_entries"] = len(guard)

    mal["is_ip"] = mal["domain"].map(is_ip)
    meta["drops"]["malicious_ip_literal"] = {k: int(v) for k, v in mal[mal["is_ip"]].groupby("source").size().items()}
    mal = mal[~mal["is_ip"]].drop(columns="is_ip")
    # deduplicação por host: mantém a primeira data (mais antiga) e a primeira URL
    mal = mal.sort_values("date", na_position="last")
    dup_classes = mal.groupby("domain")["cls"].nunique()
    multi = set(dup_classes[dup_classes > 1].index)
    meta["drops"]["malicious_host_in_two_malicious_classes"] = len(multi)
    mal = mal[~mal["domain"].isin(multi)].drop_duplicates("domain", keep="first")

    # ---------------- benignos
    tr, tranco_id = load_tranco(raw)
    meta["tranco_list_id"] = tranco_id
    tr["domain"] = tr["domain"].map(normalize_host)
    tr = tr.dropna(subset=["domain"]).drop_duplicates("domain")
    bands = dcfg["rank_bands"]
    picks = []
    for (lo, hi), key in zip(bands, ["benign_top", "benign_mid", "benign_tail"]):
        pool = tr[(tr["rank"] >= lo) & (tr["rank"] <= hi)]
        n = min(dcfg[key], len(pool))
        picks.append(pool.sample(n=n, random_state=int(rng.integers(1 << 31))))
    ben = pd.concat(picks).assign(source="tranco")
    mj = load_majestic(raw)
    mj["domain"] = mj["domain"].map(normalize_host)
    mj = mj.dropna(subset=["domain"])
    mj = mj[~mj["domain"].isin(set(tr["domain"]))]  # só domínios ausentes do Tranco
    mj = mj.sample(n=min(dcfg["benign_majestic"], len(mj)), random_state=int(rng.integers(1 << 31)))
    ben = pd.concat([ben, mj.assign(source="majestic")], ignore_index=True)
    ben = ben.drop_duplicates("domain")
    ben = ben.assign(cls="benign", family="benign", date=pd.NaT, url=ben["domain"])
    ben["rank_band"] = ben["rank"].map(lambda r: rank_band(r, bands))

    # ---------------- interseções entre classes
    ben["etld1"] = ben["domain"].map(etld1)
    mal["etld1"] = mal["domain"].map(etld1)
    tranco_100k = set(tr.loc[tr["rank"] <= 100_000, "domain"].map(etld1))
    # (a) mesmo host nas duas classes: removido das duas
    inter = set(ben["domain"]) & set(mal["domain"])
    meta["drops"]["host_in_both_classes"] = len(inter)
    ben = ben[~ben["domain"].isin(inter)]
    mal = mal[~mal["domain"].isin(inter)]
    # (b) host malicioso sob plataforma legítima popular (eTLD+1 no top 100 mil do Tranco):
    #     ruído de rótulo para uma decisão por domínio; removido da classe maliciosa
    abused = mal["etld1"].isin(tranco_100k)
    meta["drops"]["malicious_on_popular_platform"] = {k: int(v) for k, v in mal[abused].groupby("source").size().items()}
    mal = mal[~abused]
    # (c) eTLD+1 benigno que aparece como malicioso: removido dos benignos
    bad_groups = set(mal["etld1"])
    meta["drops"]["benign_etld1_in_malicious"] = int(ben["etld1"].isin(bad_groups).sum())
    ben = ben[~ben["etld1"].isin(bad_groups)]

    # ---------------- limite por classe (amostragem estratificada por fonte/família)
    cap = dcfg["malicious_cap_per_class"]
    capped = []
    for cls, g in mal.groupby("cls"):
        if len(g) > cap:
            g = g.sample(n=cap, random_state=int(rng.integers(1 << 31)))
        capped.append(g)
    mal = pd.concat(capped)
    mal["rank"] = np.nan
    mal["rank_band"] = None

    df = pd.concat([ben, mal], ignore_index=True)
    df["label"] = (df["cls"] != "benign").astype(int)
    df["date"] = pd.to_datetime(df["date"], utc=True)

    # ---------------- cenário 1 (aleatório por eTLD+1) e 3 (famílias de DGA retidas)
    held = set(dcfg["dga_heldout_families"])
    is_held = (df["cls"] == "dga") & df["family"].isin(held)
    df["split_random"] = None
    df.loc[~is_held, "split_random"] = group_split(df[~is_held], rng, dcfg["val_frac"], dcfg["test_frac"])
    df.loc[is_held, "split_random"] = "heldout_dga"

    # ---------------- cenário 2 (temporal): só phishing tem data de inclusão confiável
    dated = df[(df["cls"] == "phishing") & (df["source"] == "phishtank") & df["date"].notna()]
    if len(dated) >= 100:
        cutoff = dated["date"].quantile(0.70)
        meta["temporal_source"] = "phishtank.submission_time"
    else:
        dated = df[(df["cls"] == "phishing") & df["date"].notna()]
        cutoff = dated["date"].quantile(0.70) if len(dated) else pd.NaT
        meta["temporal_source"] = "openphish.download_date (sem histórico)"
    meta["temporal_cutoff_utc"] = None if pd.isna(cutoff) else cutoff.isoformat()
    df["split_temporal"] = None
    if not pd.isna(cutoff):
        rand = df["split_random"]
        after = (df["cls"] == "phishing") & (df["date"] > cutoff)
        # treino temporal: treino+validação do cenário 1, sem phishing posterior ao corte
        df.loc[rand.isin(["train", "val"]) & ~after, "split_temporal"] = rand
        # teste temporal: benignos do teste + phishing posterior ao corte (qualquer divisão aleatória)
        df.loc[(rand == "test") & (df["cls"] == "benign"), "split_temporal"] = "test"
        df.loc[after, "split_temporal"] = "test"
        train_groups = set(df.loc[df["split_temporal"].isin(["train", "val"]), "etld1"])
        df["temporal_seen_etld1"] = df["etld1"].isin(train_groups)

    cols = ["domain", "etld1", "label", "cls", "source", "family", "rank", "rank_band", "date", "url",
            "split_random", "split_temporal", "temporal_seen_etld1"]
    df = df[[c for c in cols if c in df.columns]].sort_values(["cls", "domain"]).reset_index(drop=True)
    df.to_csv(proc / "dataset.csv", index=False)

    # ---------------- estatísticas
    rows = []
    for split_col in ["split_random", "split_temporal"]:
        sub = df[df[split_col].notna()]
        for keys, g in sub.groupby([split_col, "cls", "source", "family", "rank_band"], dropna=False):
            rows.append({"scenario": split_col.replace("split_", ""), "split": keys[0], "cls": keys[1],
                         "source": keys[2], "family": keys[3], "rank_band": keys[4], "n": len(g),
                         "n_etld1": g["etld1"].nunique()})
    stats = pd.DataFrame(rows)
    res = cfg["paths"]["results"]
    stats.to_csv(res / "dataset_stats.csv", index=False)
    meta["counts_by_class"] = df["cls"].value_counts().to_dict()
    meta["counts_by_source"] = df["source"].value_counts().to_dict()
    meta["n_total"] = int(len(df))
    meta["n_etld1"] = int(df["etld1"].nunique())
    meta["class_ratio_benign_per_malicious"] = float((df["label"] == 0).sum() / max(1, (df["label"] == 1).sum()))
    meta["heldout_families"] = sorted(held)
    (res / "dataset_meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    print(json.dumps(meta, indent=1, ensure_ascii=False, default=str))
    print(df.groupby(["split_random", "cls"]).size().unstack(fill_value=0))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
