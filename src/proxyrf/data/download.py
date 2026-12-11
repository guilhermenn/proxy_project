"""Download e versionamento dos dados brutos.

Cada arquivo é salvo em data/raw/<fonte>/ e registrado em data/raw/manifest.json com URL,
data/hora de download (UTC), tamanho e SHA-256. Os arquivos maliciosos contêm apenas nomes e
metadados (URLs como texto); nenhuma URL maliciosa é acessada.

Uso: python -m proxyrf.data.download [--force]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

from proxyrf.config import load_config

TERMS = {
    "tranco": "Tranco: uso acadêmico livre; citar Le Pochat et al. (2019) e o ID da lista.",
    "majestic": "Majestic Million: licença CC BY 3.0 (atribuição à Majestic).",
    "phishtank": "PhishTank: dados livres para uso não comercial; download sem chave sujeito a limite de taxa.",
    "openphish": "OpenPhish feed comunitário: uso não comercial; sem histórico.",
    "urlhaus_mirror": "malware-filter/urlhaus-filter (derivado do URLhaus, abuse.ch, CC0); espelho sem datas.",
    "dga_repo": "baderj/domain_generation_algorithms (GitHub); código lido apenas como referência, não executado.",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _fetch(url: str, dest: Path, ua: str, timeout: int = 300) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with requests.get(url, headers={"User-Agent": ua}, stream=True, timeout=timeout) as r:
        r.raise_for_status()
        with open(tmp, "wb") as f:
            for chunk in r.iter_content(1 << 20):
                f.write(chunk)
    tmp.replace(dest)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="baixa novamente mesmo se já existir")
    args = ap.parse_args(argv)
    cfg = load_config()
    raw = cfg["paths"]["raw"]
    src = cfg["sources"]
    ua = cfg["user_agent"]
    manifest_path = raw / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}

    jobs: list[tuple[str, str, Path]] = []
    # Tranco: registra o ID da lista
    if args.force or "tranco" not in manifest:
        list_id = requests.get(src["tranco_id_url"], headers={"User-Agent": ua}, timeout=60).text.strip()
        jobs.append(("tranco", src["tranco_download"].format(list_id=list_id), raw / "tranco" / f"tranco_{list_id}.csv"))
    else:
        list_id = manifest["tranco"]["list_id"]
    jobs += [
        ("majestic", src["majestic"], raw / "majestic" / "majestic_million.csv"),
        ("phishtank", src["phishtank"], raw / "phishtank" / "verified_online.csv"),
        ("openphish", src["openphish"], raw / "openphish" / "feed.txt"),
        ("urlhaus_mirror", src["urlhaus_mirror"], raw / "urlhaus_mirror" / "urlhaus-filter-domains.txt"),
        ("dga_repo", src["dga_repo"], raw / "dga_repo" / "domain_generation_algorithms-master.zip"),
    ]
    key = os.environ.get("URLHAUS_AUTH_KEY")
    if key:
        jobs.append(("urlhaus", src["urlhaus_api_csv"].format(auth_key=key), raw / "urlhaus" / "full.csv.zip"))

    for name, url, dest in jobs:
        if not args.force and name in manifest and dest.exists():
            print(f"[skip] {name}: {dest.name}")
            continue
        print(f"[get ] {name}: {url if name != 'urlhaus' else '(URLhaus API, chave omitida)'}")
        try:
            _fetch(url, dest, ua)
        except Exception as e:  # registra a falha e segue com as demais fontes
            print(f"[fail] {name}: {e}", file=sys.stderr)
            manifest[name] = {"error": str(e), "attempted_utc": datetime.now(timezone.utc).isoformat()}
            continue
        entry = {
            "url": url if name != "urlhaus" else src["urlhaus_api_csv"],
            "file": dest.relative_to(raw).as_posix(),
            "downloaded_utc": datetime.now(timezone.utc).isoformat(),
            "bytes": dest.stat().st_size,
            "sha256": sha256_file(dest),
            "terms": TERMS.get(name, ""),
        }
        if name == "tranco":
            entry["list_id"] = list_id
        manifest[name] = entry
        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: {kk: v.get(kk) for kk in ("file", "bytes", "sha256", "error")} for k, v in manifest.items()}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
