"""E6 · Navegação benigna real (H3) e coleta do *trace* para o E5.

O Chromium (Playwright) visita páginas iniciais de domínios benignos do conjunto de teste através de dois
proxies asyncio em modo 'internet': um sem classificação (passthrough) e outro com a RF + cache e o τ
calibrado (rf_fast_cache). Cada página é visitada uma vez por proxy, em ordem alternada, com contexto novo
(sem cache HTTP do navegador); a cache de decisões do proxy persiste entre páginas, como em uso real.

Segurança: só domínios benignos são visitados; qualquer domínio de terceiros presente em fonte maliciosa
é desviado para o sinkhole pelo resolvedor de laboratório (nunca contatado), excluído e contado.
"""
from __future__ import annotations

import asyncio
import json
import time
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pandas as pd

from common import (FIG_W_IN, HATCHES, PALETTE, TEXT, TEXT2, LabServers, ProxyProc, cfg, mpl, results_dir, savefig,
                    update_summary, write_table)
from proxyrf.envinfo import machine_load
from proxyrf.lab_resolver import MaliciousSet
from proxyrf.metrics import bootstrap_ci, tfp_limit
from proxyrf.model import load_dataset
from proxyrf.telemetry import read_jsonl

CHROMIUM_ARGS = ["--disable-background-networking", "--disable-component-update", "--no-first-run",
                 "--disable-sync", "--disable-default-apps", "--disable-domain-reliability",
                 "--disable-client-side-phishing-detection", "--dns-prefetch-disable", "--disable-quic",
                 "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                 "--disable-features=NetworkPrediction,OptimizationHints,MediaRouter"]


def _host(url: str) -> str | None:
    try:
        u = urlsplit(url)
    except ValueError:
        return None
    if u.scheme not in ("http", "https", "ws", "wss"):
        return None
    return (u.hostname or "").lower().rstrip(".") or None


def chain_metrics(reqs: list[dict]) -> dict:
    """Profundidade da cadeia de inclusão a partir dos *initiators* do CDP.

    depth_req: maior número de saltos de inclusão (documento = 0).
    depth_hosts: maior número de hosts distintos em um caminho raiz→requisição (decisões em série no
    caminho crítico, já que cada host novo exige uma decisão antes da sua requisição).
    """
    by_url: dict[str, dict] = {}
    for r in reqs:
        by_url.setdefault(r["url"], r)
    memo: dict[str, tuple[int, frozenset]] = {}

    def walk(url, guard=0):
        if url in memo:
            return memo[url]
        r = by_url.get(url)
        if r is None or guard > 60:
            h = _host(url)
            return 0, frozenset([h] if h else [])
        parent = r.get("parent")
        h = _host(url)
        if not parent or parent == url:
            res = (0, frozenset([h] if h else []))
        else:
            d, hs = walk(parent, guard + 1)
            res = (d + 1, hs | ({h} if h else set()))
        memo[url] = res
        return res
    depth_req, depth_hosts = 0, 0
    for r in reqs:
        d, hs = walk(r["url"])
        depth_req = max(depth_req, d)
        depth_hosts = max(depth_hosts, len(hs))
    return {"depth_req": depth_req, "depth_hosts": depth_hosts}


def _initiator_parent(ev: dict) -> str | None:
    ini = ev.get("initiator") or {}
    if ini.get("url"):
        return ini["url"]
    st = ini.get("stack") or {}
    while st:
        for fr in st.get("callFrames", []):
            if fr.get("url"):
                return fr["url"]
        st = st.get("parent")
    return ev.get("documentURL") if ev.get("type") != "Document" else None


async def visit(browser, url: str, timeout_s: float, settle_s: float) -> dict:
    ctx = await browser.new_context(ignore_https_errors=False, service_workers="block")
    page = await ctx.new_page()
    cdp = await ctx.new_cdp_session(page)
    reqs: list[dict] = []
    failed: list[str] = []

    def on_req(ev):
        reqs.append({"url": ev["request"]["url"], "parent": _initiator_parent(ev), "type": ev.get("type"),
                     "ts": ev.get("timestamp")})

    cdp.on("Network.requestWillBeSent", on_req)
    cdp.on("Network.loadingFailed", lambda ev: failed.append(ev.get("errorText", "")))
    await cdp.send("Network.enable")
    t0 = time.perf_counter()
    status, nav, err = None, {}, None
    try:
        resp = await page.goto(url, wait_until="load", timeout=timeout_s * 1000)
        status = resp.status if resp else None
        nav = await page.evaluate("() => { const e = performance.getEntriesByType('navigation')[0];"
                                  " return e ? e.toJSON() : {}; }")
        await asyncio.sleep(settle_s)  # terceiros carregados após o onload
    except Exception as e:
        err = type(e).__name__ + ": " + str(e).splitlines()[0][:160]
    wall = time.perf_counter() - t0
    await ctx.close()
    return {"status": status, "error": err, "wall_s": wall, "reqs": reqs, "failed": failed,
            "load_ms": (nav.get("loadEventEnd", 0) - nav.get("startTime", 0)) if nav.get("loadEventEnd") else None,
            "dcl_ms": (nav.get("domContentLoadedEventEnd", 0) - nav.get("startTime", 0))
            if nav.get("domContentLoadedEventEnd") else None}


async def browse(c, pages: list[str], prox: dict[str, ProxyProc], out: Path, mal: MaliciousSet) -> list[dict]:
    from playwright.async_api import async_playwright
    tel_dir = out / "raw" / "telemetry"
    tel_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    timeout_s = c["e6"]["page_timeout_s"]
    async with async_playwright() as pw:
        browsers = {k: await pw.chromium.launch(headless=True, args=CHROMIUM_ARGS,
                                                proxy={"server": f"http://127.0.0.1:{p.port}"})
                    for k, p in prox.items()}
        try:
            for i, dom in enumerate(pages):
                order = ["passthrough", "rf"] if i % 2 == 0 else ["rf", "passthrough"]
                for k in order:
                    v = await visit(browsers[k], f"https://{dom}/", timeout_s, 3.0)
                    tf = tel_dir / f"{k}_{i:04d}.jsonl"
                    await asyncio.sleep(0.3)
                    from proxyrf.loadgen import control, flush_path
                    await control(prox[k].addr, flush_path(tf))
                    hosts = sorted({h for h in (_host(r["url"]) for r in v["reqs"]) if h})
                    ch = chain_metrics(v["reqs"])
                    rows.append({"page": i, "domain": dom, "proxy": k, "order": order.index(k),
                                 "status": v["status"], "error": v["error"], "load_ms": v["load_ms"],
                                 "dcl_ms": v["dcl_ms"], "wall_s": v["wall_s"], "n_requests": len(v["reqs"]),
                                 "n_failed": len(v["failed"]), "hosts": hosts, **ch,
                                 "telemetry": tf.name})
                print(f"[{i + 1}/{len(pages)}] {dom}: " + " | ".join(
                    f"{r['proxy']} load={r['load_ms']} hosts={len(r['hosts'])} err={r['error']}"
                    for r in rows[-2:]), flush=True)
        finally:
            for b in browsers.values():
                await b.close()
    return rows


def main() -> int:
    c = cfg()
    out = results_dir(c, "e6")
    df = load_dataset(c)
    mal = MaliciousSet.from_file(c["paths"]["processed"] / "malicious_guard.txt")
    ben = df[(df["split_random"] == "test") & (df["label"] == 0)]
    ben = ben[~ben["domain"].map(mal.matches)]
    n_pages = c["e6"]["pages"]
    # amostra estratificada pela composição do teste (faixas de ranking e fontes)
    strata = ben["rank_band"].fillna("sem") + "|" + ben["source"]
    frac = n_pages / len(ben)
    pages = (ben.groupby(strata, group_keys=False)
             .apply(lambda g: g.sample(n=max(1, int(round(len(g) * frac))), random_state=c["seed"])))
    pages = pages.sample(frac=1, random_state=c["seed"]).head(n_pages)
    pages[["domain", "rank_band", "source", "rank"]].to_csv(out / "raw" / "pages.csv", index=False)
    load_before = machine_load()

    lab = LabServers()
    prox = {}
    try:
        prox["passthrough"] = ProxyProc("asyncio", "passthrough", lab, resolver="internet")
        prox["rf"] = ProxyProc("asyncio", "rf_fast_cache", lab, resolver="internet")
        rows = asyncio.run(browse(c, pages["domain"].tolist(), prox, out, mal))
        stats = {k: p.control("/stats") for k, p in prox.items()}
    finally:
        for p in prox.values():
            p.close()
        lab_stats = lab.stats()
        lab.close()
    (out / "raw" / "proxy_stats.json").write_text(json.dumps({"proxies": stats, "lab": lab_stats}, indent=1,
                                                             default=str), encoding="utf-8")
    visits = pd.DataFrame(rows)
    visits.to_json(out / "raw" / "visits.jsonl", orient="records", lines=True, force_ascii=False)
    analyze(c, out, visits, pages, mal, load_before, stats)
    return 0


def analyze(c, out, visits, pages, mal, load_before, stats) -> None:
    tel_dir = out / "raw" / "telemetry"
    page_rows, trace = [], []
    seen_hosts: set[str] = set()
    for i in sorted(visits["page"].unique()):
        vp = visits[(visits.page == i) & (visits.proxy == "passthrough")].iloc[0]
        vr = visits[(visits.page == i) & (visits.proxy == "rf")].iloc[0]
        ev_r = read_jsonl(tel_dir / vr["telemetry"])
        ev_p = read_jsonl(tel_dir / vp["telemetry"])
        hosts = set(vp["hosts"]) | set(vr["hosts"]) | {e["host"] for e in ev_p + ev_r if "host" in e}
        malicious = {h for h in hosts if mal.matches(h)}
        benign_hosts = hosts - malicious
        blocked = {e["host"] for e in ev_r if e.get("action") == "block"}
        false_blocks = blocked - malicious
        new_hosts = benign_hosts - seen_hosts
        seen_hosts |= benign_hosts
        model_decisions = {e["host"] for e in ev_r if e.get("source") == "model"} - malicious
        ok = (pd.isna(vp["error"]) and pd.isna(vr["error"]) and pd.notna(vp["load_ms"])
              and pd.notna(vr["load_ms"]))
        page_rows.append({
            "page": i, "domain": vp["domain"], "ok": bool(ok),
            "load_ms_passthrough": vp["load_ms"], "load_ms_rf": vr["load_ms"],
            "dcl_ms_passthrough": vp["dcl_ms"], "dcl_ms_rf": vr["dcl_ms"],
            "n_hosts": len(benign_hosts), "n_new_hosts": len(new_hosts), "n_model_decisions": len(model_decisions),
            "n_malicious_excluded": len(malicious), "malicious_hosts": sorted(malicious),
            "n_blocked": len(blocked), "n_false_blocks": len(false_blocks), "false_block_hosts": sorted(false_blocks),
            "depth_req": vp["depth_req"], "depth_hosts": vp["depth_hosts"],
            "error_passthrough": None if pd.isna(vp["error"]) else vp["error"],
            "error_rf": None if pd.isna(vr["error"]) else vr["error"],
            "n_requests": vp["n_requests"],
        })
        # trace (lado do proxy, sem classificação): conexões na ordem de chegada
        evs = sorted([e for e in ev_p if "host" in e], key=lambda e: e["t_ns"])
        t_first = evs[0]["t_ns"] if evs else 0
        for e in evs:
            trace.append({"page": i, "t_rel_ms": (e["t_ns"] - t_first) / 1e6, "domain": e["host"],
                          "scheme": "https" if e["method"] == "CONNECT" else "http",
                          "malicious_listed": mal.matches(e["host"])})
    pr = pd.DataFrame(page_rows)
    pr.to_json(out / "raw" / "pages_analysis.jsonl", orient="records", lines=True, force_ascii=False)
    tr = pd.DataFrame(trace)
    tr.to_csv(out / "raw" / "trace.csv", index=False)

    okp = pr[pr["ok"]]
    att = pr  # todas as páginas tentadas contam para bloqueios indevidos (o bloqueio ocorre mesmo se a carga falhar)
    nboot, seed = c["stats"]["bootstrap"], c["seed"]
    n_med = float(att["n_hosts"].median())
    n_new_med = float(att["n_new_hosts"].median())
    n_p95 = float(att["n_hosts"].quantile(0.95))
    tfp_art = tfp_limit(c["policy"]["n_per_page_article"], c["policy"]["max_false_blocks_per_page"])
    diff = (okp["load_ms_rf"] - okp["load_ms_passthrough"]).to_numpy()
    fb_rate = float(att["n_false_blocks"].sum() / len(att))
    pages_with_fb = float((att["n_false_blocks"] > 0).mean())
    total_model = int(att["n_model_decisions"].sum())
    total_fb = int(att["n_false_blocks"].sum())
    summ = {
        "pages_attempted": int(len(pr)), "pages_ok_both": int(len(okp)),
        "pages_error_passthrough": int(pr["error_passthrough"].notna().sum()),
        "pages_error_rf": int(pr["error_rf"].notna().sum()),
        "n_hosts_median": n_med, "n_hosts_mean": float(att["n_hosts"].mean()), "n_hosts_p95": n_p95,
        "n_hosts_ci": bootstrap_ci(att["n_hosts"].to_numpy(), n_boot=nboot, seed=seed)[1:],
        "n_new_hosts_median": n_new_med, "n_new_hosts_mean": float(att["n_new_hosts"].mean()),
        "n_new_hosts_p95": float(att["n_new_hosts"].quantile(0.95)),
        "depth_hosts_median": float(att["depth_hosts"].median()), "depth_hosts_p95": float(att["depth_hosts"].quantile(0.95)),
        "depth_req_median": float(att["depth_req"].median()),
        "malicious_hosts_excluded_total": int(att["n_malicious_excluded"].sum()),
        "pages_with_malicious_third_party": int((att["n_malicious_excluded"] > 0).sum()),
        "false_blocks_total": total_fb, "false_blocks_per_page": fb_rate,
        "false_blocks_per_page_ci": list(bootstrap_ci(att["n_false_blocks"].to_numpy(), n_boot=nboot, seed=seed,
                                                      stat=np.mean)[1:]),
        "pages_with_false_block": pages_with_fb,
        "model_decisions_total": total_model,
        "online_tfp": (total_fb / total_model) if total_model else None,
        "load_ms_passthrough_median": float(okp["load_ms_passthrough"].median()),
        "load_ms_rf_median": float(okp["load_ms_rf"].median()),
        "load_diff_ms_median": float(np.median(diff)) if len(diff) else None,
        "load_diff_ms_ci": list(bootstrap_ci(diff, n_boot=nboot, seed=seed)[1:]) if len(diff) > 2 else None,
        "tfp_limit_article_n28": tfp_art,
        "tfp_limit_measured_n_median": tfp_limit(n_med, c["policy"]["max_false_blocks_per_page"]),
        "tfp_limit_measured_n_new_median": tfp_limit(max(n_new_med, 1e-9), c["policy"]["max_false_blocks_per_page"]),
        "tfp_limit_measured_n_p95": tfp_limit(n_p95, c["policy"]["max_false_blocks_per_page"]),
        "h3_threshold": 0.01, "h3_confirmed": bool(fb_rate <= 0.01),
        "proxy_cache_rf": stats.get("rf", {}).get("engine", {}).get("cache"),
        "guard_violations": sum(len(s.get("guard_violations", [])) for s in stats.values()),
        "sinkholed_connections": {k: s.get("sinkholed") for k, s in stats.items()},
        "machine_load_before": load_before,
        "trace_requests": int(len(tr)), "trace_distinct_domains": int(tr["domain"].nunique()) if len(tr) else 0,
    }
    if len(diff) > 10:
        from proxyrf.metrics import wilcoxon_paired
        summ["load_wilcoxon"] = wilcoxon_paired(okp["load_ms_rf"], okp["load_ms_passthrough"])
    tab = pd.DataFrame([{k: v for k, v in summ.items() if not isinstance(v, (dict, list))}]).T.reset_index()
    tab.columns = ["metric", "value"]
    tab["value"] = tab["value"].astype(str)
    write_table(tab, out / "summary.csv")
    update_summary(c, "E6", summ)

    plt = mpl()
    fig, axes = plt.subplots(1, 2, figsize=(FIG_W_IN, FIG_W_IN * 0.42))
    mx = int(max(att["n_hosts"].max(), 1))
    bins = np.arange(0, mx + 2) - 0.5 if mx < 60 else 30
    axes[0].hist(att["n_hosts"], bins=bins, color=PALETTE[0], edgecolor="white", label="distintos na página")
    axes[0].hist(att["n_new_hosts"], bins=bins, color=PALETTE[1], edgecolor="white", alpha=0.85, hatch="//",
                 label="inéditos para o proxy")
    axes[0].axvline(c["policy"]["n_per_page_article"], color=TEXT2, ls="-.", lw=1)
    axes[0].text(c["policy"]["n_per_page_article"] + 0.5, axes[0].get_ylim()[1] * 0.9, "n = 28\n(artigo)",
                 fontsize=8, color=TEXT2)
    axes[0].set_xlabel("Domínios (hosts) por página")
    axes[0].set_ylabel("Páginas")
    axes[0].legend(fontsize=8)
    d = att["depth_hosts"].value_counts().sort_index()
    axes[1].bar(d.index, d.values, color=PALETTE[2], edgecolor="white", hatch="..")
    axes[1].set_xlabel("Hosts distintos na maior cadeia de inclusão")
    axes[1].set_ylabel("Páginas")
    axes[1].grid(axis="x", visible=False)
    savefig(fig, c, "fig_e6_n_per_page")
    print(json.dumps({k: v for k, v in summ.items() if not isinstance(v, dict)}, indent=1, default=str))


if __name__ == "__main__":
    raise SystemExit(main())
