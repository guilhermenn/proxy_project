"""Addon do mitmproxy com a mesma lógica de decisão do proxy asyncio.

Ganchos usados (confirmados no código do mitmproxy 12.3.1):
  http_connect      decisão pelo nome do CONNECT, antes de abrir o túnel; 403 se bloquear
  requestheaders    decisão para HTTP com URI absoluta; 403 se bloquear; host de controle
  tls_clienthello   registra o SNI e, no modo padrão, deixa o TLS passar sem interceptação
                    (``ignore_connection = True``); com ``proxyrf_lab_tls=true`` o TLS é interceptado
                    (modo opcional de laboratório, URL completa no HTTPS)
  server_connect    ponto único das conexões de saída: resolvedor de laboratório + trava de segurança

Uso: mitmdump -s src/proxyrf/mitm_addon.py -p 8896 --set proxyrf_mode=rf_fast_cache
     --set connection_strategy=lazy
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from mitmproxy import ctx, http

from proxyrf.lab_resolver import LabResolver, MaliciousSet, SafetyGuard, SafetyViolation
from proxyrf.telemetry import Telemetry

CONTROL_HOST = "proxyrf.control"
pc = time.perf_counter_ns


class ProxyRFAddon:
    def __init__(self, engine=None, resolver=None, guard=None, telemetry=None):
        # permite injeção direta (testes) ou construção pelas opções do mitmproxy
        self.engine, self.resolver, self.guard = engine, resolver, guard
        self._injected = engine is not None
        self.tel = telemetry or Telemetry()
        self.by_client: dict[str, dict] = {}
        self.errors = 0

    # ------------------------------------------------------------------ opções
    def load(self, loader):
        loader.add_option("proxyrf_mode", str, "rf_fast_cache", "modo de decisão")
        loader.add_option("proxyrf_model", str, "rf_random", "bundle do modelo")
        loader.add_option("proxyrf_blocklist", str, "blocklist_random", "lista estática")
        loader.add_option("proxyrf_budget_ms", str, "", "orçamento B (ms); vazio = configuração")
        loader.add_option("proxyrf_tau", str, "", "limiar τ; vazio = calibrado")
        loader.add_option("proxyrf_config_mode", str, "", "quick|full")
        loader.add_option("proxyrf_resolver", str, "replay", "replay|internet")
        loader.add_option("proxyrf_sinkhole_port", int, 8898, "porta do sinkhole")
        loader.add_option("proxyrf_origin_port", int, 8897, "porta da origem simulada")
        loader.add_option("proxyrf_telemetry", str, "", "arquivo JSONL")
        loader.add_option("proxyrf_lab_tls", bool, False, "intercepta TLS (modo de laboratório)")

    def configure(self, updated):
        if self._injected or not any(k.startswith("proxyrf_") for k in updated):
            return
        from proxyrf.config import load_config
        from proxyrf.policy import enable_high_res_timer
        from proxyrf.proxy_asyncio import build_engine
        enable_high_res_timer()
        o = ctx.options
        cfg = load_config(o.proxyrf_config_mode or None)
        self.engine = build_engine(cfg, o.proxyrf_mode, o.proxyrf_model, o.proxyrf_blocklist,
                                   float(o.proxyrf_budget_ms) if o.proxyrf_budget_ms else None,
                                   float(o.proxyrf_tau) if o.proxyrf_tau else None)
        mal = MaliciousSet.from_file(cfg["paths"]["processed"] / "malicious_guard.txt")
        self.resolver = LabResolver(mal, ("127.0.0.1", o.proxyrf_sinkhole_port),
                                    ("127.0.0.1", o.proxyrf_origin_port), o.proxyrf_resolver)
        self.guard = SafetyGuard(mal)
        self.tel = Telemetry(Path(o.proxyrf_telemetry) if o.proxyrf_telemetry else None)

    # ------------------------------------------------------------------ decisão comum
    async def _decide(self, flow: http.HTTPFlow, method: str) -> dict:
        t0 = pc()
        host = flow.request.host.lower().rstrip(".")
        dec = await self.engine.decide(host)
        t1 = pc()
        ev = {"t_ns": t0 - self.tel.t0_ns, "impl": "mitmproxy", "method": method, "host": host,
              "port": flow.request.port, "action": dec.action, "source": dec.source, "score": dec.score,
              "budget_exceeded": dec.budget_exceeded, "mode": self.engine.mode,
              "cache_us": dec.cache_ns / 1e3, "extract_us": dec.extract_ns / 1e3, "infer_us": dec.infer_ns / 1e3,
              "wait_us": dec.wait_ns / 1e3, "policy_us": dec.policy_ns / 1e3, "decision_us": (t1 - t0) / 1e3}
        if dec.action == "block":
            flow.response = http.Response.make(403, b"Bloqueado pelo proxy de inspecao (proxyrf).\n",
                                               {"Content-Type": "text/plain"})
            ev["route"] = "blocked"
        self.tel.record(ev)
        return ev

    async def http_connect(self, flow: http.HTTPFlow):
        ev = await self._decide(flow, "CONNECT")
        self.by_client[flow.client_conn.id] = ev

    async def requestheaders(self, flow: http.HTTPFlow):
        if flow.request.method == "CONNECT":
            return
        if flow.request.host == CONTROL_HOST:
            flow.response = self._control(flow.request.path)
            return
        if flow.client_conn.id in self.by_client and flow.request.scheme == "https":
            return  # requisição dentro de um túnel já decidido (modo de laboratório com TLS interceptado)
        await self._decide(flow, flow.request.method)

    def tls_clienthello(self, data):
        sni = data.client_hello.sni
        ev = self.by_client.get(data.context.client.id)
        if ev is not None:
            ev["sni"] = sni
            ev["sni_mismatch"] = bool(sni) and sni.lower() != ev["host"]
        try:
            lab_tls = bool(ctx.options.proxyrf_lab_tls)
        except Exception:  # sem mitmproxy master (testes): modo padrão
            lab_tls = False
        if not lab_tls:
            data.ignore_connection = True

    def server_connect(self, data):
        host, port = data.server.address
        try:
            route = self.resolver.route(str(host), int(port))
            self.guard.check(str(host), route.host, route.port)
        except SafetyViolation as e:
            data.server.error = f"proxyrf safety guard: {e}"
            return
        data.server.address = (route.host, route.port)

    # ------------------------------------------------------------------ controle
    def _control(self, path: str) -> http.Response:
        u = urlsplit(path)
        q = parse_qs(u.query)
        if u.path == "/stats":
            body = {"engine": self.engine.stats(), "sinkholed": self.resolver.sinkholed,
                    "guard_checked": self.guard.checked, "guard_violations": self.guard.violations,
                    "pending_events": len(self.tel.events)}
        elif u.path in ("/reset", "/reset_keep_cache"):
            self.engine.reset(clear_cache=(u.path == "/reset"))
            self.tel.events = []
            self.by_client.clear()
            body = {"ok": True}
        elif u.path == "/flush":
            body = {"ok": True, "events": self.tel.flush(Path(q["path"][0]) if "path" in q else None)}
        elif u.path == "/shutdown":
            self.tel.flush()
            ctx.master.shutdown()
            body = {"ok": True}
        else:
            body = {"error": "unknown"}
        return http.Response.make(200, json.dumps(body, default=str).encode(), {"Content-Type": "application/json"})

    def client_disconnected(self, client):
        self.by_client.pop(client.id, None)


addons = [ProxyRFAddon()]
