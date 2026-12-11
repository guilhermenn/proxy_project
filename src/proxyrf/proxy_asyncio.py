"""Proxy explícito mínimo (asyncio + sockets): HTTP com URI absoluta e CONNECT para HTTPS.

A decisão é tomada **antes** de abrir o túnel, com o nome do CONNECT; o SNI do ClientHello é lido do
primeiro registro enviado pelo cliente (sem interceptar o TLS) e divergências são marcadas. Bloqueio:
resposta HTTP 403 (à requisição HTTP ou ao CONNECT). Toda conexão de saída passa por ``_open_upstream``,
que aplica o resolvedor de laboratório e a trava de segurança.

Controle (fora do caminho medido): requisições HTTP para o host ``proxyrf.control``:
  /stats  /reset  /reset_keep_cache  /flush?path=<arquivo>  /shutdown

Uso: python -m proxyrf.proxy_asyncio --mode rf_fast_cache --model rf_random [--resolver replay|internet]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from proxyrf.lab_resolver import LabResolver, MaliciousSet, SafetyGuard, SafetyViolation
from proxyrf.policy import DecisionEngine
from proxyrf.telemetry import Telemetry
from proxyrf.tlsutil import parse_sni

CONTROL_HOST = "proxyrf.control"
HOP_HEADERS = {"proxy-connection", "connection", "keep-alive", "proxy-authorization", "te", "trailer",
               "upgrade"}
pc = time.perf_counter_ns


def _resp(code: int, reason: str, body: bytes = b"", ctype: str = "text/plain") -> bytes:
    return (f"HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n").encode() + body


BLOCK_BODY = b"Bloqueado pelo proxy de inspecao (proxyrf): dominio classificado como malicioso.\n"


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> int:
    n = 0
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            n += len(data)
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass
    return n


class AsyncProxy:
    def __init__(self, engine: DecisionEngine, resolver: LabResolver, guard: SafetyGuard,
                 telemetry: Telemetry, host: str = "127.0.0.1", port: int = 0, sni_timeout: float = 5.0):
        self.engine, self.resolver, self.guard, self.tel = engine, resolver, guard, telemetry
        self.host, self.port = host, port
        self.sni_timeout = sni_timeout
        self.server = None
        self.conn_id = 0
        self.errors = 0
        self.shutdown_event = asyncio.Event()
        self.tasks: set = set()

    async def start(self) -> "AsyncProxy":
        self.server = await asyncio.start_server(self._handle, self.host, self.port, backlog=2048)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), 2)
            except asyncio.TimeoutError:
                pass
        self.engine.close()

    # ------------------------------------------------------------------ conexão de saída (trava)
    async def _open_upstream(self, host: str, port: int):
        route = self.resolver.route(host, port)
        self.guard.check(host, route.host, route.port)
        target = route.host
        if route.kind == "internet":
            loop = asyncio.get_running_loop()
            infos = await loop.getaddrinfo(route.host, route.port, type=1)
            addrs = sorted({i[4][0] for i in infos})
            self.guard.check_resolved(host, addrs)
            target = infos[0][4][0]
        r, w = await asyncio.wait_for(asyncio.open_connection(target, route.port), timeout=15)
        return r, w, route

    # ------------------------------------------------------------------ controle
    def _control(self, path: str) -> bytes:
        u = urlsplit(path)
        q = parse_qs(u.query)
        if u.path == "/stats":
            body = {"engine": self.engine.stats(), "conns": self.conn_id, "errors": self.errors,
                    "sinkholed": self.resolver.sinkholed, "guard_checked": self.guard.checked,
                    "guard_violations": self.guard.violations, "pending_events": len(self.tel.events)}
        elif u.path in ("/reset", "/reset_keep_cache"):
            self.engine.reset(clear_cache=(u.path == "/reset"))
            self.tel.events = []
            self.errors = 0
            body = {"ok": True}
        elif u.path == "/flush":
            n = self.tel.flush(Path(q["path"][0]) if "path" in q else None)
            body = {"ok": True, "events": n}
        elif u.path == "/shutdown":
            self.shutdown_event.set()
            body = {"ok": True}
        else:
            body = {"error": "unknown"}
        return _resp(200, "OK", json.dumps(body, default=str).encode(), "application/json")

    # ------------------------------------------------------------------ atendimento
    async def _read_head(self, reader) -> bytes:
        return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=30)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.conn_id += 1
        cid = self.conn_id
        ev: dict = {"cid": cid}
        uw = None
        try:
            try:
                head = await self._read_head(reader)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, asyncio.LimitOverrunError, ConnectionError):
                writer.close()
                return
            t_head = pc()
            lines = head.decode("latin1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) < 3:
                writer.write(_resp(400, "Bad Request"))
                await writer.drain()
                writer.close()
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            if method == "CONNECT":
                host, _, port_s = target.rpartition(":")
                port = int(port_s) if port_s.isdigit() else 443
                host = host.strip("[]").lower().rstrip(".")
                path = ""
            else:
                u = urlsplit(target)
                host = (u.hostname or "").lower().rstrip(".")
                port = u.port or 80
                path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            if host == CONTROL_HOST:
                writer.write(self._control(path))
                await writer.drain()
                writer.close()
                return
            t_parsed = pc()
            dec = await self.engine.decide(host)
            t_dec = pc()
            ev.update({"t_ns": t_head - self.tel.t0_ns, "method": method, "host": host, "port": port,
                       "action": dec.action, "source": dec.source, "score": dec.score,
                       "budget_exceeded": dec.budget_exceeded, "mode": self.engine.mode,
                       "intercept_us": (t_parsed - t_head) / 1e3, "cache_us": dec.cache_ns / 1e3,
                       "extract_us": dec.extract_ns / 1e3, "infer_us": dec.infer_ns / 1e3,
                       "wait_us": dec.wait_ns / 1e3, "policy_us": dec.policy_ns / 1e3,
                       "decision_us": (t_dec - t_parsed) / 1e3})
            if dec.action == "block":
                writer.write(_resp(403, "Forbidden", BLOCK_BODY))
                await writer.drain()
                ev["total_us"] = (pc() - t_head) / 1e3
                ev["route"] = "blocked"
                writer.close()
                return
            try:
                ur, uw, route = await self._open_upstream(host, port)
            except SafetyViolation as e:
                ev["error"] = "safety_violation"
                ev["detail"] = str(e)
                writer.write(_resp(403, "Forbidden", b"safety guard\n"))
                await writer.drain()
                writer.close()
                return
            except Exception as e:  # falha de DNS/conexão na origem
                self.errors += 1
                ev["error"] = type(e).__name__
                writer.write(_resp(502, "Bad Gateway"))
                await writer.drain()
                writer.close()
                return
            t_conn = pc()
            ev["route"] = route.kind
            ev["connect_us"] = (t_conn - t_dec) / 1e3
            if method == "CONNECT":
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                ev["total_us"] = (pc() - t_head) / 1e3
                try:
                    first = await asyncio.wait_for(reader.read(65536), timeout=self.sni_timeout)
                except asyncio.TimeoutError:
                    first = b""
                if first:
                    sni = parse_sni(first)
                    ev["sni"] = sni
                    ev["sni_mismatch"] = bool(sni) and sni != host
                    uw.write(first)
                    await uw.drain()
                self.tel.record(ev)
                ev = None
                await asyncio.gather(_pipe(reader, uw), _pipe(ur, writer))
            else:
                hdrs = [h for h in lines[1:] if h and h.split(":", 1)[0].strip().lower() not in HOP_HEADERS]
                req = f"{method} {path} {version}\r\n" + "\r\n".join(hdrs) + "\r\nConnection: close\r\n\r\n"
                uw.write(req.encode("latin1"))
                await uw.drain()
                ev["total_us"] = (pc() - t_head) / 1e3
                self.tel.record(ev)
                ev = None
                await asyncio.gather(_pipe(reader, uw), _pipe(ur, writer))
        except Exception as e:  # nunca derruba o servidor
            self.errors += 1
            if ev is not None:
                ev["error"] = ev.get("error") or type(e).__name__
        finally:
            if ev is not None and "host" in ev:
                self.tel.record(ev)
            try:
                writer.close()
            except Exception:
                pass
            if uw is not None:
                try:
                    uw.close()
                except Exception:
                    pass


# ---------------------------------------------------------------------- montagem a partir da configuração
def build_engine(cfg: dict, mode: str, model: str | None = "rf_random", blocklist: str | None = "blocklist_random",
                 budget_ms: float | None = None, tau: float | None = None, slow_ms: float = 0.0) -> DecisionEngine:
    from proxyrf.model import Classifier, StaticBlocklist, load_bundle
    clf = Classifier(load_bundle(cfg, model)) if (model and mode.startswith("rf_")) else None
    bl = StaticBlocklist(cfg["paths"]["models"] / f"{blocklist}.json") if mode == "blocklist_static" else None
    return DecisionEngine(mode, classifier=clf, blocklist=bl, tau=tau,
                          budget_ms=budget_ms if budget_ms is not None else cfg["policy"]["budget_ms"],
                          cache_size=cfg["policy"]["cache_size"], slow_ms=slow_ms)


async def _amain(args) -> None:
    from proxyrf.config import load_config
    from proxyrf.policy import enable_high_res_timer
    hires = enable_high_res_timer()
    cfg = load_config(args.config_mode)
    engine = build_engine(cfg, args.mode, args.model, args.blocklist, args.budget_ms, args.tau, args.slow_ms)
    mal = MaliciousSet.from_file(cfg["paths"]["processed"] / "malicious_guard.txt")
    resolver = LabResolver(mal, ("127.0.0.1", args.sinkhole_port), ("127.0.0.1", args.origin_port), args.resolver)
    guard = SafetyGuard(mal)
    tel = Telemetry(Path(args.telemetry) if args.telemetry else None)
    proxy = await AsyncProxy(engine, resolver, guard, tel, "127.0.0.1", args.port).start()
    print(json.dumps({"ready": True, "port": proxy.port, "mode": args.mode, "tau": engine.tau,
                      "high_res_timer": hires}), flush=True)
    await proxy.shutdown_event.wait()
    tel.flush()
    await proxy.stop()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="rf_fast_cache")
    ap.add_argument("--model", default="rf_random")
    ap.add_argument("--blocklist", default="blocklist_random")
    ap.add_argument("--budget-ms", type=float, default=None)
    ap.add_argument("--tau", type=float, default=None)
    ap.add_argument("--slow-ms", type=float, default=0.0)
    ap.add_argument("--resolver", default="replay", choices=["replay", "internet"])
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--sinkhole-port", type=int, default=8898)
    ap.add_argument("--origin-port", type=int, default=8897)
    ap.add_argument("--telemetry", default=None)
    ap.add_argument("--config-mode", default=None, help="quick|full (padrão: PROXYRF_MODE)")
    args = ap.parse_args(argv)
    try:
        asyncio.run(_amain(args))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
