"""Addon do mitmproxy: mesma lógica de decisão, com objetos de fluxo de teste do próprio mitmproxy."""
import asyncio
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from mitmproxy.test import tflow

from proxyrf.config import ROOT, load_config
from proxyrf.lab_resolver import LabResolver, SafetyGuard
from proxyrf.loadgen import control, one_request
from proxyrf.mitm_addon import ProxyRFAddon
from proxyrf.policy import DecisionEngine
from proxyrf.sinkhole import LocalServer


def _addon(engine, malset):
    return ProxyRFAddon(engine, LabResolver(malset, ("127.0.0.1", 8898), ("127.0.0.1", 8897)), SafetyGuard(malset))


def _connect_flow(host):
    f = tflow.tflow()
    f.request.method = "CONNECT"
    f.request.host, f.request.port = host, 443
    return f


def test_http_connect_block_and_allow(malset, classifier):
    a = _addon(DecisionEngine("rf_fast", classifier=classifier, tau=0.0), malset)
    f = _connect_flow("whatever.com")
    asyncio.run(a.http_connect(f))
    assert f.response is not None and f.response.status_code == 403
    a = _addon(DecisionEngine("passthrough"), malset)
    f = _connect_flow("whatever.com")
    asyncio.run(a.http_connect(f))
    assert f.response is None
    assert a.tel.events[-1]["action"] == "allow"


def test_requestheaders_block(malset, classifier):
    a = _addon(DecisionEngine("rf_fast", classifier=classifier, tau=0.0), malset)
    f = tflow.tflow()
    asyncio.run(a.requestheaders(f))
    assert f.response.status_code == 403


def test_server_connect_routes_malicious_to_sinkhole(malset):
    a = _addon(DecisionEngine("passthrough"), malset)

    class D:  # imita ServerConnectionHookData
        class server:
            address = ("www.c2server.ru", 443)
            error = None
    a.server_connect(D)
    assert D.server.address == ("127.0.0.1", 8898) and D.server.error is None


def test_tls_clienthello_passthrough_and_sni(malset):
    a = _addon(DecisionEngine("passthrough"), malset)
    f = _connect_flow("declared.com")
    asyncio.run(a.http_connect(f))

    class Data:
        ignore_connection = False

        class client_hello:
            sni = "other.com"

        class context:
            client = f.client_conn
    a.tls_clienthello(Data)
    assert Data.ignore_connection is True
    ev = a.tel.events[-1]
    assert ev["sni"] == "other.com" and ev["sni_mismatch"] is True


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.mark.skipif(not (load_config("quick")["paths"]["processed"] / "malicious_guard.txt").exists(),
                    reason="requer os dados do modo rápido (Fase 1)")
def test_mitmdump_smoke():
    """Fumaça: mitmdump real com o addon (passthrough), sinkhole e origem locais."""
    exe = Path(sys.executable).with_name("mitmdump.exe" if sys.platform == "win32" else "mitmdump")
    port = _free_port()

    async def go():
        sink = await LocalServer("sinkhole").start()
        orig = await LocalServer("origin").start()
        proc = subprocess.Popen([str(exe), "-q", "-s", str(ROOT / "src/proxyrf/mitm_addon.py"),
                                 "--listen-host", "127.0.0.1", "-p", str(port),
                                 "--set", "connection_strategy=lazy", "--set", "proxyrf_mode=passthrough",
                                 "--set", "proxyrf_config_mode=quick",
                                 "--set", f"proxyrf_sinkhole_port={sink.port}",
                                 "--set", f"proxyrf_origin_port={orig.port}"])
        try:
            for _ in range(200):
                try:
                    r, w = await asyncio.open_connection("127.0.0.1", port)
                    w.close()
                    break
                except OSError:
                    await asyncio.sleep(0.1)
            p = ("127.0.0.1", port)
            ok = await one_request({"domain": "benign.example.com"}, p)
            http_ok = await one_request({"domain": "benign.example.org", "scheme": "http"}, p)
            st = await control(p, "/stats")
            return ok, http_ok, st, sink.total, orig.total
        finally:
            proc.terminate()
            proc.wait(10)
            await sink.stop()
            await orig.stop()

    ok, http_ok, st, s_tot, o_tot = asyncio.run(go())
    assert ok["result"] == "allowed" and http_ok["result"] == "allowed"
    assert o_tot == 2 and s_tot == 0 and st["guard_violations"] == []
