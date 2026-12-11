"""Testes ponta a ponta do proxy asyncio com sinkhole e origem locais (nada sai da máquina)."""
import asyncio

import pytest

from proxyrf.lab_resolver import LabResolver, SafetyGuard
from proxyrf.loadgen import control, flush_path, one_request
from proxyrf.policy import DecisionEngine
from proxyrf.proxy_asyncio import AsyncProxy
from proxyrf.sinkhole import LocalServer
from proxyrf.telemetry import Telemetry
from proxyrf.tlsutil import build_client_hello, parse_sni


def test_sni_roundtrip():
    assert parse_sni(build_client_hello("www.example.com")) == "www.example.com"
    assert parse_sni(build_client_hello(None)) is None
    assert parse_sni(b"GET / HTTP/1.1\r\n") is None
    assert parse_sni(b"\x16\x03\x01\x00\x05\x01\x00") is None  # truncado


async def _lab(engine, malset):
    sink = await LocalServer("sinkhole").start()
    orig = await LocalServer("origin").start()
    resolver = LabResolver(malset, ("127.0.0.1", sink.port), ("127.0.0.1", orig.port), "replay")
    guard = SafetyGuard(malset)
    tel = Telemetry()
    proxy = await AsyncProxy(engine, resolver, guard, tel).start()
    return sink, orig, proxy, tel


async def _close(*servers):
    for s in servers:
        await s.stop()


def test_connect_and_http_allowed(malset):
    async def go():
        sink, orig, proxy, tel = await _lab(DecisionEngine("passthrough"), malset)
        p = ("127.0.0.1", proxy.port)
        r1 = await one_request({"domain": "benign.example.com", "scheme": "https"}, p)
        r2 = await one_request({"domain": "benign.example.org", "scheme": "http"}, p)
        await asyncio.sleep(0.05)
        assert r1["result"] == "allowed" and r2["result"] == "allowed"
        assert orig.total == 2 and sink.total == 0
        assert orig.hits["benign.example.com"] == 1  # SNI chegou intacto ao destino (túnel sem interceptação)
        evs = tel.events
        assert {e["method"] for e in evs} == {"CONNECT", "GET"}
        for e in evs:
            for k in ("intercept_us", "decision_us", "connect_us", "total_us"):
                assert k in e and e[k] >= 0
        await _close(proxy, sink, orig)
    asyncio.run(go())


def test_block_returns_403_http_and_connect(malset, classifier):
    async def go():
        eng = DecisionEngine("rf_fast", classifier=classifier, tau=0.0)  # tau=0: bloqueia tudo
        sink, orig, proxy, tel = await _lab(eng, malset)
        p = ("127.0.0.1", proxy.port)
        r1 = await one_request({"domain": "anything.com", "scheme": "https"}, p)
        r2 = await one_request({"domain": "anything.com", "scheme": "http"}, p)
        assert r1["result"] == "blocked" and r1["code"] == 403
        assert r2["result"] == "blocked" and r2["code"] == 403
        assert orig.total == 0 and sink.total == 0  # nenhuma conexão de saída quando bloqueia
        assert all(e["route"] == "blocked" for e in tel.events)
        await _close(proxy, sink, orig)
    asyncio.run(go())


def test_malicious_allowed_goes_to_sinkhole(malset):
    """Mesmo com decisão 'permitir', domínio malicioso (ou subdomínio dele) vai para o sinkhole."""
    async def go():
        sink, orig, proxy, tel = await _lab(DecisionEngine("passthrough"), malset)
        p = ("127.0.0.1", proxy.port)
        for d in ["evil-phish-login.xyz", "www.c2server.ru", "203.0.113.66"]:
            r = await one_request({"domain": d, "scheme": "https"}, p)
            assert r["result"] == "allowed"
        await asyncio.sleep(0.05)
        assert sink.total == 3 and orig.total == 0
        assert {e["route"] for e in tel.events} == {"sinkhole"}
        await _close(proxy, sink, orig)
    asyncio.run(go())


def test_sni_mismatch_flagged(malset):
    async def go():
        sink, orig, proxy, tel = await _lab(DecisionEngine("passthrough"), malset)
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
        writer.write(b"CONNECT declared.example.com:443 HTTP/1.1\r\nHost: declared.example.com:443\r\n\r\n")
        await writer.drain()
        await reader.readuntil(b"\r\n\r\n")
        writer.write(build_client_hello("other.example.net"))
        await writer.drain()
        await reader.read(1)
        writer.close()
        await asyncio.sleep(0.05)
        ev = [e for e in tel.events if e["method"] == "CONNECT"][0]
        assert ev["sni"] == "other.example.net" and ev["sni_mismatch"] is True
        await _close(proxy, sink, orig)
    asyncio.run(go())


def test_control_endpoints(malset, classifier, tmp_path):
    async def go():
        eng = DecisionEngine("rf_fast_cache", classifier=classifier)
        sink, orig, proxy, tel = await _lab(eng, malset)
        p = ("127.0.0.1", proxy.port)
        await one_request({"domain": "cloudshop.com"}, p)
        await one_request({"domain": "cloudshop.com"}, p)
        st = await control(p, "/stats")
        assert st["engine"]["cache"]["hits"] == 1
        out = tmp_path / "pasta com espaço" / "tel ç.jsonl"
        fl = await control(p, flush_path(out))
        assert fl["events"] == 2 and out.exists()
        await control(p, "/reset")
        st = await control(p, "/stats")
        assert st["engine"]["cache"]["size"] == 0
        await _close(proxy, sink, orig)
    asyncio.run(go())


def test_end_to_end_smoke_with_model(malset, classifier):
    """Fumaça: modelo real (sintético) + cache + orçamento, benignos liberados e maliciosos bloqueados."""
    async def go():
        eng = DecisionEngine("rf_budget_failopen", classifier=classifier, budget_ms=50)
        sink, orig, proxy, tel = await _lab(eng, malset)
        p = ("127.0.0.1", proxy.port)
        ben = await one_request({"domain": "cloudmusic.com"}, p)
        mal = await one_request({"domain": "qwzxkjhgfdsa.com"}, p)
        assert ben["result"] == "allowed"
        assert mal["result"] == "blocked"
        st = await control(p, "/stats")
        assert st["guard_violations"] == []
        await _close(proxy, sink, orig)
    asyncio.run(go())
