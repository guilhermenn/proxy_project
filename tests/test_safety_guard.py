"""Trava de segurança: nenhuma conexão de saída para domínio malicioso, em nenhuma circunstância."""
import asyncio
import socket

import pytest

import proxyrf.proxy_asyncio as pa
from proxyrf.lab_resolver import LabResolver, MaliciousSet, Route, SafetyGuard, SafetyViolation
from proxyrf.loadgen import one_request
from proxyrf.policy import DecisionEngine
from proxyrf.sinkhole import LocalServer
from proxyrf.telemetry import Telemetry

MAL = ["evil-phish-login.xyz", "www.c2server.ru", "a.b.qwzxkjhgfdsa.com", "203.0.113.66"]


def test_guard_rejects_malicious_targets(malset):
    g = SafetyGuard(malset)
    for host in MAL:
        with pytest.raises(SafetyViolation):
            g.check(host, host, 443)
        with pytest.raises(SafetyViolation):
            g.check(host, "198.51.100.7", 443)  # IP externo qualquer
        g.check(host, "127.0.0.1", 8898)        # sinkhole local é permitido
    g.check("benign.example.com", "benign.example.com", 443)
    assert len(g.violations) == 2 * len(MAL)


def test_guard_rejects_malicious_resolved_ip(malset):
    g = SafetyGuard(malset)
    with pytest.raises(SafetyViolation):
        g.check_resolved("innocent-looking.com", ["198.51.100.1", "203.0.113.66"])


def test_resolver_parent_matching(malset):
    assert malset.matches("deep.sub.c2server.ru") and malset.matches("C2SERVER.RU.")
    assert not malset.matches("notc2server.ru") and not malset.matches("ru")


def test_no_outbound_connection_to_malicious(monkeypatch, malset):
    """Proxy em modo 'internet' + passthrough (nunca bloqueia): toda conexão real é interceptada pelo teste.

    Domínios maliciosos devem ir ao sinkhole local; qualquer tentativa de conexão a destino não local
    para um nome malicioso faz o teste falhar. DNS também é simulado (nenhuma consulta real).
    """
    attempts = []
    real_open = asyncio.open_connection

    async def spy_open(host, port, *a, **kw):
        attempts.append((host, port))
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ConnectionRefusedError("teste: rede externa desabilitada")
        return await real_open(host, port, *a, **kw)

    async def fake_getaddrinfo(self, host, port, *a, **kw):
        ip = "203.0.113.66" if host == "resolves-to-bad-ip.com" else "198.51.100.10"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(pa.asyncio, "open_connection", spy_open)
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", fake_getaddrinfo)

    async def go():
        sink = await LocalServer("sinkhole").start()
        resolver = LabResolver(malset, ("127.0.0.1", sink.port), None, "internet")
        guard = SafetyGuard(malset)
        proxy = await pa.AsyncProxy(DecisionEngine("passthrough"), resolver, guard, Telemetry()).start()
        p = ("127.0.0.1", proxy.port)
        for d in MAL:
            for scheme in ("https", "http"):
                await one_request({"domain": d, "scheme": scheme}, p)
        r = await one_request({"domain": "resolves-to-bad-ip.com"}, p)
        assert r["code"] == 403  # IP resolvido malicioso: recusado pela trava
        await one_request({"domain": "benign.example.com"}, p)
        await proxy.stop()
        await sink.stop()
        return sink, guard

    sink, guard = asyncio.run(go())
    external = [(h, pt) for h, pt in attempts if h not in ("127.0.0.1", "::1", "localhost")]
    # nenhuma tentativa externa para destino malicioso (nome ou IP)
    assert not any(malset.matches(h) for h, _ in external), external
    assert ("203.0.113.66", 443) not in external
    # o benigno tentou sair (e foi recusado pelo espião), provando que o espião funciona
    assert any(h == "198.51.100.10" for h, _ in external)
    assert sink.total == 2 * len(MAL)


def test_guard_catches_resolver_bug(monkeypatch, malset):
    """Se o resolvedor falhar e mandar um malicioso para a internet, a trava recusa e o proxy responde 403."""
    attempts = []

    async def spy_open(host, port, *a, **kw):
        attempts.append(host)
        raise ConnectionRefusedError

    monkeypatch.setattr(pa.asyncio, "open_connection", spy_open)

    class BuggyResolver(LabResolver):
        def route(self, host, port):
            return Route(host, port, "origin", host)  # ignora a lista maliciosa (defeito simulado)

    resolver = BuggyResolver(malset, ("127.0.0.1", 1), None, "replay")
    guard = SafetyGuard(malset)
    proxy = pa.AsyncProxy(DecisionEngine("passthrough"), resolver, guard, Telemetry())

    async def direct():
        with pytest.raises(SafetyViolation):
            await proxy._open_upstream("evil-phish-login.xyz", 443)
    asyncio.run(direct())
    assert attempts == [] and len(guard.violations) == 1
