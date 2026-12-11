"""Resolvedor de laboratório e trava de segurança.

Todo nome (ou domínio pai) presente em qualquer fonte maliciosa, e todo IP malicioso conhecido, é mapeado
para o *sinkhole* local, sem consulta DNS externa, **mesmo quando a decisão do classificador for
"permitir"**. A trava (``SafetyGuard``) é o ponto único por onde passam as conexões de saída dos dois
proxies: se algum destino malicioso não-local chegar até ela, a conexão é recusada, o evento é registrado
e ``SafetyViolation`` é levantada.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
from dataclasses import dataclass
from pathlib import Path

LOOPBACK = {"127.0.0.1", "::1", "localhost"}


class SafetyViolation(RuntimeError):
    pass


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False


def load_guard_set(path: Path) -> tuple[frozenset, frozenset]:
    names, ips = set(), set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        h = line.strip().lower().rstrip(".")
        if not h:
            continue
        (ips if _is_ip(h) else names).add(h.strip("[]"))
    return frozenset(names), frozenset(ips)


class MaliciousSet:
    def __init__(self, names=(), ips=()):
        self.names = frozenset(names)
        self.ips = frozenset(ips)

    @classmethod
    def from_file(cls, path: Path) -> "MaliciousSet":
        n, i = load_guard_set(path)
        return cls(n, i)

    def matches(self, host: str) -> bool:
        """True se o host, algum domínio pai dele, ou o IP estiver em uma fonte maliciosa."""
        h = host.lower().rstrip(".").strip("[]")
        if h in self.ips:
            return True
        names = self.names
        if h in names:
            return True
        i = h.find(".")
        while i != -1:
            parent = h[i + 1:]
            if "." not in parent:  # não compara TLDs isolados
                break
            if parent in names:
                return True
            i = h.find(".", i + 1)
        return False


@dataclass
class Route:
    host: str          # endereço a conectar
    port: int
    kind: str          # 'sinkhole' | 'origin' | 'internet'
    original: str


class LabResolver:
    """Decide para onde uma conexão permitida vai.

    mode='replay'   : todo tráfego vai para servidores locais (origem simulada ou sinkhole); nenhuma rede externa.
    mode='internet' : nomes benignos usam o DNS do sistema; maliciosos vão para o sinkhole.
    """

    def __init__(self, malicious: MaliciousSet, sinkhole: tuple[str, int], origin: tuple[str, int] | None = None,
                 mode: str = "replay"):
        if mode not in ("replay", "internet"):
            raise ValueError(mode)
        self.malicious = malicious
        self.sinkhole = sinkhole
        self.origin = origin
        self.mode = mode
        self.sinkholed = 0

    def route(self, host: str, port: int) -> Route:
        h = host.lower().rstrip(".")
        if self.malicious.matches(h):
            self.sinkholed += 1
            return Route(self.sinkhole[0], self.sinkhole[1], "sinkhole", h)
        if self.mode == "replay":
            if self.origin is None:
                return Route(self.sinkhole[0], self.sinkhole[1], "sinkhole", h)
            return Route(self.origin[0], self.origin[1], "origin", h)
        return Route(h, port, "internet", h)


class SafetyGuard:
    """Ponto único de verificação de conexões de saída."""

    def __init__(self, malicious: MaliciousSet):
        self.malicious = malicious
        self.violations: list[dict] = []
        self.checked = 0
        self._lock = threading.Lock()

    def check(self, original_host: str, target_host: str, target_port: int) -> None:
        with self._lock:
            self.checked += 1
        t = target_host.lower().strip("[]")
        local = t in LOOPBACK or (_is_ip(t) and ipaddress.ip_address(t).is_loopback)
        if local:
            return
        if self.malicious.matches(original_host) or self.malicious.matches(t):
            ev = {"original": original_host, "target": target_host, "port": target_port}
            with self._lock:
                self.violations.append(ev)
            raise SafetyViolation(f"conexão de saída para destino malicioso recusada: {ev}")

    def check_resolved(self, original_host: str, addrs: list[str]) -> None:
        """Depois do DNS (modo internet): recusa se algum IP resolvido estiver em fonte maliciosa."""
        for a in addrs:
            if a in self.malicious.ips:
                ev = {"original": original_host, "target": a, "port": None, "via": "dns"}
                with self._lock:
                    self.violations.append(ev)
                raise SafetyViolation(f"IP resolvido malicioso: {ev}")


def resolve_system(host: str, port: int) -> list[str]:
    return sorted({ai[4][0] for ai in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
