"""Gerador de carga do laboratório: reproduz um *trace* de requisições através do proxy (ou direto).

Para HTTPS envia CONNECT e, se permitido, um ClientHello com SNI; a latência é medida do início da
conexão TCP até o primeiro byte vindo do servidor local (origem simulada ou sinkhole). Para HTTP envia
GET com URI absoluta e mede até o primeiro byte da resposta. Nada sai da máquina.
"""
from __future__ import annotations

import asyncio
import json
import time

from proxyrf.tlsutil import build_client_hello

pc = time.perf_counter_ns


async def _read_head(reader, timeout):
    return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)


async def one_request(req: dict, proxy: tuple[str, int] | None, direct_target: tuple[str, int] | None = None,
                      timeout: float = 10.0) -> dict:
    """req: {'domain': str, 'scheme': 'https'|'http'}. Retorna latência (ms), resultado e código."""
    host, scheme = req["domain"], req.get("scheme", "https")
    t0 = pc()
    writer = None
    try:
        if proxy is None:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(*direct_target), timeout)
            if scheme == "https":
                writer.write(build_client_hello(host))
            else:
                writer.write(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
            first = await asyncio.wait_for(reader.read(1), timeout)
            return {"latency_ms": (pc() - t0) / 1e6, "result": "allowed" if first else "error", "code": 0}
        reader, writer = await asyncio.wait_for(asyncio.open_connection(*proxy), timeout)
        if scheme == "https":
            writer.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
            await writer.drain()
            head = await _read_head(reader, timeout)
            code = int(head.split(b" ", 2)[1])
            if code != 200:
                return {"latency_ms": (pc() - t0) / 1e6, "result": "blocked" if code == 403 else "error",
                        "code": code}
            writer.write(build_client_hello(host))
            await writer.drain()
            first = await asyncio.wait_for(reader.read(1), timeout)
            return {"latency_ms": (pc() - t0) / 1e6, "result": "allowed" if first else "error", "code": 200}
        writer.write(f"GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        head = await _read_head(reader, timeout)
        code = int(head.split(b" ", 2)[1])
        res = "allowed" if code == 200 else ("blocked" if code == 403 else "error")
        return {"latency_ms": (pc() - t0) / 1e6, "result": res, "code": code}
    except (asyncio.TimeoutError, ConnectionError, OSError, ValueError, IndexError, asyncio.IncompleteReadError) as e:
        return {"latency_ms": (pc() - t0) / 1e6, "result": "error", "code": -1, "error": type(e).__name__}
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


async def run_sequential(reqs: list[dict], proxy, direct_route=None, gap_s: float = 0.0) -> list[dict]:
    """Executa em sequência; direct_route(domain) -> (host, port) para o modo sem proxy."""
    out = []
    for i, r in enumerate(reqs):
        tgt = direct_route(r["domain"]) if proxy is None else None
        res = await one_request(r, proxy, tgt)
        res.update({"i": i, "domain": r["domain"], "scheme": r.get("scheme", "https")})
        out.append(res)
        if gap_s:
            await asyncio.sleep(gap_s)
    return out


async def run_concurrent(reqs: list[dict], proxy, concurrency: int, direct_route=None) -> tuple[list[dict], float]:
    """N trabalhadores consomem a fila; retorna resultados e duração (s)."""
    q: asyncio.Queue = asyncio.Queue()
    for i, r in enumerate(reqs):
        q.put_nowait((i, r))
    out: list[dict] = []

    async def worker():
        while True:
            try:
                i, r = q.get_nowait()
            except asyncio.QueueEmpty:
                return
            tgt = direct_route(r["domain"]) if proxy is None else None
            res = await one_request(r, proxy, tgt)
            res.update({"i": i, "domain": r["domain"]})
            out.append(res)

    t0 = time.perf_counter()
    await asyncio.gather(*[worker() for _ in range(concurrency)])
    return out, time.perf_counter() - t0


def flush_path(path) -> str:
    """Caminho de controle /flush com o arquivo codificado (aceita espaços e acentos)."""
    from pathlib import Path
    from urllib.parse import quote
    return "/flush?path=" + quote(Path(path).as_posix(), safe="/:")


async def control(proxy: tuple[str, int], path: str, timeout: float = 30.0) -> dict:
    """Comando de controle ao proxy (fora do caminho medido)."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(*proxy), timeout)
    try:
        writer.write(f"GET http://proxyrf.control{path} HTTP/1.1\r\nHost: proxyrf.control\r\n"
                     f"Connection: close\r\n\r\n".encode())
        await writer.drain()
        head = (await _read_head(reader, timeout)).decode("latin1")
        length = 0
        for ln in head.split("\r\n"):
            if ln.lower().startswith("content-length:"):
                length = int(ln.split(":", 1)[1])
        body = await asyncio.wait_for(reader.readexactly(length), timeout) if length else b"{}"
        return json.loads(body or b"{}")
    finally:
        writer.close()
