"""Servidores locais do laboratório: *sinkhole* (destinos maliciosos) e origem simulada (destinos benignos).

Ambos respondem a qualquer Host: requisições HTTP recebem 200 com um corpo curto; conexões que começam
com um ClientHello TLS recebem alguns bytes fixos (não é um TLS válido: um navegador real verá falha de
conexão, que é o efeito desejado para um destino malicioso) e são fechadas. Nenhum conteúdo é servido.

``GET /__stats`` devolve as contagens em JSON.
Uso: python -m proxyrf.sinkhole --sinkhole-port 8898 --origin-port 8897
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections import Counter

from proxyrf.tlsutil import parse_sni

HTTP_METHODS = (b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC", b"CONN")


class LocalServer:
    def __init__(self, role: str, host: str = "127.0.0.1", port: int = 0):
        self.role = role
        self.host, self.port = host, port
        self.hits = Counter()
        self.total = 0
        self.server: asyncio.base_events.Server | None = None

    async def start(self) -> "LocalServer":
        self.server = await asyncio.start_server(self._handle, self.host, self.port, backlog=1024)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            first = await asyncio.wait_for(reader.read(4096), timeout=10)
            if not first:
                return
            if first[:4] in HTTP_METHODS:
                data = first
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    more = await asyncio.wait_for(reader.read(4096), timeout=10)
                    if not more:
                        break
                    data += more
                head = data.split(b"\r\n\r\n", 1)[0].decode("latin1", "replace")
                lines = head.split("\r\n")
                path = lines[0].split(" ")[1] if len(lines[0].split(" ")) > 1 else "/"
                host = ""
                for ln in lines[1:]:
                    if ln.lower().startswith("host:"):
                        host = ln.split(":", 1)[1].strip().split(":")[0].lower()
                if path == "/__stats":
                    body = json.dumps({"role": self.role, "total": self.total, "hits": dict(self.hits)}).encode()
                else:
                    self.total += 1
                    self.hits[host] += 1
                    body = f"{self.role}\n".encode()
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " +
                             str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            else:
                self.total += 1
                self.hits[parse_sni(first) or "?"] += 1
                writer.write(f"{self.role.upper()}-TLS\n".encode())
            await writer.drain()
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def stats(self) -> dict:
        return {"role": self.role, "port": self.port, "total": self.total, "hits": dict(self.hits)}

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()


async def _amain(args) -> None:
    sink = await LocalServer("sinkhole", args.host, args.sinkhole_port).start()
    orig = await LocalServer("origin", args.host, args.origin_port).start()
    print(json.dumps({"ready": True, "sinkhole": sink.port, "origin": orig.port}), flush=True)
    await asyncio.Event().wait()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--sinkhole-port", type=int, default=8898)
    ap.add_argument("--origin-port", type=int, default=8897)
    args = ap.parse_args(argv)
    try:
        asyncio.run(_amain(args))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
