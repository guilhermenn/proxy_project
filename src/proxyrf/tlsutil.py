"""Leitura do SNI no ClientHello do TLS e construção de um ClientHello mínimo (para o gerador de carga).

Somente o registro inicial é inspecionado; o TLS não é interceptado nem decifrado.
"""
from __future__ import annotations

import os
import struct


def parse_sni(data: bytes) -> str | None:
    """Extrai o server_name de um registro TLS ClientHello; None se ausente ou malformado."""
    try:
        if len(data) < 5 or data[0] != 0x16:
            return None
        rec_len = struct.unpack(">H", data[3:5])[0]
        body = data[5:5 + rec_len]
        if not body or body[0] != 0x01:  # handshake: client_hello
            return None
        p = 4 + 2 + 32  # tipo+tamanho, versão, random
        sid_len = body[p]
        p += 1 + sid_len
        cs_len = struct.unpack(">H", body[p:p + 2])[0]
        p += 2 + cs_len
        comp_len = body[p]
        p += 1 + comp_len
        if p + 2 > len(body):
            return None
        ext_total = struct.unpack(">H", body[p:p + 2])[0]
        p += 2
        end = min(len(body), p + ext_total)
        while p + 4 <= end:
            etype, elen = struct.unpack(">HH", body[p:p + 4])
            p += 4
            if etype == 0x0000:  # server_name
                q = p + 2
                while q + 3 <= p + elen:
                    ntype = body[q]
                    nlen = struct.unpack(">H", body[q + 1:q + 3])[0]
                    q += 3
                    if ntype == 0:
                        return body[q:q + nlen].decode("ascii", "replace").lower()
                    q += nlen
                return None
            p += elen
    except (IndexError, struct.error):
        return None
    return None


def build_client_hello(sni: str | None) -> bytes:
    """ClientHello TLS 1.2 mínimo, suficiente para testes e para o gerador de carga."""
    exts = b""
    if sni:
        name = sni.encode("ascii")
        entry = b"\x00" + struct.pack(">H", len(name)) + name
        lst = struct.pack(">H", len(entry)) + entry
        exts += struct.pack(">HH", 0x0000, len(lst)) + lst
    ciphers = b"\x00\x2f\x00\x35\xc0\x2f"
    body = (b"\x03\x03" + os.urandom(32) + b"\x00" + struct.pack(">H", len(ciphers)) + ciphers +
            b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
