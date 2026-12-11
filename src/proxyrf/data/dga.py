"""Geração de domínios DGA a partir de reimplementações públicas.

Os algoritmos abaixo foram portados (lidos como texto, não executados) do repositório
github.com/baderj/domain_generation_algorithms (J. Bader), cujas implementações acompanham o
DGArchive [Plohmann et al. 2016]. Cada família é parametrizada por datas e sementes registradas, de
forma determinística, e só produz *strings*: nenhum domínio é resolvido ou contatado.

Uso: python -m proxyrf.data.dga  -> data/processed/dga_domains.csv
"""
from __future__ import annotations

import binascii
import hashlib
import string
from datetime import date, timedelta
from pathlib import Path
from typing import Callable, Iterator

import pandas as pd

from proxyrf.config import load_config

REPO_SUBDIR = Path("dga_repo/extracted/domain_generation_algorithms-master")


# ---------------------------------------------------------------- banjori
def banjori(seed_domain: str, n: int) -> Iterator[str]:
    def m(s):
        return ord("a") + ((s - ord("a")) % 26)
    d = seed_domain
    for _ in range(n):
        yield d
        dl = [ord(x) for x in d]
        dl[0] = m(dl[0] + dl[3])
        dl[1] = m(dl[0] + 2 * dl[1])
        dl[2] = m(dl[0] + dl[2] - 1)
        dl[3] = m(dl[1] + dl[2] + dl[3])
        d = "".join(chr(x) for x in dl)


# ---------------------------------------------------------------- corebot
def corebot(d: date, seed: int = 0x1DBA8930, n: int = 40) -> Iterator[str]:
    r = (seed + d.year + ((1 << 16) + (d.month << 8) | d.day)) & 0xFFFFFFFF
    charset = [chr(x) for x in range(ord("a"), ord("z"))] + [chr(x) for x in range(ord("0"), ord("9"))]
    for _ in range(n):
        r = (1664525 * r + 1013904223) & 0xFFFFFFFF
        ln = 0xC + r % (0x18 - 0xC)
        dom = ""
        for _ in range(ln, 0, -1):
            r = (1664525 * r + 1013904223) & 0xFFFFFFFF
            dom += charset[r % len(charset)]
        yield dom + ".ddns.net"


# ---------------------------------------------------------------- simda
def simda(base: int = 0x45AE94B2, n: int = 1000, key: str = "1676d5775e05c50b46baa5579d4fc7",
          length: int = 7, tld: str = "com") -> Iterator[str]:
    consonants, vowels = "qwrtpsdfghjklzxcvbnmv", "eyuioa"
    step = sum(ord(c) for c in key)
    for _ in range(n):
        base += step
        dom = ""
        for i in range(length):
            idx = int(base / (3 + 2 * i))
            dom += consonants[idx % 20] if i % 2 == 0 else vowels[idx % 6]
        yield dom + "." + tld


# ---------------------------------------------------------------- tinba
def tinba(seed: str, domain: str, tlds: tuple, n: int) -> Iterator[str]:
    seed += (17 - len(seed)) * "\x00"
    sl = [ord(s) for s in seed]
    yield domain
    for _ in range(n):
        dl = [ord(c) for c in domain]
        ssum = sum(sl[:16])
        new = []
        tmp = sl[15] & 0xFF
        for i in range(12):
            while True:
                tmp += dl[i]
                tmp ^= ssum & 0xFF
                tmp += dl[i + 1]
                tmp &= 0xFF
                if 0x61 < tmp < 0x7A:
                    new.append(tmp)
                    break
                ssum += 1
        base = "".join(chr(x) for x in new)
        for t in tlds:
            domain = base + "." + t
            yield domain


# ---------------------------------------------------------------- dircrypt
def dircrypt(seed: int, n: int) -> Iterator[str]:
    s = seed

    def rnd(mod):
        nonlocal s
        ix = (16807 * (s % 127773) - 2836 * (s // 127773)) & 0xFFFFFFFF
        s = ix
        return ix % mod
    for _ in range(n):
        ln = rnd(13) + 8
        yield "".join(chr(ord("a") + rnd(26)) for _ in range(ln)) + ".com"


# ---------------------------------------------------------------- ramdo
def ramdo(seed: int, n: int) -> Iterator[str]:
    for nr in range(n):
        s = 2 * seed * (nr + 1)
        r = s ^ (26 * seed * nr)
        dom = ""
        for i in range(16):
            r &= 0xFFFFFFFF
            dom += chr(r % 26 + ord("a"))
            r += r ^ (s * i ** 2 * 26)
        yield dom + ".org"


# ---------------------------------------------------------------- symmi
def symmi(d: date, n: int = 64, sld: str = ".ddns.net") -> Iterator[str]:
    seed = 10000 * (d.day // 16 * 100 + d.month) + d.year + 42
    state = seed

    def rand():
        nonlocal state
        state = (state * 214013 + 2531011) & 0xFFFFFFFF
        return (state >> 16) & 0x7FFF
    letters = ["aeiouy", "bcdfghklmnpqrstvwxz"]
    for _ in range(n):
        ln = 8 + rand() % 8
        dom = ""
        off1 = 0
        for i in range(ln):
            if not i % 2:
                off1 = 0 if rand() & 0x100 == 0 else 1
            s = rand()
            sym = letters[(off1 + i) % 2]
            dom += sym[s % (len(sym) - 1)]
        yield dom + sld


# ---------------------------------------------------------------- chinad
def chinad(d: date) -> Iterator[str]:
    tlds = [".com", ".org", ".net", ".biz", ".info", ".ru", ".cn"]
    alnum = string.ascii_lowercase + string.digits
    for nr in range(0x100):
        data = f"{chr(d.year % 100)}{chr(d.month)}{chr(d.day)}{chr(nr)}" + 12 * "\x00"
        h = hashlib.sha1(data.encode("latin1")).digest()
        le = [h[i * 4 + (3 - j)] for i in range(5) for j in range(4)]
        dom = "".join(alnum[b % len(alnum)] for b in le[:16])
        yield dom + tlds[le[-4] % len(tlds)]


# ---------------------------------------------------------------- necurs
_NECURS_TLDS = ['tj', 'in', 'jp', 'tw', 'ac', 'cm', 'la', 'mn', 'so', 'sh', 'sc', 'nu', 'nf', 'mu', 'ms', 'mx',
                'ki', 'im', 'cx', 'cc', 'tv', 'bz', 'me', 'eu', 'de', 'ru', 'co', 'su', 'pw', 'kz', 'sx', 'us',
                'ug', 'ir', 'to', 'ga', 'com', 'net', 'org', 'biz', 'xxx', 'pro', 'bit']


def _necurs_pr(v: int) -> int:
    for idx in range((v & 0x7F) + 21):
        v += ((v * 7) ^ (v << 15)) + 8 * idx - (v >> 5)
        v &= (1 << 64) - 1
    return v


def necurs(d: date, n: int, magic: int = 9) -> Iterator[str]:
    for seq in range(n):
        x = _necurs_pr(d.year)
        x = _necurs_pr(x + d.month + 43690)
        x = _necurs_pr(x + (d.day >> 2))
        x = _necurs_pr(x + seq)
        x = _necurs_pr(x + magic)
        ln = x % 15 + 7
        dom = ""
        for i in range(ln):
            x = _necurs_pr(x + i)
            dom += chr(x % 25 + ord("a"))
            x += 0xABBEDF
            x = _necurs_pr(x)
        yield dom + "." + _NECURS_TLDS[x % 43]


# ---------------------------------------------------------------- qakbot
class _MT:
    def __init__(self, seed):
        self.i = 624
        self.mt = [0] * 624
        self.mt[0] = seed
        for k in range(1, 624):
            self.mt[k] = (1812433253 * (self.mt[k - 1] ^ self.mt[k - 1] >> 30) + k) & 0xFFFFFFFF

    def extract(self):
        if self.i >= 624:
            for k in range(624):
                y = ((self.mt[k] & 0x80000000) + (self.mt[(k + 1) % 624] & 0x7FFFFFFF)) & 0xFFFFFFFF
                self.mt[k] = self.mt[(k + 397) % 624] ^ y >> 1
                if y % 2:
                    self.mt[k] ^= 0x9908B0DF
            self.i = 0
        y = self.mt[self.i]
        y ^= y >> 11
        y ^= y << 7 & 2636928640
        y ^= y << 15 & 4022730752
        y ^= y >> 18
        self.i += 1
        return y & 0xFFFFFFFF

    def rand_int(self, lo, hi):
        r = self.extract() & 0xFFFFFFF
        return int(lo + float(r) / (2 ** 28) * (hi - lo + 1))


def qakbot(d: date, n: int, seed: int = 0, sandbox: bool = False) -> Iterator[str]:
    tlds = ["com", "net", "org", "info", "biz", "org"]
    dx = (d.day - 1) // 10
    data = "{}.{}.{}.{:08x}".format(min(dx, 2), d.strftime("%b").lower(), d.year, seed)
    mt = _MT((binascii.crc32(data.encode("ascii")) & 0xFFFFFFFF) + int(sandbox))
    for _ in range(n):
        t = mt.rand_int(0, len(tlds) - 1)
        ln = mt.rand_int(8, 25)
        yield "".join(chr(mt.rand_int(0, 25) + ord("a")) for _ in range(ln)) + "." + tlds[t]


# ---------------------------------------------------------------- suppobox (DGA de dicionário)
def suppobox(t: int, words: list[str], n: int = 85) -> Iterator[str]:
    seed = int(t) >> 9
    shuffle = [3, 9, 13, 6, 2, 4, 11, 7, 14, 1, 10, 5, 8, 12, 0]
    for _ in range(n):
        nr = seed
        res = 16 * [0]
        for i in range(15):
            res[shuffle[i]] = nr % 2
            nr >>= 1
        a = 0
        for i in range(7):
            a = (a << 1) ^ res[i]
        b = 0
        for i in range(7, 15):
            b = (b << 1) ^ res[i]
        b += 0x80
        yield f"{words[a]}{words[b]}.net"
        seed += 1


# ---------------------------------------------------------------- orquestração
def _dates(start: date, step_days: int) -> Iterator[date]:
    d = start
    while True:
        yield d
        d += timedelta(days=step_days)


def generate_family(name: str, target: int, raw_dir: Path) -> list[tuple[str, str, str]]:
    """Retorna até ``target`` domínios únicos (domínio, família, parâmetros) da família."""
    out: dict[str, str] = {}

    def take(it: Iterator[str], params: str):
        for dom in it:
            if len(out) >= target:
                return
            out.setdefault(dom.lower(), params)

    start = date(2016, 1, 1)
    if name == "banjori":
        seeds = ["earnestnessbiophysicalohax.com", "kwtoestnessbiophysicalohax.com",
                 "rvcxestnessbiophysicalohax.com", "dbhdestnessbiophysicalohax.com",
                 "xpzyestnessbiophysicalohax.com", "andersensinaix.com"]
        per = max(1, target // len(seeds) + 1)
        for s in seeds:
            take(banjori(s, per), f"seed={s}")
    elif name == "corebot":
        for d in _dates(start, 1):
            if len(out) >= target:
                break
            take(corebot(d), f"date={d}")
    elif name == "simda":
        for k, base in enumerate([0x45AE94B2, 0x12F3A1C7, 0x7A1B2C3D, 0x3C4D5E6F]):
            take(simda(base=base, n=target // 4 + 1, tld=["com", "net", "info", "biz"][k]), f"base={base:#x}")
    elif name == "tinba":
        cfgs = [("oGkS3w3sGGOGG7oc", "ssrgwnrmgrxe.com", ("com",)),
                ("jc74FlUna852Ji9o", "blackfreeqazyio.cc", ("com", "net", "in", "ru")),
                ("yqokqFC2TPBFfJcG", "watchthisnow.xyz", ("pw", "us", "xyz", "club")),
                ("j193HsnW72Yqns7u", "j193hsne720uie8i.cc", ("com", "net", "biz", "org"))]
        for s, d0, tl in cfgs:
            take(tinba(s, d0, tl, target // (4 * len(tl)) + 2), f"seed={s}")
    elif name == "dircrypt":
        for s in [0x2A7C1D3E, 0x5B3F9A11, 0x0C0FFEE1, 0x7E57AB1E]:
            take(dircrypt(s, target // 4 + 1), f"seed={s:#x}")
    elif name == "ramdo":
        for s in [0xD5FFF, 0x1A2B3, 0x6C7D8, 0xF00D5]:
            take(ramdo(s, target // 4 + 1), f"seed={s:#x}")
    elif name == "symmi":
        for d in _dates(start, 16):
            if len(out) >= target:
                break
            take(symmi(d, n=256), f"date={d}")
    elif name == "chinad":
        for d in _dates(start, 1):
            if len(out) >= target:
                break
            take(chinad(d), f"date={d}")
    elif name == "necurs":
        for d in _dates(start, 4):
            if len(out) >= target:
                break
            take(necurs(d, 256), f"date={d}")
    elif name == "qakbot":
        for d in _dates(start, 10):
            if len(out) >= target:
                break
            take(qakbot(d, 500), f"date={d}")
    elif name == "suppobox":
        words = {}
        for k in (1, 2, 3):
            p = raw_dir / REPO_SUBDIR / "suppobox" / f"words{k}.txt"
            words[k] = [w.strip() for w in p.read_text(encoding="utf-8").splitlines() if w.strip()]
        t0 = 1451606400  # 2016-01-01 UTC
        k = 0
        while len(out) < target and k < 200000:
            wl = (k % 3) + 1
            take(suppobox(t0 + k * 85 * 512, words[wl]), f"wordlist={wl};t={t0 + k * 85 * 512}")
            k += 1
    else:
        raise ValueError(name)
    return [(d, name, p) for d, p in out.items()]


FAMILIES = ["banjori", "corebot", "simda", "tinba", "dircrypt", "ramdo", "symmi", "chinad",
            "necurs", "qakbot", "suppobox"]


def main() -> int:
    cfg = load_config()
    per = cfg["dataset"]["dga_per_family"]
    rows = []
    for fam in FAMILIES:
        r = generate_family(fam, per, cfg["paths"]["raw"])
        print(f"{fam:10s} {len(r):6d}  ex: {r[0][0]}, {r[-1][0]}")
        rows += r
    df = pd.DataFrame(rows, columns=["domain", "family", "params"])
    out = cfg["paths"]["processed"] / "dga_domains.csv"
    df.to_csv(out, index=False)
    print(f"-> {out} ({len(df)} domínios)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
