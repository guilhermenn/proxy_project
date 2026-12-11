"""Extrator de características léxicas e estatísticas (Tabela 1 do artigo).

Sem dependência de rede. O escore de n-gramas e o dicionário são aprendidos apenas com os domínios
benignos do conjunto de treino (``FeatureExtractor.fit``). A extração de uma amostra é Python puro,
pensada para custar dezenas de microssegundos.
"""
from __future__ import annotations

import ipaddress
import math
from collections import Counter
from urllib.parse import urlsplit

VOWELS = frozenset("aeiou")
LETTERS = frozenset("abcdefghijklmnopqrstuvwxyz")
DIGITS = frozenset("0123456789")
CONSONANTS = LETTERS - VOWELS

# Marcas e termos de abuso frequentes em phishing (lista fixa, definida antes de ver os dados de teste).
ABUSE_TERMS = (
    "login", "logon", "signin", "sign-in", "secure", "security", "verify", "verification", "account",
    "update", "confirm", "password", "banking", "wallet", "support", "unlock", "recover", "billing",
    "webscr", "authenticate", "auth", "validation", "suspend", "invoice",
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "netflix", "amazon", "google",
    "facebook", "instagram", "whatsapp", "metamask", "coinbase", "binance", "ledger", "trezor", "chase",
    "wellsfargo", "itau", "bradesco", "caixa", "santander", "nubank", "correios", "dhl", "fedex", "usps",
)
RISKY_EXT = (".exe", ".apk", ".scr", ".msi", ".bat", ".jar", ".dll", ".bin", ".sh", ".ps1", ".vbs", ".zip", ".rar")

DOMAIN_FEATURES = [
    "len_domain", "len_longest_label", "len_tld", "len_sld",
    "n_labels", "n_hyphens", "n_digits", "digit_ratio", "is_ip",
    "entropy", "unique_char_ratio", "vowel_ratio", "max_consonant_run",
    "bigram_score", "trigram_score", "dict_word_frac",
    "abuse_terms", "has_xn",
]
URL_FEATURES = ["len_url", "n_params", "has_at", "has_double_slash", "pct_encoded", "risky_ext"]


def _is_ip(host: str) -> bool:
    if not host or not (host[0].isdigit() or host[0] in "[:"):
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def max_consonant_run(s: str) -> int:
    best = cur = 0
    for ch in s:
        if ch in CONSONANTS:
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 0
    return best


class FeatureExtractor:
    """Extrator com modelo de n-gramas e dicionário ajustados no treino."""

    def __init__(self, use_url: bool = False, min_word_len: int = 4, max_word_len: int = 12,
                 min_word_count: int = 10):
        self.use_url = use_url
        self.min_word_len = min_word_len
        self.max_word_len = max_word_len
        self.min_word_count = min_word_count
        self.bigram: dict[str, float] = {}
        self.trigram: dict[str, float] = {}
        self.bigram_unk = self.trigram_unk = 0.0
        self.words: frozenset[str] = frozenset()
        self.fitted = False

    @property
    def feature_names(self) -> list[str]:
        return DOMAIN_FEATURES + (URL_FEATURES if self.use_url else [])

    # ------------------------------------------------------------------ ajuste (somente treino)
    @staticmethod
    def _core(domain: str) -> str:
        """Nome sem o último rótulo (TLD), usado nos escores linguísticos."""
        i = domain.rfind(".")
        return domain[:i] if i > 0 else domain

    def fit(self, benign_domains) -> "FeatureExtractor":
        bi, tri = Counter(), Counter()
        tokens = Counter()
        for d in benign_domains:
            core = self._core(d)
            s = f"^{core}$"
            bi.update(s[i:i + 2] for i in range(len(s) - 1))
            tri.update(s[i:i + 3] for i in range(len(s) - 2))
            # léxico aprendido: subcadeias de letras (4 a 12) contadas uma vez por domínio
            # (frequência de documento); as frequentes entre os benignos formam o "dicionário"
            seen = set()
            for lab in core.replace("-", ".").split("."):
                for t in "".join(c if c in LETTERS else " " for c in lab).split():
                    for L in range(self.min_word_len, min(self.max_word_len, len(t)) + 1):
                        for i in range(len(t) - L + 1):
                            seen.add(t[i:i + L])
            tokens.update(seen)
        # suavização de Laplace sobre um vocabulário de 38 símbolos (letras, dígitos, '-', '.') + fronteiras
        v2, v3 = 40 ** 2, 40 ** 3
        n2, n3 = sum(bi.values()), sum(tri.values())
        self.bigram = {k: math.log((c + 1) / (n2 + v2)) for k, c in bi.items()}
        self.trigram = {k: math.log((c + 1) / (n3 + v3)) for k, c in tri.items()}
        self.bigram_unk = math.log(1 / (n2 + v2))
        self.trigram_unk = math.log(1 / (n3 + v3))
        self.words = frozenset(t for t, c in tokens.items() if c >= self.min_word_count)
        self.fitted = True
        return self

    # ------------------------------------------------------------------ extração
    def _dict_frac(self, s: str) -> float:
        """Fração de letras de ``s`` cobertas por palavras do dicionário (cobertura máxima, DP)."""
        n = len(s)
        if n == 0 or not self.words:
            return 0.0
        words, lo, hi = self.words, self.min_word_len, self.max_word_len
        best = [0] * (n + 1)
        for i in range(n - 1, -1, -1):
            b = best[i + 1]
            for j in range(i + lo, min(n, i + hi) + 1):
                if s[i:j] in words:
                    v = (j - i) + best[j]
                    if v > b:
                        b = v
            best[i] = b
        letters = sum(1 for c in s if c in LETTERS)
        return best[0] / letters if letters else 0.0

    def extract(self, domain: str, url: str | None = None) -> list[float]:
        d = domain.lower().rstrip(".")
        is_ip = _is_ip(d)
        labels = d.split(".")
        n = len(d)
        tld = labels[-1] if len(labels) > 1 else ""
        sld = labels[-2] if len(labels) > 1 else labels[0]
        n_digits = sum(1 for c in d if c in DIGITS)
        if is_ip:
            core = ""
        else:
            core = self._core(d)
        letters_only = "".join(c for c in core if c in LETTERS)
        n_letters = len(letters_only)
        n_vow = sum(1 for c in letters_only if c in VOWELS)
        # n-gramas (média do log-prob por n-grama)
        if core:
            s = f"^{core}$"
            bg, tg = self.bigram, self.trigram
            bu, tu = self.bigram_unk, self.trigram_unk
            nb = len(s) - 1
            bscore = sum(bg.get(s[i:i + 2], bu) for i in range(nb)) / nb
            nt = len(s) - 2
            tscore = sum(tg.get(s[i:i + 3], tu) for i in range(nt)) / nt if nt > 0 else tu
            dict_frac = self._dict_frac(core.replace(".", "").replace("-", ""))
        else:
            bscore, tscore, dict_frac = self.bigram_unk, self.trigram_unk, 0.0
        abuse = 0
        for t in ABUSE_TERMS:
            if t in d:
                abuse += 1
        feats = [
            float(n),
            float(max(len(l) for l in labels)),
            float(len(tld)),
            float(len(sld)),
            float(len(labels)),
            float(d.count("-")),
            float(n_digits),
            n_digits / n if n else 0.0,
            1.0 if is_ip else 0.0,
            abs(shannon_entropy(core.replace(".", ""))) if core else 0.0,
            (len(set(core)) / len(core)) if core else 0.0,
            (n_vow / n_letters) if n_letters else 0.0,
            float(max_consonant_run(core)),
            bscore,
            tscore,
            dict_frac,
            float(abuse),
            1.0 if "xn--" in d else 0.0,
        ]
        if self.use_url:
            feats += self.url_features(url or f"http://{d}/")
        return feats

    @staticmethod
    def url_features(url: str) -> list[float]:
        u = url.strip()
        try:
            parts = urlsplit(u if "://" in u else "http://" + u)
            path, query = parts.path or "", parts.query or ""
        except ValueError:
            path, query = u, ""
        after_scheme = u.split("://", 1)[1] if "://" in u else u
        low = path.lower()
        return [
            float(len(u)),
            float(len([p for p in query.split("&") if p])) if query else 0.0,
            1.0 if "@" in u else 0.0,
            1.0 if "//" in after_scheme else 0.0,
            float(u.count("%")),
            1.0 if low.endswith(RISKY_EXT) else 0.0,
        ]

    def transform(self, domains, urls=None):
        import numpy as np
        if urls is None:
            return np.array([self.extract(d) for d in domains], dtype=np.float64)
        return np.array([self.extract(d, u) for d, u in zip(domains, urls)], dtype=np.float64)
