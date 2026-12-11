"""Política de decisão: limiar τ, cache, orçamento de latência B e contingência.

Modos (comuns às duas implementações de proxy):
  passthrough            sem classificação (referência da plataforma)
  blocklist_static       lista estática com os domínios maliciosos do período de treino
  rf_proba               extração + ``predict_proba`` do scikit-learn, sem cache
  rf_fast                extração + percurso direto das árvores, sem cache
  rf_fast_cache          cache LRU + percurso direto
  rf_budget_inline       cache + percurso direto no próprio laço de eventos; mede se B foi excedido,
                         mas não pode interromper a inferência (variante sem *executor*)
  rf_budget_failopen     cache + inferência em *executor* com ``asyncio.wait_for(B)``; se B estourar,
                         libera e termina a classificação em segundo plano, preenchendo a cache
  rf_budget_failclosed   idem, mas bloqueia quando B estoura
"""
from __future__ import annotations

import asyncio
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass

from proxyrf.cache import LRUCache

MODES = ("direct", "passthrough", "blocklist_static", "rf_proba", "rf_fast", "rf_fast_cache",
         "rf_budget_inline", "rf_budget_failopen", "rf_budget_failclosed")
CLASSIFYING_MODES = ("rf_proba", "rf_fast", "rf_fast_cache", "rf_budget_inline", "rf_budget_failopen",
                     "rf_budget_failclosed")
pc = time.perf_counter_ns


def enable_high_res_timer() -> bool:
    """No Windows, pede resolução de 1 ms ao temporizador do sistema (timeBeginPeriod).

    Sem isso, os tempos-limite do laço de eventos têm granularidade de ~15,6 ms, e um orçamento B = 10 ms
    não poderia ser aplicado. Retorna True se a chamada foi feita.
    """
    import sys
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        return ctypes.WinDLL("winmm").timeBeginPeriod(1) == 0
    except Exception:
        return False


@dataclass
class Decision:
    action: str = "allow"          # allow | block
    score: float | None = None
    source: str = "none"           # none | cache | model | contingency | blocklist
    cache_ns: int = 0
    extract_ns: int = 0
    infer_ns: int = 0
    wait_ns: int = 0               # espera pelo executor (inclui troca de thread)
    policy_ns: int = 0
    total_ns: int = 0
    budget_exceeded: bool = False

    def as_dict(self) -> dict:
        return asdict(self)


class DecisionEngine:
    def __init__(self, mode: str, classifier=None, blocklist=None, tau: float | None = None,
                 budget_ms: float = 10.0, cache_size: int = 10000, slow_ms: float = 0.0):
        if mode not in MODES:
            raise ValueError(f"modo desconhecido: {mode}")
        if mode in CLASSIFYING_MODES and classifier is None:
            raise ValueError(f"modo {mode} exige um classificador")
        if mode == "blocklist_static" and blocklist is None:
            raise ValueError("modo blocklist_static exige a lista")
        self.mode = mode
        self.clf = classifier
        self.blocklist = blocklist
        self.tau = float(tau if tau is not None else (classifier.tau if classifier else 0.5))
        self.budget_ns = int(budget_ms * 1e6)
        self.use_cache = mode in ("rf_fast_cache", "rf_budget_inline", "rf_budget_failopen", "rf_budget_failclosed")
        self.cache = LRUCache(cache_size)
        self.slow_ns = int(slow_ms * 1e6)  # atraso artificial (apenas testes/sensibilidade)
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="rf") \
            if mode in ("rf_budget_failopen", "rf_budget_failclosed") else None
        self.pending: dict[str, asyncio.Future] = {}
        self.background_completed = 0
        self.contingency = 0

    # ------------------------------------------------------------------ núcleo síncrono
    def _classify(self, domain: str, proba: bool = False) -> tuple[float, int, int]:
        t0 = pc()
        x = self.clf.features(domain)
        t1 = pc()
        s = self.clf.score_proba(x) if proba else self.clf.score_fast(x)
        if self.slow_ns:
            end = pc() + self.slow_ns
            while pc() < end:  # espera ativa: simula inferência lenta que ocupa a CPU
                time.sleep(0)
        t2 = pc()
        return s, t1 - t0, t2 - t1

    def _action(self, score: float) -> str:
        return "block" if score >= self.tau else "allow"

    def decide_sync(self, domain: str) -> Decision:
        """Decisão sem executor (todos os modos exceto failopen/failclosed)."""
        t0 = pc()
        d = Decision()
        m = self.mode
        if m in ("passthrough", "direct"):
            pass
        elif m == "blocklist_static":
            d.source = "blocklist"
            d.action = "block" if self.blocklist.blocks(domain) else "allow"
        else:
            if self.use_cache:
                tc = pc()
                hit = self.cache.get(domain)
                d.cache_ns = pc() - tc
                if hit is not None:
                    d.action, d.score = hit
                    d.source = "cache"
                    d.total_ns = pc() - t0
                    return d
            s, d.extract_ns, d.infer_ns = self._classify(domain, proba=(m == "rf_proba"))
            tp = pc()
            d.score, d.action, d.source = s, self._action(s), "model"
            if self.use_cache:
                self.cache.put(domain, (d.action, s))
            d.policy_ns = pc() - tp
        d.total_ns = pc() - t0
        if m == "rf_budget_inline" and d.total_ns > self.budget_ns:
            d.budget_exceeded = True
            self.contingency += 1
        return d

    # ------------------------------------------------------------------ assíncrono com orçamento
    async def decide(self, domain: str) -> Decision:
        if self.executor is None:
            return self.decide_sync(domain)
        t0 = pc()
        d = Decision()
        tc = pc()
        hit = self.cache.get(domain)
        d.cache_ns = pc() - tc
        if hit is not None:
            d.action, d.score = hit
            d.source = "cache"
            d.total_ns = pc() - t0
            return d
        loop = asyncio.get_running_loop()
        fut = self.pending.get(domain)
        if fut is None:
            fut = loop.run_in_executor(self.executor, self._classify, domain, False)
            self.pending[domain] = fut
            fut.add_done_callback(lambda f, dom=domain: self._on_done(dom, f))
        remaining = (self.budget_ns - (pc() - t0)) / 1e9
        tw = pc()
        try:
            s, d.extract_ns, d.infer_ns = await asyncio.wait_for(asyncio.shield(fut), timeout=max(remaining, 0))
            d.wait_ns = pc() - tw
            tp = pc()
            d.score, d.action, d.source = s, self._action(s), "model"
            d.policy_ns = pc() - tp
        except asyncio.TimeoutError:
            d.wait_ns = pc() - tw
            d.budget_exceeded = True
            d.source = "contingency"
            d.action = "allow" if self.mode == "rf_budget_failopen" else "block"
            self.contingency += 1
        d.total_ns = pc() - t0
        return d

    def _on_done(self, domain: str, fut) -> None:
        self.pending.pop(domain, None)
        if fut.cancelled() or fut.exception() is not None:
            return
        s = fut.result()[0]
        self.cache.put(domain, (self._action(s), s))
        self.background_completed += 1

    def stats(self) -> dict:
        return {"mode": self.mode, "tau": self.tau, "budget_ms": self.budget_ns / 1e6,
                "contingency": self.contingency, "background_completed": self.background_completed,
                "cache": self.cache.stats()}

    def reset(self, clear_cache: bool = True) -> None:
        if clear_cache:
            self.cache.clear()
        self.cache.reset_stats()
        self.contingency = 0
        self.background_completed = 0

    def close(self) -> None:
        if self.executor:
            self.executor.shutdown(wait=False, cancel_futures=True)
