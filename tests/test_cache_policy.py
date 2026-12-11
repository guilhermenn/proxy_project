import asyncio

import pytest

from proxyrf.cache import LRUCache
from proxyrf.model import calibrate_tau
from proxyrf.policy import DecisionEngine


# ------------------------------------------------------------------ LRU
def test_lru_eviction_and_stats():
    c = LRUCache(2)
    c.put("a", 1)
    c.put("b", 2)
    assert c.get("a") == 1           # 'a' passa a ser o mais recente
    c.put("c", 3)                    # expulsa 'b'
    assert "b" not in c and "a" in c and "c" in c
    assert c.get("b") is None
    s = c.stats()
    assert s["hits"] == 1 and s["misses"] == 1 and s["evictions"] == 1 and s["size"] == 2


def test_lru_update_and_peek():
    c = LRUCache(2)
    c.put("a", 1)
    c.put("b", 2)
    c.put("a", 10)                   # atualização não expulsa
    assert len(c) == 2 and c.peek("a") == 10
    c.put("c", 3)                    # expulsa 'b' (a foi atualizado depois)
    assert "b" not in c
    with pytest.raises(ValueError):
        LRUCache(0)


# ------------------------------------------------------------------ política
class FakeClf:
    def __init__(self, score):
        self.score, self.tau = score, 0.5

    def features(self, d):
        return [0.0]

    def score_fast(self, x):
        return self.score

    def score_proba(self, x):
        return self.score


def test_tau_rule():
    eng = DecisionEngine("rf_fast", classifier=FakeClf(0.7), tau=0.7)
    assert eng.decide_sync("x.com").action == "block"     # bloqueia se p >= tau
    eng = DecisionEngine("rf_fast", classifier=FakeClf(0.69), tau=0.7)
    assert eng.decide_sync("x.com").action == "allow"


def test_calibrate_tau_respects_target():
    import numpy as np
    s = np.linspace(0, 1, 10001)
    tau = calibrate_tau(s, 0.001)
    assert (s >= tau).mean() <= 0.001
    assert (s >= tau - 1e-3).mean() > 0.001


def test_cache_mode_hits(classifier):
    eng = DecisionEngine("rf_fast_cache", classifier=classifier)
    d1 = eng.decide_sync("cloudshop.com")
    d2 = eng.decide_sync("cloudshop.com")
    assert d1.source == "model" and d2.source == "cache" and d1.action == d2.action
    assert eng.cache.stats()["hits"] == 1


def test_passthrough_and_blocklist():
    class BL:
        def blocks(self, d):
            return d == "bad.com"
    assert DecisionEngine("passthrough").decide_sync("bad.com").action == "allow"
    eng = DecisionEngine("blocklist_static", blocklist=BL())
    assert eng.decide_sync("bad.com").action == "block"
    assert eng.decide_sync("good.com").action == "allow"
    with pytest.raises(ValueError):
        DecisionEngine("rf_fast")


def test_failopen_on_slow_inference():
    async def go():
        eng = DecisionEngine("rf_budget_failopen", classifier=FakeClf(0.99), tau=0.5, budget_ms=5, slow_ms=60)
        d = await eng.decide("slow-malicious.com")
        assert d.source == "contingency" and d.action == "allow" and d.budget_exceeded
        assert d.total_ns < 40e6  # devolveu dentro de ~B, sem esperar os 60 ms
        await asyncio.sleep(0.15)  # a classificação termina em segundo plano e preenche a cache
        assert eng.background_completed == 1
        d2 = await eng.decide("slow-malicious.com")
        assert d2.source == "cache" and d2.action == "block"
        eng.close()
    asyncio.run(go())


def test_failclosed_on_slow_inference():
    async def go():
        eng = DecisionEngine("rf_budget_failclosed", classifier=FakeClf(0.01), tau=0.5, budget_ms=5, slow_ms=60)
        d = await eng.decide("slow-benign.com")
        assert d.source == "contingency" and d.action == "block"
        await asyncio.sleep(0.15)
        d2 = await eng.decide("slow-benign.com")
        assert d2.source == "cache" and d2.action == "allow"
        assert eng.contingency == 1
        eng.close()
    asyncio.run(go())


def test_budget_respected_when_fast(classifier):
    async def go():
        eng = DecisionEngine("rf_budget_failopen", classifier=classifier, budget_ms=1000)
        d = await eng.decide("cloudshop.com")
        assert d.source == "model" and not d.budget_exceeded and d.wait_ns > 0
        eng.close()
    asyncio.run(go())


def test_concurrent_same_domain_single_inference():
    async def go():
        eng = DecisionEngine("rf_budget_failopen", classifier=FakeClf(0.9), budget_ms=200, slow_ms=20)
        ds = await asyncio.gather(*[eng.decide("dup.com") for _ in range(5)])
        assert all(d.action == "block" for d in ds)
        await asyncio.sleep(0.05)
        assert eng.background_completed == 1  # uma única inferência para as 5 requisições
        eng.close()
    asyncio.run(go())


def test_inline_budget_flag():
    eng = DecisionEngine("rf_budget_inline", classifier=FakeClf(0.9), budget_ms=1, slow_ms=5)
    d = eng.decide_sync("x.com")
    assert d.budget_exceeded and d.action == "block"  # sem executor não há como interromper
