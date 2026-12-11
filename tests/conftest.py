"""Fixtures: um modelo pequeno treinado com domínios sintéticos (independe dos dados baixados)."""
from __future__ import annotations

import asyncio
import random
import string
import sys

import numpy as np
import pytest
from sklearn.ensemble import RandomForestClassifier

from proxyrf.features import FeatureExtractor
from proxyrf.lab_resolver import MaliciousSet
from proxyrf.model import Classifier

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

WORDS = ["shop", "news", "online", "cloud", "store", "music", "bank", "travel", "game", "photo", "health",
         "school", "market", "media", "tech", "home", "auto", "food", "sport", "book", "city", "green", "blue"]


def synth_domains(n: int, seed: int = 0):
    rng = random.Random(seed)
    benign, mal = [], []
    for _ in range(n):
        benign.append("".join(rng.sample(WORDS, rng.randint(1, 2))) + rng.choice([".com", ".org", ".net", ".com.br"]))
        ln = rng.randint(10, 22)
        mal.append("".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(ln)) +
                   rng.choice([".com", ".ru", ".info", ".xyz"]))
    return benign, mal


@pytest.fixture(scope="session")
def synth_data():
    benign, mal = synth_domains(1500)
    ext = FeatureExtractor(min_word_count=2).fit(benign[:1000])
    doms = benign + mal
    y = np.array([0] * len(benign) + [1] * len(mal))
    X = ext.transform(doms)
    return ext, doms, X, y


@pytest.fixture(scope="session")
def bundle(synth_data):
    ext, doms, X, y = synth_data
    rf = RandomForestClassifier(n_estimators=30, max_depth=None, random_state=1, n_jobs=1).fit(X, y)
    return {"kind": "rf", "model": rf, "extractor": ext, "tau": 0.5, "params": {}, "feature_names": ext.feature_names}


@pytest.fixture
def classifier(bundle):
    return Classifier(bundle)


MAL_NAMES = {"evil-phish-login.xyz", "c2server.ru", "qwzxkjhgfdsa.com"}
MAL_IPS = {"203.0.113.66"}


@pytest.fixture
def malset():
    return MaliciousSet(MAL_NAMES, MAL_IPS)
