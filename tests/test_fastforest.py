"""Equivalência do percurso direto com predict_proba em >= 10 mil amostras."""
import numpy as np
import pytest
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier

from proxyrf.fastforest import FastForest


@pytest.mark.parametrize("depth,max_features", [(None, "sqrt"), (10, "log2")])
def test_rf_equivalence_10k(synth_data, depth, max_features):
    ext, doms, X, y = synth_data
    rf = RandomForestClassifier(n_estimators=50, max_depth=depth, max_features=max_features,
                                class_weight="balanced", random_state=0, n_jobs=1).fit(X, y)
    rng = np.random.default_rng(0)
    # 10 mil amostras: as reais + perturbações (cobre regiões fora do treino e limiares exatos)
    base = X[rng.integers(0, len(X), 10000)]
    noise = rng.normal(0, 0.5, base.shape) * (rng.random(base.shape) < 0.3)
    Xt = np.vstack([base + noise, X])
    assert len(Xt) >= 10000
    ff = FastForest(rf)
    p_ref = rf.predict_proba(Xt)[:, 1]
    p_fast = np.array([ff.predict_proba_one(row.tolist()) for row in Xt])
    assert np.max(np.abs(p_ref - p_fast)) < 1e-9


def test_decision_tree_equivalence(synth_data):
    ext, doms, X, y = synth_data
    dt = DecisionTreeClassifier(random_state=0).fit(X, y)
    ff = FastForest(dt)
    assert np.allclose(ff.predict_proba(X), dt.predict_proba(X)[:, 1], atol=1e-12)


def test_threshold_ties_float32(synth_data):
    """Valores exatamente nos limiares (após float32) devem seguir o mesmo ramo do scikit-learn."""
    ext, doms, X, y = synth_data
    rf = RandomForestClassifier(n_estimators=10, random_state=3, n_jobs=1).fit(X, y)
    ff = FastForest(rf)
    thr = np.concatenate([e.tree_.threshold[e.tree_.feature >= 0] for e in rf.estimators_])
    feats = np.concatenate([e.tree_.feature[e.tree_.feature >= 0] for e in rf.estimators_])
    Xt = np.repeat(X[:1], len(thr), axis=0).copy()
    Xt[np.arange(len(thr)), feats] = thr
    assert np.max(np.abs(rf.predict_proba(Xt)[:, 1] - ff.predict_proba(Xt))) < 1e-9
