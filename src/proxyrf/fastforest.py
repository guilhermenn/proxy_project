"""Inferência por percurso direto das árvores (sem a sobrecarga de ``predict_proba``).

As árvores de um ``RandomForestClassifier`` (ou de uma ``DecisionTreeClassifier``) são exportadas de
``tree_.children_left``, ``children_right``, ``feature``, ``threshold`` e ``value`` para listas Python
concatenadas (um único espaço de nós com deslocamentos por árvore). A predição de uma amostra percorre
cada árvore da raiz até a folha e faz a média da probabilidade da classe positiva nas folhas, exatamente
como o scikit-learn. A amostra é convertida para float32 antes da comparação, como faz o scikit-learn.
"""
from __future__ import annotations

import numpy as np


class FastForest:
    __slots__ = ("left", "right", "feature", "threshold", "leaf_p1", "roots", "n_trees", "n_features")

    def __init__(self, model):
        estimators = getattr(model, "estimators_", None) or [model]
        left, right, feat, thr, p1, roots = [], [], [], [], [], []
        off = 0
        pos_idx = list(model.classes_).index(1) if 1 in list(model.classes_) else len(model.classes_) - 1
        for est in estimators:
            t = est.tree_
            n = t.node_count
            cl = t.children_left.astype(np.int64)
            cr = t.children_right.astype(np.int64)
            leaf = cl == -1
            # nós internos apontam para índices globais; folhas ficam com -1
            left.extend(np.where(leaf, -1, cl + off).tolist())
            right.extend(np.where(leaf, -1, cr + off).tolist())
            feat.extend(t.feature.astype(np.int64).tolist())
            # o scikit-learn compara X float32 com limiares float64: mantém os limiares em float64
            thr.extend(t.threshold.astype(np.float64).tolist())
            v = t.value[:, 0, :].astype(np.float64)
            s = v.sum(axis=1)
            s[s == 0] = 1.0
            p1.extend((v[:, pos_idx] / s).tolist())
            roots.append(off)
            off += n
        self.left, self.right, self.feature, self.threshold, self.leaf_p1 = left, right, feat, thr, p1
        self.roots = roots
        self.n_trees = len(roots)
        self.n_features = int(model.n_features_in_)

    def predict_proba_one(self, x) -> float:
        """Probabilidade da classe positiva para uma única amostra (lista de floats)."""
        xs = np.asarray(x, dtype=np.float32).tolist()
        left, right, feat, thr = self.left, self.right, self.feature, self.threshold
        total = 0.0
        for node in self.roots:
            l = left[node]
            while l != -1:
                node = l if xs[feat[node]] <= thr[node] else right[node]
                l = left[node]
            total += self.leaf_p1[node]
        return total / self.n_trees

    def predict_proba(self, X) -> np.ndarray:
        return np.array([self.predict_proba_one(row) for row in np.asarray(X)])
