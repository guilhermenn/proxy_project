import time

import numpy as np

from proxyrf.features import DOMAIN_FEATURES, URL_FEATURES, FeatureExtractor, max_consonant_run, shannon_entropy


def test_feature_count_and_names(synth_data):
    ext = synth_data[0]
    assert len(ext.extract("example.com")) == len(DOMAIN_FEATURES) == len(ext.feature_names)
    assert 15 <= len(DOMAIN_FEATURES) + len(URL_FEATURES) <= 26  # "cerca de 20" (Tabela 1)


def test_deterministic(synth_data):
    ext = synth_data[0]
    for d in ["shopnews.com", "x9f8a7s6d5.ru", "a.b.c.d.example.co.uk"]:
        assert ext.extract(d) == ext.extract(d)
    # ajuste também é determinístico
    _, doms, _, _ = synth_data
    a = FeatureExtractor(min_word_count=2).fit(doms[:500])
    b = FeatureExtractor(min_word_count=2).fit(doms[:500])
    assert a.extract("cloudstore.com") == b.extract("cloudstore.com")


def test_case_and_trailing_dot(synth_data):
    ext = synth_data[0]
    assert ext.extract("Shop.Example.COM.") == ext.extract("shop.example.com")


def test_idn_punycode(synth_data):
    ext = synth_data[0]
    f = dict(zip(ext.feature_names, ext.extract("xn--pple-43d.com")))
    assert f["has_xn"] == 1.0
    assert dict(zip(ext.feature_names, ext.extract("apple.com")))["has_xn"] == 0.0


def test_ip_literal(synth_data):
    ext = synth_data[0]
    f = dict(zip(ext.feature_names, ext.extract("192.168.10.1")))
    assert f["is_ip"] == 1.0 and f["n_labels"] == 4.0
    f6 = dict(zip(ext.feature_names, ext.extract("[2001:db8::1]")))
    assert f6["is_ip"] == 1.0
    assert dict(zip(ext.feature_names, ext.extract("1example.com")))["is_ip"] == 0.0


def test_extreme_values(synth_data):
    ext = synth_data[0]
    long = ".".join(["a" * 63] * 3) + ".com"
    for d in ["a", "com", "-.com", long, "1.2", "x" * 253, "a-b-c-d-e-f.g-h.com"]:
        v = ext.extract(d)
        assert len(v) == len(DOMAIN_FEATURES)
        assert all(np.isfinite(v)), d
    f = dict(zip(ext.feature_names, ext.extract(long)))
    assert f["len_longest_label"] == 63 and f["n_labels"] == 4


def test_statistics_helpers():
    assert shannon_entropy("aaaa") == 0.0
    assert abs(shannon_entropy("ab") - 1.0) < 1e-12
    assert max_consonant_run("strengths") == 5  # "ngths"


def test_ngram_and_dictionary_learned_only_from_fit(synth_data):
    ext, doms, X, y = synth_data
    names = ext.feature_names
    benign = dict(zip(names, ext.extract("cloudmusic.com")))
    rnd = dict(zip(names, ext.extract("qzxkvjwpq.com")))
    assert benign["bigram_score"] > rnd["bigram_score"]
    assert benign["dict_word_frac"] > rnd["dict_word_frac"]
    empty = FeatureExtractor()
    assert dict(zip(names, empty.extract("cloudmusic.com")))["dict_word_frac"] == 0.0


def test_abuse_terms(synth_data):
    ext = synth_data[0]
    f = dict(zip(ext.feature_names, ext.extract("paypal-secure-login.verify-account.xyz")))
    assert f["abuse_terms"] >= 4 and f["n_hyphens"] == 3


def test_url_features():
    ext = FeatureExtractor(use_url=True)
    v = dict(zip(ext.feature_names, ext.extract("evil.com", "http://evil.com/a//b/@x/payload.exe?a=1&b=%20")))
    assert v["n_params"] == 2 and v["has_at"] == 1 and v["has_double_slash"] == 1
    assert v["pct_encoded"] == 1 and v["risky_ext"] == 1


def test_extraction_time(synth_data):
    ext, doms, _, _ = synth_data
    sample = doms[:2000]
    t0 = time.perf_counter_ns()
    for d in sample:
        ext.extract(d)
    per_us = (time.perf_counter_ns() - t0) / len(sample) / 1e3
    assert per_us < 300, f"extração lenta demais: {per_us:.1f} us/domínio"
