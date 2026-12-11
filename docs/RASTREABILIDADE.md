# Rastreabilidade dos números citados

Gerado por `experiments/make_report.py`. Cada linha liga um número de `ARTIGO_INSERCOES.md` ao arquivo de resultado, à chave (caminho no JSON, ou filtro e coluna no CSV) e ao script que o gerou. Resultados do modo `quick` em `results_quick/`; figuras em `figures_quick/`.

| Valor no texto | Arquivo | Chave/coluna | Script | Transformação |
|---|---|---|---|---|
| Tabela 3 (todas as células) | results_quick/dataset_stats.csv | scenario=random; soma de n por cls × split | src/proxyrf/data/build_dataset.py | formatação pt-BR |
| JZYLY | results_quick/dataset_meta.json | tranco_list_id | src/proxyrf/data/build_dataset.py |  |
| 17.040 | results_quick/dataset_meta.json | drops › malicious_ip_literal › urlhaus_mirror | src/proxyrf/data/build_dataset.py |  |
| 42 | results_quick/dataset_meta.json | drops › host_in_both_classes | src/proxyrf/data/build_dataset.py |  |
| 2.855 | results_quick/dataset_meta.json | drops › malicious_on_popular_platform › phishtank | src/proxyrf/data/build_dataset.py |  |
| 6.000 | config/experiment.yaml | quick › dataset › malicious_cap_per_class | (configuração) |  |
| 500 | config/experiment.yaml | quick › dataset › dga_per_family | (configuração) |  |
| 33.426 | results_quick/dataset_meta.json | n_total | src/proxyrf/data/build_dataset.py |  |
| 19.958 | results_quick/dataset_meta.json | counts_by_class › benign | src/proxyrf/data/build_dataset.py |  |
| 6.000 | results_quick/dataset_meta.json | counts_by_class › phishing | src/proxyrf/data/build_dataset.py |  |
| 2.130 | results_quick/dataset_meta.json | counts_by_class › malware | src/proxyrf/data/build_dataset.py |  |
| 5.338 | results_quick/dataset_meta.json | counts_by_class › dga | src/proxyrf/data/build_dataset.py |  |
| 1,48 | results_quick/dataset_meta.json | class_ratio_benign_per_malicious | src/proxyrf/data/build_dataset.py |  |
| 18/06/2026 | results_quick/dataset_meta.json | temporal_cutoff_utc | src/proxyrf/data/build_dataset.py |  |
| 18 | results_quick/summary.json | E4 › n_features | experiments/e4_components.py |  |
| 4 | results_quick/summary.json | E3 › n_configs | experiments/e3_pareto.py |  |
| 3 | config/experiment.yaml | quick › model › cv_folds | (configuração) |  |
| n100_dNone_sqrt | results_quick/summary.json | E3 › selected_config | experiments/e3_pareto.py |  |
| 0,8895 | results_quick/summary.json | E3 › selected_cv_f1 | experiments/e3_pareto.py |  |
| 0,036% | results_quick/model_selection.json | target_tfp | src/proxyrf/model.py | ×100 |
| 0,99 | results_quick/summary.json | E1 › rf_tau | experiments/e1_offline.py |  |
| 2 | results_quick/summary.json | E4 › runs | experiments/e4_components.py |  |
| AMD Ryzen 5 5600X 6-Core Processor | results_quick/env.json | cpu | src/proxyrf/envinfo.py |  |
| 3.12.10 | results_quick/env.json | python | src/proxyrf/envinfo.py |  |
| 1.9.1 | results_quick/env.json | libraries › scikit-learn | src/proxyrf/envinfo.py |  |
| 59,5 | results_quick/summary.json | E4 › extract_us_median | experiments/e4_components.py |  |
| 117,2 | results_quick/summary.json | E4 › extract_us_p95 | experiments/e4_components.py |  |
| 100 | results_quick/summary.json | E4 › n_trees | experiments/e4_components.py |  |
| 5,37 | results_quick/summary.json | E4 › predict_proba_ms_median | experiments/e4_components.py |  |
| 0,357 | results_quick/summary.json | E4 › fast_ms_median | experiments/e4_components.py |  |
| 15,1 | results_quick/summary.json | E4 › speedup_fast_vs_proba | experiments/e4_components.py |  |
| 2,2 | results_quick/summary.json | E4 › cache_hit_us_median | experiments/e4_components.py |  |
| 5,94 | results_quick/summary.json | E4 › proxy_table › rf_proba › delta_median | experiments/e4_components.py |  |
| 0,36 | results_quick/summary.json | E4 › proxy_table › rf_fast › delta_median | experiments/e4_components.py |  |
| 9,45 | results_quick/summary.json | E4 › proxy_table › rf_proba › p95 | experiments/e4_components.py |  |
| 1,59 | results_quick/summary.json | E4 › proxy_table › rf_fast › p95 | experiments/e4_components.py |  |
| 1,16 | results_quick/summary.json | E4 › proxy_table › passthrough › p95 | experiments/e4_components.py |  |
| 1,31 | results_quick/summary.json | E4 › proxy_table › rf_fast_cache › p95 | experiments/e4_components.py |  |
| Tabela 4 (todas as células) | results_quick/e4/summary.csv | label, unit2_median, unit2_p95, median, p95, p99 | experiments/e4_components.py | formatação pt-BR |
| AMD Ryzen 5 5600X 6-Core Processor | results_quick/env.json | cpu | src/proxyrf/envinfo.py |  |
| 12 | results_quick/env.json | cores_logical | src/proxyrf/envinfo.py |  |
| 15,9 | results_quick/env.json | memory_gb | src/proxyrf/envinfo.py |  |
| 6.412 | results_quick/summary.json | E1 › test_n | experiments/e1_offline.py |  |
| 2.421 | results_quick/summary.json | E1 › test_n_malicious | experiments/e1_offline.py |  |
| 0,867 | results_quick/summary.json | E1 › metrics › rf|random@0.5 › f1 | experiments/e1_offline.py |  |
| 0,856 | results_quick/summary.json | E1 › metrics › rf|random@0.5 › f1_ci_low | experiments/e1_offline.py |  |
| 0,877 | results_quick/summary.json | E1 › metrics › rf|random@0.5 › f1_ci_high | experiments/e1_offline.py |  |
| 0,892 | results_quick/summary.json | E1 › metrics › rf|random@0.5 › precision | experiments/e1_offline.py |  |
| 0,843 | results_quick/summary.json | E1 › metrics › rf|random@0.5 › recall | experiments/e1_offline.py |  |
| 6,19% | results_quick/summary.json | E1 › metrics › rf|random@0.5 › tfp | experiments/e1_offline.py | ×100 |
| 0,934 | results_quick/summary.json | E1 › metrics › rf|random@0.5 › auc | experiments/e1_offline.py |  |
| 0,050% | results_quick/summary.json | E1 › metrics › rf|random@tau › tfp | experiments/e1_offline.py | ×100 |
| 0,999 | results_quick/summary.json | E1 › metrics › rf|random@tau › precision | experiments/e1_offline.py |  |
| 0,551 | results_quick/summary.json | E1 › metrics › rf|random@tau › recall | experiments/e1_offline.py |  |
| 0,710 | results_quick/summary.json | E1 › metrics › rf|random@tau › f1 | experiments/e1_offline.py |  |
| 0,931 | results_quick/summary.json | E1 › metrics › lr|random@tau › auc | experiments/e1_offline.py |  |
| 0,907 | results_quick/summary.json | E1 › metrics › dt|random@tau › auc | experiments/e1_offline.py |  |
| 12,7% | results_quick/summary.json | E1 › metrics › lr|random@0.5 › tfp | experiments/e1_offline.py | ×100 |
| 10,2% | results_quick/summary.json | E1 › metrics › dt|random@0.5 › tfp | experiments/e1_offline.py | ×100 |
| Tabela 5 (todas as células) | results_quick/e1/summary.csv | subset=global; precision, recall, f1, f1_ci_low, f1_ci_high, tfp, auc | experiments/e1_offline.py | formatação pt-BR |
| 0,987 | results_quick/summary.json | E1 › per_class_rf_05 › dga › recall | experiments/e1_offline.py |  |
| 0,870 | results_quick/summary.json | E1 › per_class_rf_05 › phishing › recall | experiments/e1_offline.py |  |
| 0,484 | results_quick/summary.json | E1 › per_class_rf_05 › malware › recall | experiments/e1_offline.py |  |
| 4,4% | results_quick/e1/errors_by_rank_band.csv | [rank_band=1-10000, source=tranco] › tfp_0.5 | experiments/e1_offline.py |  ×100 |
| 8,2% | results_quick/e1/errors_by_rank_band.csv | [rank_band=100001-1000000, source=tranco] › tfp_0.5 | experiments/e1_offline.py |  ×100 |
| escore de trigramas, comprimento do domínio, escore de bigramas | results_quick/summary.json | E1 › top_features_mdi[0:3] | experiments/e1_offline.py | nomes em português |
| Tabela 6 (todas as células) | results_quick/e1/summary.csv; e2/summary.csv; e2/dga_family_recall.csv | model=rf; recall, recall_ci_low, recall_ci_high, VP+FN (por subset/cenário e família) | experiments/e1_offline.py | formatação pt-BR |
| 0,789 | results_quick/summary.json | E2 › h4_drops › temporal › recall_0.5 | experiments/e2_generalization.py |  |
| 0,771 | results_quick/summary.json | E2 › h4_drops › temporal › ci_low | experiments/e2_generalization.py |  |
| 0,807 | results_quick/summary.json | E2 › h4_drops › temporal › ci_high | experiments/e2_generalization.py |  |
| 0,843 | results_quick/summary.json | E2 › h4_drops › temporal › recall_random_0.5 | experiments/e2_generalization.py |  |
| 0,829 | results_quick/summary.json | E2 › h4_drops › temporal › random_ci_low | experiments/e2_generalization.py |  |
| 0,857 | results_quick/summary.json | E2 › h4_drops › temporal › random_ci_high | experiments/e2_generalization.py |  |
| 1,06% | results_quick/e2/summary.csv | [model=blocklist, scenario=temporal] › recall | experiments/e2_generalization.py |  ×100 |
| 0,641 | results_quick/summary.json | E2 › h4_drops › dga_retidas › recall_0.5 | experiments/e2_generalization.py |  |
| 0,860 | results_quick/e2/dga_family_recall.csv | [scenario=dga_retidas, family=necurs] › recall_0.5 | experiments/e2_generalization.py |  |
| 0,988 | results_quick/e2/dga_family_recall.csv | [scenario=dga_retidas, family=qakbot] › recall_0.5 | experiments/e2_generalization.py |  |
| 0,074 | results_quick/e2/dga_family_recall.csv | [scenario=dga_retidas, family=suppobox] › recall_0.5 | experiments/e2_generalization.py |  |
| 4 | results_quick/summary.json | E3 › n_configs | experiments/e3_pareto.py |  |
| 7,93 | results_quick/summary.json | E3 › max_decision_proba_p95_ms | experiments/e3_pareto.py |  |
| 0,69 | results_quick/summary.json | E3 › max_decision_fast_p95_ms | experiments/e3_pareto.py |  |
| 16,3 | results_quick/summary.json | E3 › speedup_fast_vs_proba_median | experiments/e3_pareto.py |  |
| 0,8844 | results_quick/summary.json | E3 › cv_f1_range › 0 | experiments/e3_pareto.py |  |
| 0,8895 | results_quick/summary.json | E3 › cv_f1_range › 1 | experiments/e3_pareto.py |  |
| Tabela 7 (todas as células) | results_quick/e3/summary.csv | config, selected, pareto_fast, cv_f1_mean, decision_proba_p95_ms, decision_fast_p95_ms, total_nodes | experiments/e3_pareto.py | formatação pt-BR |
| 0,867 | results_quick/summary.json | E1 › h1_f1_at_05 | experiments/e1_offline.py |  |
| 0,710 | results_quick/summary.json | E1 › h1_f1_at_tau | experiments/e1_offline.py |  |
| 0,484 | results_quick/summary.json | E1 › per_class_rf_05 › malware › recall | experiments/e1_offline.py |  |
| 1,59 | results_quick/summary.json | E4 › proxy_table › rf_fast › p95 | experiments/e4_components.py |  |
| 1,16 | results_quick/summary.json | E4 › proxy_table › passthrough › p95 | experiments/e4_components.py |  |
| 0,67 | results_quick/summary.json | E3 › selected_decision_fast_p95_ms | experiments/e3_pareto.py |  |
| 9,45 | results_quick/summary.json | E4 › proxy_table › rf_proba › p95 | experiments/e4_components.py |  |
| 0,050% | results_quick/summary.json | E1 › metrics › rf|random@tau › tfp | experiments/e1_offline.py | ×100 |
| 0,014 | results_quick/summary.json | (derivado) | experiments/make_report.py | 1 − (1 − TFP)^28, TFP = E1 › metrics › rf|random@tau › tfp |
| 0,83 | results_quick/summary.json | (derivado) | experiments/make_report.py | 1 − (1 − TFP)^28, TFP = E1 › metrics › rf|random@0.5 › tfp |
| 0,843 | results_quick/summary.json | E2 › h4_drops › temporal › recall_random_0.5 | experiments/e2_generalization.py |  |
| 0,789 | results_quick/summary.json | E2 › h4_drops › temporal › recall_0.5 | experiments/e2_generalization.py |  |
| 0,641 | results_quick/summary.json | E2 › h4_drops › dga_retidas › recall_0.5 | experiments/e2_generalization.py |  |
| 33.426 | results_quick/dataset_meta.json | n_total | src/proxyrf/data/build_dataset.py |  |
| 4 | results_quick/summary.json | E3 › n_configs | experiments/e3_pareto.py |  |
| 2.130 | results_quick/dataset_meta.json | counts_by_class › malware | src/proxyrf/data/build_dataset.py |  |
| 0,934 | results_quick/summary.json | E1 › metrics › rf|random@0.5 › auc | experiments/e1_offline.py |  |
| 0,867 | results_quick/summary.json | E1 › metrics › rf|random@0.5 › f1 | experiments/e1_offline.py |  |
| 15,1 | results_quick/summary.json | E4 › speedup_fast_vs_proba | experiments/e4_components.py |  |
| 0,934; 0,87; 15 | results_quick/summary.json | E1 › metrics › rf|random@0.5 › auc; … › f1; E4 › speedup_fast_vs_proba | experiments/e1_offline.py; experiments/e4_components.py | arredondamento |

## Constantes do protocolo, da Unidade II e da literatura

Números do texto que não são resultados desta execução:

| Valor no texto | Origem |
|---|---|
| τ = 0,5; B = 10 ms; n = 28; F1 ≥ 0,95; 0,01 bloqueio por página | Artigo (PROPOSTA2.docx), Seções 3.4–3.5 e H1–H3; `config/experiment.yaml` › policy |
| IC de 95%; 10 mil reamostragens | `config/experiment.yaml` › stats |
| faixas 1–10 mil, 10 mil–100 mil, 100 mil–1 milhão; top 100 mil do Tranco | `config/experiment.yaml` › dataset; `src/proxyrf/data/build_dataset.py` |
| quantil de 70%; 11 famílias; necurs, qakbot, suppobox | `src/proxyrf/data/build_dataset.py`; `src/proxyrf/data/dga.py`; `config/experiment.yaml` |
| subcadeias de 4 a 12 letras; dez domínios | `config/experiment.yaml` › features |
| n_estimators 25/100 (grade reduzida) e 200/300 (grade completa); profundidade 20 | `config/experiment.yaml` › quick.model.grid e model.grid |
| 1.500 requisições; 10% de domínios distintos | `experiments/e4_components.py` (réplica da configuração da Unidade II) |
| 14 µs; números da Unidade II na Tabela 4 | Artigo, Seção 3.6 (Unidade II); constantes `UNIT2` em `experiments/e4_components.py` |
| 0,1% de TFP (região de interesse) | Leitura da Figura 3 (eixo logarítmico); referência qualitativa |
| 0,97 (Mamun et al. 2016); 97,98% (Sahingoz et al. 2019); 0,99 e 2,5 ms (Schüppen et al. 2018); 92% (Joshi et al. 2019) | Literatura, conforme a Tabela de trabalhos relacionados do artigo |
| 0.934; 0.87; 16 (Abstract) | Mesmos valores do Resumo, com ponto decimal (ver linha "Abstract/Resumo" acima) |
| divisão em 65%, 15% e 20% (treino, validação, teste) | `config/experiment.yaml` › dataset.val_frac = 0,15 e test_frac = 0,20 |
| ΔL mediana "0,00" (cache) na Tabela 2 do PROPOSTA2.docx | `results_quick/e4/summary.csv` › mode=rf_fast_cache › delta_median = −0,00475, arredondado a duas casas |
| Python 3.12.10; scikit-learn 1.9.1; mitmproxy 12.3.1 | `results_quick/env.json` › python, libraries |
