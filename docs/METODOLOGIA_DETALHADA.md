# Metodologia detalhada

Gerado por `experiments/make_report.py` a partir de `config/experiment.yaml` (modo `quick`), `results_quick/env.json`, `results_quick/dataset_meta.json`, `results_quick/model_selection.json` e `data/raw/manifest.json`.

## Escopo executado

Executados (modo rápido): ambiente, dados, modelo, testes automatizados e experimentos E1 a E4. Não executados por decisão dos autores: E5: não executado: execução encerrada por decisão dos autores após o E4 (01/12/2026); depende do trace do E6; E6: interrompido por decisão dos autores após 4 de 20 páginas (dados parciais em e6_interrompido/, não analisados); E7: não executado: depende do E5; E8: não executado: execução encerrada por decisão dos autores após o E4; E9: não executado: execução encerrada por decisão dos autores após o E4.

## Ambiente

- Sistema: Windows-11-10.0.26300-SP0; CPU: AMD Ryzen 5 5600X 6-Core Processor (6 núcleos físicos, 12 lógicos); memória: 15.93 GB; alimentação: desktop, sem bateria; plano de energia: GUID do Esquema de Energia: 74501d71-cd5f-4ece-817e-ae2428d6e700  (Desempenho Máximo).
- Python 3.12.10; bibliotecas: scikit-learn 1.9.1, numpy 2.5.5, pandas 3.1.2, scipy 1.18.1, joblib 1.6.0, tldextract 5.4.0, PyYAML 6.0.4, psutil 7.2.2, matplotlib 3.11.2, mitmproxy 12.3.1, playwright 1.65.3, pytest 9.2.0, python-docx 1.2.0, requests 2.34.2.
- Carga na coleta do ambiente: CPU 11.9%, memória 84.8%. Carga antes do E4: campo `E4 › machine_load_before` de `results_quick/summary.json`.
- Tempos medidos com `time.perf_counter_ns()`; temporizador do Windows ajustado para 1 ms (`timeBeginPeriod`) nos proxies.

## Dados

- **tranco**: `https://tranco-list.eu/download/JZYLY/1000000` — baixado em 2026-12-02T01:38:56.058547+00:00 (UTC), 22690241 bytes, SHA-256 `44955d9238d32efe256b7f861233aa68981d6db249304063b768cbfc9b447155`, lista Tranco `JZYLY`. Termos: Tranco: uso acadêmico livre; citar Le Pochat et al. (2019) e o ID da lista.
- **majestic**: `https://downloads.majestic.com/majestic_million.csv` — baixado em 2026-12-02T01:39:00.196209+00:00 (UTC), 80247898 bytes, SHA-256 `f0827c2df6d105b674a95237a15f53571168bb33aa987364cbe3d2a80a737f8f`. Termos: Majestic Million: licença CC BY 3.0 (atribuição à Majestic).
- **phishtank**: `https://data.phishtank.com/data/online-valid.csv` — baixado em 2026-12-02T02:23:05.505398+00:00 (UTC), 8122917 bytes, SHA-256 `a16928de4b31e628d5678da329baaeb6834cbee0111f996ef101d83d7d59f8f8`. Termos: PhishTank: dados livres para uso não comercial; download sem chave sujeito a limite de taxa.
- **openphish**: `https://openphish.com/feed.txt` — baixado em 2026-12-02T01:39:02.163250+00:00 (UTC), 15531 bytes, SHA-256 `d0527a148e0ccabd6dd16ef2c9a41adf9db55aaf3cf158ac1728791e8b09fb61`. Termos: OpenPhish feed comunitário: uso não comercial; sem histórico.
- **urlhaus_mirror**: `https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt` — baixado em 2026-12-02T01:39:03.175737+00:00 (UTC), 292476 bytes, SHA-256 `7332050f41758cdb4805d7ec48f2261566d68a021b66e7eaeeef08e1a27800a6`. Termos: malware-filter/urlhaus-filter (derivado do URLhaus, abuse.ch, CC0); espelho sem datas.
- **dga_repo**: `https://codeload.github.com/baderj/domain_generation_algorithms/zip/refs/heads/master` — baixado em 2026-12-02T01:39:04.449609+00:00 (UTC), 6647767 bytes, SHA-256 `423986135431c1bc8934c1ed0732459fb5be5324f728268866965b8e3a29d3b7`. Termos: baderj/domain_generation_algorithms (GitHub); código lido apenas como referência, não executado.
- **URLhaus oficial**: indisponível sem *Auth-Key* desde 21/10/2026 (HTTP 410); substituído pelo espelho.

- Tamanhos (modo `quick`): {"rank_bands": [[1, 10000], [10001, 100000], [100001, 1000000]], "val_frac": 0.15, "test_frac": 0.2, "dga_heldout_families": ["necurs", "qakbot", "suppobox"], "benign_top": 8000, "benign_mid": 4000, "benign_tail": 4000, "benign_majestic": 4000, "malicious_cap_per_class": 6000, "dga_per_family": 500}.
- Contagens finais por classe: {'benign': 19958, 'phishing': 6000, 'dga': 5338, 'malware': 2130}; por fonte: {'tranco': 15959, 'phishtank': 5879, 'dga_reimpl': 5338, 'majestic': 3999, 'urlhaus_mirror': 2130, 'openphish': 121}.
- Descartes: {"malicious_unparseable": 2, "malicious_ip_literal": {"phishtank": 60, "urlhaus_mirror": 17040}, "malicious_host_in_two_malicious_classes": 3, "host_in_both_classes": 42, "malicious_on_popular_platform": {"openphish": 15, "phishtank": 2855, "urlhaus_mirror": 181}, "benign_etld1_in_malicious": 0}.
- Normalização: minúsculas; remoção de esquema, caminho, credenciais, porta e ponto final; IDN em punycode; deduplicação por host, mantendo a data mais antiga.
- Rotulagem: benigno = Tranco ou Majestic (ausentes do Tranco); phishing = PhishTank ou OpenPhish; malware/C2 = espelho do URLhaus (sem IPs literais); DGA = reimplementações (11 famílias). Interseções: host nas duas classes é removido das duas; host malicioso cujo eTLD+1 está no top 100 mil do Tranco é removido da classe maliciosa; eTLD+1 benigno que aparece entre os maliciosos é removido dos benignos.
- Divisões: aleatória estratificada por classe com o eTLD+1 como unidade (validação 0.15, teste 0.2, `tldextract` com a lista embutida e sufixos privados); famílias retidas ['necurs', 'qakbot', 'suppobox']; temporal com corte em 2026-06-18T20:10:20.200000+00:00 (phishtank.submission_time, quantil 0,70): treino temporal = treino + validação aleatórios sem phishing posterior ao corte; teste temporal = benignos do teste + phishing posterior ao corte.

## Características e modelo

- 18 características de domínio (Tabela 1); n-gramas e léxico ajustados só com os benignos do treino.
- Grade executada: n_estimators [25, 100], max_depth [20, None], max_features ['sqrt']; `StratifiedGroupKFold` com 3 partições sobre até 20000 amostras do treino; `class_weight=balanced`; semente 20261201. Latência por configuração em 300 domínios da validação, após 50 de aquecimento.
- Configuração escolhida: n100_dNone_sqrt ({'n_estimators': 100, 'max_depth': None, 'max_features': 'sqrt'}); τ calibrado na validação como o menor limiar com TFP ≤ 0.000359 (n = 28); regra: bloqueia se p ≥ τ.
- Baselines: regressão logística (padronização + pesos de classe), árvore única (profundidade escolhida na validação entre 10, 20 e ilimitada) e lista estática (hosts e eTLD+1 maliciosos de treino + validação).

## Experimentos executados

- E1: teste da divisão aleatória, uma única vez; métricas globais e por classe com τ calibrado e com 0,5; bootstrap com 10 mil reamostragens; erros por faixa de ranking; importância MDI e por permutação (na validação).
- E2: mesmos procedimentos nos cenários temporal e de famílias retidas; lista estática como baseline.
- E3: tabela e fronteira de Pareto da grade (F1 da validação cruzada × p95 da decisão).
- E4: componentes em processo (1.500 domínios da validação, 100 de aquecimento) e proxy asyncio em processo separado com 1.500 requisições HTTP sequenciais (10% de domínios distintos, τ = 2 para encaminhar tudo), 2 execuções por modo, 100 requisições de aquecimento descartadas, servidores de origem e sinkhole locais em outro processo.

## O que foi e o que não foi medido

- E1/E2 medem a classificação de nomes de host, não de URLs completas.
- E3/E4 medem custo computacional em loopback numa única máquina; não incluem rede de longa distância, DNS nem a concorrência de um navegador.
- Não houve medição de n por página, de bloqueios indevidos por página, de ΔL com tráfego reproduzido, de detecção em linha nem de vazão (E5 a E9 não executados).
