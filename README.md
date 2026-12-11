# proxyrf — Proxy de inspeção com Random Forest (IMD0703, Unidade III)

Protótipo e avaliação experimental do artigo *"Proxy de Inspeção de Tráfego em Tempo Real com Classificação
Baseada em Random Forest para Bloqueio de Domínios Maliciosos"*: um proxy local (asyncio e addon do
mitmproxy) que classifica o domínio de cada requisição com uma Random Forest sob orçamento de latência
B = 10 ms, com cache LRU, inferência por percurso direto das árvores e contingência *fail-open*/*fail-closed*.

## Estado desta versão

Executados (modo rápido, `results_quick/`, `figures_quick/`): dados, modelo, 43 testes e experimentos E1 a E4.
Por decisão dos autores, a execução foi encerrada durante o E6; E5 a E9 e o modo completo estão implementados,
mas não foram executados. A documentação para o artigo está em `docs/` (gerada por
`experiments/make_report.py` a partir de `results_quick/`; ver `docs/DIARIO.md`).

## Instalação (Windows, PowerShell ou Git Bash)

```
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m pip install -e .
.venv\Scripts\python -m playwright install chromium
```

## Execução

```
.venv\Scripts\python run_all.py --quick    # teste rápido (~10-20 min) -> results_quick/, figures_quick/
.venv\Scripts\python run_all.py --full     # experimento completo      -> results/, figures/, docs/
.venv\Scripts\python -m pytest             # testes automatizados
```

`run_all.py` aceita `--from <etapa>` para retomar, `--only <etapa>` e `--skip-download` (reusa os dados
brutos já baixados e versionados em `data/raw/manifest.json`). Etapas: `env, download, dga, dataset, model,
tests, e1, e2, e3, e4, e6, e5, e7, e8, e9, report`. Toda a configuração está em `config/experiment.yaml`.

Para regenerar a documentação: `$env:PROXYRF_MODE="quick"; cd experiments; ..\.venv\Scripts\python make_report.py`.

O passo a passo completo para reproduzir do zero está em `docs/REPRODUCAO.md`.

## Segurança

Domínios maliciosos são tratados apenas como texto. No laboratório, o resolvedor (`lab_resolver.py`) envia
todo nome presente em qualquer fonte maliciosa (e seus subdomínios, e IPs maliciosos) para um *sinkhole*
local, mesmo quando o classificador decide "permitir"; uma trava (`SafetyGuard`) recusa qualquer conexão de
saída para destino malicioso e tem teste automatizado (`tests/test_safety_guard.py`). O navegador
automatizado só visita domínios benignos. O TLS não é interceptado no modo padrão.

## Estrutura

| Caminho | Conteúdo |
|---|---|
| `src/proxyrf/data/` | download versionado (SHA-256), geração de DGA, montagem e divisões do conjunto |
| `src/proxyrf/features.py` | extrator da Tabela 1 |
| `src/proxyrf/model.py`, `fastforest.py` | treino, Pareto, τ, baselines; percurso direto das árvores |
| `src/proxyrf/policy.py`, `cache.py` | política (τ, B, contingência) e cache LRU |
| `src/proxyrf/proxy_asyncio.py`, `mitm_addon.py` | as duas implementações de interceptação |
| `src/proxyrf/lab_resolver.py`, `sinkhole.py` | resolvedor de laboratório, trava de segurança, sinkhole/origem |
| `experiments/e1_…e9_*.py` | experimentos; `make_report.py` gera a documentação a partir de `results/` |
| `results/`, `figures/` | resultados (CSV/JSON) e figuras (PNG 300 dpi) do modo completo |
| `docs/` | textos para o artigo, rastreabilidade, metodologia, reprodução, diário e referências |

## Fontes de dados

Tranco, Majestic Million, PhishTank, OpenPhish, espelho do URLhaus (malware-filter) e reimplementações
públicas de DGA (baderj/domain_generation_algorithms). O URLhaus oficial passou a exigir *Auth-Key* em
outubro de 2026; defina `URLHAUS_AUTH_KEY` para usá-lo (ver `docs/DIARIO.md`).
