# Diário de execução — Unidade III

Registro cronológico de decisões, problemas e desvios em relação ao plano do artigo (PROPOSTA2.docx).
Datas em UTC-3 (horário local da máquina), salvo indicação.

## 2026-12-01 — Fase 0 (ambiente)

- Máquina: Windows 11 Pro (10.0.26300), AMD Ryzen 5 5600X (6 núcleos / 12 *threads*), 16 GB, desktop
  (sem bateria; plano de energia "Desempenho Máximo"). Detalhes em `results/env.json`.
- Python 3.12.10 em `.venv`; dependências fixadas em `requirements.txt` (scikit-learn 1.9.1, numpy 2.5.5,
  pandas 3.1.2, mitmproxy 12.3.1, playwright 1.65.3 com Chromium). `pandoc` não está instalado: a cópia
  `.docx` da documentação é gerada com `python-docx`.
- Pacote instalado em modo editável (`pip install -e .`, `pyproject.toml`), para que `proxyrf` seja
  importável pelos scripts, pelos testes e pelo *addon* do mitmproxy.

## 2026-12-01 — Fase 1 (dados)

- **Tranco**: lista `JZYLY` (top 1M), baixada pelo ID retornado em `https://tranco-list.eu/top-1m-id`.
- **Majestic Million**: baixado do endereço indicado. Usado apenas para domínios ausentes do Tranco.
- **OpenPhish**: `https://openphish.com/feed.txt` redireciona para o repositório público no GitHub
  (`openphish/public_feed`); 300 URLs, sem histórico (data = data do download).
- **URLhaus — DESVIO.** Desde 21/10/2026 as exportações do URLhaus exigem *Auth-Key* (`/downloads/csv/`
  retorna HTTP 410). Por decisão dos autores, usou-se o espelho sem chave `malware-filter/urlhaus-filter`
  (`urlhaus-filter-domains.txt`, derivado da API do URLhaus, atualizado a cada 12 h). Consequências:
  (i) não há data de inclusão, então a classe malware/C2 não participa do cenário temporal;
  (ii) das 19.354 entradas, 17.040 são IPs literais. IPs literais foram **excluídos do treino** (os
  benignos não contêm IPs, e a característica "IP literal" separaria as classes de forma trivial e
  enganosa), mas continuam na trava de segurança. Restaram cerca de 2,1 mil hosts de malware/C2.
  O `download.py` aceita a variável `URLHAUS_AUTH_KEY` para usar a exportação oficial em uma nova execução.
- **PhishTank**: o *dump* `online-valid.csv` funciona sem chave, mas retornou HTTP 429 (limite de taxa),
  provavelmente porque a sondagem inicial (HEAD) consumiu a cota. Nova tentativa automática a cada 30 min.
- **DGA**: DGArchive exige pedido de acesso; usaram-se reimplementações públicas do repositório
  `baderj/domain_generation_algorithms` (código lido como texto e **portado** para `src/proxyrf/data/dga.py`,
  sem executar o código baixado no *pipeline*). 11 famílias: banjori, corebot, simda, tinba, dircrypt,
  ramdo, symmi, chinad, necurs, qakbot e suppobox. Validação: banjori, simda e tinba reproduzem 100% dos
  `example_domains.txt`; chinad, necurs, symmi, corebot e qakbot geram listas idênticas às dos scripts
  originais para a data 2016-03-14 (comparação feita uma vez, fora do *pipeline*). banjori entra em ciclo e
  produz só 2.670 nomes distintos a partir de 6 sementes.
- **Famílias retidas** (cenário 3): necurs, qakbot (aleatórias) e suppobox (DGA de **dicionário**, o caso
  mais difícil para características léxicas, ligado à ameaça de evasão da Seção 3.7).
- **eTLD+1**: `tldextract` com a lista de sufixos embutida (`suffix_list_urls=()`, sem rede) e **sufixos
  privados incluídos** (ex.: `ddns.net`, `github.io`, `pages.dev`), porque cada subdomínio desses sufixos
  pertence a um titular diferente; sem isso, todos os domínios corebot e symmi (`*.ddns.net`) formariam um
  único grupo.
- **Interseções**: (a) host presente nas duas classes é removido de ambas; (b) host malicioso cujo eTLD+1
  está no top 100 mil do Tranco (plataforma legítima abusada, ex.: hospedagem compartilhada) é removido da
  classe maliciosa, pois bloquear o domínio quebraria o serviço legítimo e o rótulo por domínio seria ruído;
  (c) eTLD+1 benigno que aparece entre os maliciosos é removido dos benignos. As contagens ficam em
  `results/dataset_meta.json`.
- **URL completa**: as fontes benignas só fornecem domínios. Treinar com características de URL criaria um
  atalho (maliciosos com caminho, benignos sem). O modelo principal usa **apenas características de domínio**
  (disponíveis no HTTPS sem interceptação); as características de URL estão implementadas e testadas no
  extrator, mas ficam fora do modelo avaliado.
- **PhishTank (atualização, 01/12 23h23)**: a nova tentativa automática funcionou (sem chave). Arquivo com
  42.156 URLs verificadas e *online*, datas de submissão de 2013 a 2026 — a divisão temporal passa a usar
  `submission_time` do PhishTank (data de corte = quantil de 70% das datas dos hosts de phishing).

## 2026-12-01 — Fase 2 (características)

- 18 características de domínio (Tabela 1) + 6 de URL (opcionais, fora do modelo avaliado; ver acima).
  Comprimento (domínio, maior rótulo, TLD, rótulo registrável), estrutura (rótulos, hífens, dígitos, razão
  de dígitos, IP literal), estatística (entropia, razão de caracteres únicos, razão de vogais, maior
  sequência de consoantes), linguística (escores médios de log-probabilidade de bigramas e trigramas com
  suavização de Laplace e fração de letras cobertas pelo léxico) e termos de abuso (lista fixa de termos e
  marcas, prefixo `xn--`).
- **Dicionário — decisão**: não há dicionário de palavras disponível sem rede e com licença clara. O "dicionário"
  passou a ser um **léxico aprendido só com os benignos do treino**: subcadeias de 4 a 12 letras presentes
  em pelo menos 10 domínios benignos distintos (≈ 14 mil entradas no modo completo). Uma primeira versão,
  com rótulos inteiros como palavras, separava mal as classes (3,7 mil entradas, quase todas nomes de
  marca). A cobertura é calculada por programação dinâmica (cobertura máxima do nome por palavras do léxico).
- Custo medido: ≈ 30 a 65 µs por domínio (maior que os 14 µs da Unidade II, que tinha 12 características
  e nenhum cálculo de dicionário); continua duas ordens de grandeza abaixo de B.

## 2026-12-01 — Fases 3 e 4 (modelo e inferência rápida)

- Validação cruzada `StratifiedGroupKFold` (grupos = eTLD+1) no treino; grade 5 × 3 × 2 = 30 configurações;
  `class_weight="balanced"`. **Desvio de custo**: a validação cruzada usa uma subamostra estratificada do
  treino (`cv_max_samples`, 60 mil no modo completo); o modelo de cada configuração usado para medir a
  latência é treinado no treino inteiro.
- A latência de decisão por configuração é medida por amostra (extração + `predict_proba` com `n_jobs=1`
  e extração + percurso direto, intercalados) em domínios da validação, com 50 amostras de aquecimento.
- Critério de seleção: maior F1 da validação cruzada com p95 da decisão (percurso direto) ≤ B.
- **τ**: calibrado na validação como o menor limiar com TFP ≤ alvo, em que o alvo é o limite do artigo
  1 − 0,99^(1/28) ≈ 0,0359% (n = 28). Regra: bloqueia se p ≥ τ. Também são reportadas as métricas com τ = 0,5.
- Baselines: regressão logística (padronização + `class_weight`), árvore única (profundidade escolhida na
  validação entre {10, 20, None}) e lista estática (hosts e eTLD+1 maliciosos de treino + validação; casa
  o host ou o seu eTLD+1).
- Percurso direto (`fastforest.py`): nós de todas as árvores concatenados em listas Python; a amostra é
  convertida para float32 antes da comparação, como no scikit-learn. Teste de equivalência: diferença
  máxima < 1e-9 em 10 mil amostras (mais o conjunto inteiro) e em valores exatamente sobre os limiares.

## 2026-12-01 — Fases 5 a 7 (proxies e testes)

- Proxy asyncio: um pedido por conexão TCP (o proxy força `Connection: close` no HTTP); no CONNECT a
  decisão ocorre antes de abrir o túnel; o SNI é lido do primeiro registro do cliente e comparado ao nome do
  CONNECT. Comandos de controle via host `proxyrf.control` (fora do caminho medido).
- **Temporizador do Windows**: o laço de eventos no Windows tem granularidade de ≈ 15,6 ms nos tempos-limite,
  o que tornaria B = 10 ms inaplicável. Os dois proxies chamam `timeBeginPeriod(1)` (winmm) na inicialização.
- Política com orçamento: `run_in_executor` (uma *thread*) + `asyncio.wait_for(shield(fut), B)`; requisições
  simultâneas ao mesmo domínio inédito compartilham a mesma inferência. Variante `rf_budget_inline`: sem
  *executor*, só registra se B foi excedido (não consegue interromper).
- Addon do mitmproxy 12.3.1: ganchos `http_connect`, `requestheaders`, `tls_clienthello`
  (`ignore_connection=True` no modo padrão) e `server_connect` (ponto único das conexões de saída, com o
  mesmo resolvedor de laboratório e a mesma trava). Executado com `connection_strategy=lazy`.
- Trava de segurança: o conjunto `malicious_guard.txt` contém **todos** os hosts e IPs de todas as fontes
  maliciosas (inclusive os IPs e os hosts removidos do treino). O casamento considera o host e todos os
  domínios pais. No modo 'internet' (E6) os IPs resolvidos também são verificados.
- Testes: 43 casos (pytest), incluindo fumaça do `mitmdump` real com o addon.
- Bug corrigido durante a validação do E6: o caminho do arquivo de telemetria tinha espaços
  ("seguranca de redes") e quebrava a linha de requisição de controle; agora é codificado (`flush_path`).
  Um arquivo de telemetria gravado por engano em `D:\seguranca` foi apagado.

## 2026-12-01 — Execução e encerramento (modo rápido)

- Os dados do modo rápido foram reconstruídos **com o PhishTank** (33.426 hosts: 19.958 benignos, 6.000 de
  phishing, 2.130 de malware/C2 e 5.338 de DGA; corte temporal em 18/06/2026). As contagens anteriores, sem
  PhishTank, foram descartadas.
- `run_all.py --quick --skip-download` executou sem erro: env, dga, dataset, model, tests (43 aprovados), e1,
  e2, e3 e e4 (tempos em `results_quick/run_log.json`).
- **DESVIO — encerramento antecipado por decisão dos autores** (01/12/2026, ≈ 23h35 no horário local, durante o E6): os
  testes feitos até então foram considerados suficientes, e a documentação cobre apenas o que foi executado. Consequências:
  (i) o E6 foi interrompido após 4 das 20 páginas; os dados parciais estão em `results_quick/e6_interrompido/`
  e **não foram analisados**; (ii) E5, E7, E8 e E9 não foram executados (o código está pronto e foi parcialmente
  validado: E6 completo numa execução anterior de verificação, sem violações da trava); (iii) o modo completo
  (`--full`) não foi executado; (iv) H2 e H3 ficam sem teste direto — o texto apresenta a evidência parcial do E3/E4
  para H2 e apenas uma estimativa offline para H3, identificada como tal.
- A documentação (`docs/`) foi gerada a partir de `results_quick/` por `experiments/make_report.py`, que registra
  no `results_quick/summary.json` o status "não executado"/"interrompido" de E5 a E9 com o motivo.
- Resultados negativos reportados: H1 não confirmada (F1 0,867 com τ = 0,5; 0,710 com τ calibrado); a árvore
  única não atinge a TFP-alvo em nenhum limiar; a lista estática não bloqueia nada no teste por eTLD+1; suppobox
  (DGA de dicionário) praticamente não é detectado.
- `run_all.py`: o relatório do pytest passou a usar `-v` (lista cada teste em `tests_report.txt`).

## 2026-12-01 — Incorporação dos resultados ao PROPOSTA2.docx

- Os resultados (modo rápido, E1 a E4) foram incorporados diretamente ao `PROPOSTA2.docx`, com comparação aos
  trabalhos da Seção 2.
- Alterações: Abstract e Resumo; contribuições e organização (Seção 1); Seções 3.1 (tempo verbal), 3.2 a 3.5
  (dados e protocolo no passado, configuração reduzida, o que não foi executado), 3.6 (Unidade II × Unidade III na
  Tabela 2), 3.7 (ameaças, sem o plano da Unidade III); novas Seções 4 (Resultados, Tabelas 3 a 6, Figuras 2 e 3) e 5
  (Discussão de H1 a H4, Tabela 7 de comparação com Mamun, Sahingoz, Joshi, Schüppen/FANCI e Peck); Seção 6
  (Conclusão); referências novas (Bader, malware-filter, OpenPhish, PhishTank).
- Tabelas e figuras novas numeradas na ordem de aparição (a tabela de composição dos dados fica na Seção 4 para não
  renumerar a Tabela 1).
- A Figura 3 (`fig_e2_scenarios`) foi redesenhada a partir de `results_quick/e2/summary.csv` (rótulos sobrepostos);
  `e2_generalization.py --fig-only` refaz a figura sem reavaliar o conjunto de teste.
