# Inserções para o artigo (Unidade III)

*Gerado automaticamente por `experiments/make_report.py` em 01/12/2026 23:52 a partir de `results_quick/` (configuração reduzida, modo `quick`). Cada número do texto está mapeado em `RASTREABILIDADE.md`. A numeração continua a do artigo (Tabelas 1 e 2, Figura 1). Por decisão dos autores, a execução foi encerrada após o experimento E4; os experimentos E5 a E9 (latência em linha com replay, navegação real, detecção em linha, vazão e sensibilidade) estão implementados no repositório, mas não foram executados, e este texto não apresenta resultados para eles.*

## 3. Proposta — trechos atualizados

### 3.2. Dados (substituir o parágrafo atual)

A classe benigna foi formada por domínios do Tranco (lista JZYLY) [Le Pochat et al. 2019], amostrados em três faixas de posição do ranking (1 a 10 mil, 10 mil a 100 mil e 100 mil a 1 milhão), e por domínios do Majestic Million [Majestic 2025] ausentes do Tranco, de modo que nomes pouco populares também estejam representados. A classe maliciosa reuniu domínios de phishing do PhishTank e do OpenPhish, domínios de distribuição de malware e de comando e controle derivados do URLhaus [abuse.ch 2025] e domínios gerados por DGA. Como o URLhaus passou a exigir uma chave de autenticação para exportar seus dados em outubro de 2026, usou-se um espelho público derivado da sua interface de programação, que não informa a data de inclusão; dos 17.040 endereços desse espelho que eram IPs literais, nenhum foi usado no treino, pois a classe benigna não contém IPs e a característica de IP literal separaria as classes de forma trivial. Os domínios DGA foram gerados com reimplementações públicas de onze famílias [Plohmann et al. 2016], conferidas contra as listas de exemplo do repositório de origem. Os nomes foram normalizados (minúsculas, sem porta e sem ponto final) e deduplicados por host. Foram removidos 42 hosts presentes nas duas classes e 2.855 hosts de phishing do PhishTank hospedados em plataformas legítimas populares (eTLD+1 entre os 100 mil primeiros do Tranco), pois bloqueá-los pelo nome do domínio interromperia o serviço legítimo.

Por limitação de tempo, a avaliação usou a configuração reduzida do protocolo: até 6.000 hosts por classe maliciosa, 500 domínios por família de DGA e cerca de 20 mil benignos. O conjunto final tem 33.426 nomes de host: 19.958 benignos, 6.000 de phishing, 2.130 de malware/C2 e 5.338 de DGA, na razão de 1,48 benignos por malicioso, tratada com pesos de classe. A divisão aleatória foi estratificada por classe e feita por eTLD+1 (sufixos privados, como ddns.net, contam como sufixo, porque cada subdomínio pertence a um titular diferente). As famílias necurs, qakbot e suppobox, esta um DGA de dicionário, foram retidas inteiras para o teste. A divisão temporal usou como data de corte 18/06/2026, o quantil de 70% das datas de submissão do phishing do PhishTank; o teste temporal contém os benignos do teste e apenas o phishing submetido depois do corte. A Tabela 3 resume a composição.

**Tabela 3.** Composição do conjunto de dados por classe e divisão aleatória (nomes de host)

| Classe | Treino | Validação | Teste | Famílias de DGA retidas (teste) |
|---|---|---|---|---|
| Benigno | 12.973 | 2.994 | 3.991 | 0 |
| Phishing | 3.800 | 948 | 1.252 | 0 |
| Malware/C2 | 1.425 | 304 | 401 | 0 |
| DGA | 2.494 | 576 | 768 | 1.500 |

### 3.3. Características (acrescentar ao final)

O extrator implementado calcula 18 características de domínio, nos grupos da Tabela 1. O escore linguístico é a média do logaritmo da probabilidade de bigramas e de trigramas estimada nos benignos do treino, e a fração de palavras de dicionário é a fração de letras do nome coberta por um léxico aprendido apenas no treino (subcadeias de 4 a 12 letras presentes em pelo menos dez domínios benignos distintos). As características de URL foram implementadas, mas ficaram fora do modelo avaliado, porque as fontes benignas fornecem apenas domínios e o modelo aprenderia o atalho "ter caminho" em vez de um padrão de abuso. Assim, o modelo avaliado usa somente informação disponível no HTTPS sem interceptação.

### 3.4. Configuração escolhida (acrescentar ao final)

Na configuração reduzida, a grade teve 4 configurações (n_estimators de 25 e 100, profundidade máxima de 20 ou ilimitada e max_features igual à raiz do número de atributos), avaliadas por validação cruzada com 3 partições agrupadas por eTLD+1. A configuração escolhida, de maior F1 entre as que respeitam B no p95 da decisão com percurso direto, foi n100_dNone_sqrt, com 100 árvores e profundidade ilimitada (F1 de 0,8895 na validação cruzada). O limiar τ foi calibrado na validação como o menor valor com TFP ≤ 0,036%, o limite da Seção 3.5 para n = 28, resultando em τ = 0,99.

### 3.6. Resultado de viabilidade (substituir a Seção 3.6)

O microbenchmark da Unidade II foi repetido com o modelo e os domínios reais (experimento E4), na mesma configuração: 1.500 requisições sequenciais por execução sobre a interface de loopback, 2 execuções por modo, todas as requisições encaminhadas e um proxy asyncio em processo separado, em uma máquina com AMD Ryzen 5 5600X 6-Core Processor, Python 3.12.10 e scikit-learn 1.9.1. A Tabela 4 e a Figura 2 comparam as duas medições. A extração das 18 características custou 59,5 µs por domínio na mediana (p95 de 117,2 µs), mais que os 14 µs da Unidade II por causa do léxico e dos n-gramas, mas ainda desprezível. A chamada predict_proba com 100 árvores levou 5,37 ms na mediana, contra 0,357 ms do percurso direto, uma redução de 15,1 vezes, e a consulta a uma decisão já presente na cache custou 2,2 µs. No proxy, a sobrecarga mediana em relação ao proxy sem classificação foi de 5,94 ms com predict_proba e de 0,36 ms com o percurso direto, e o p95 da latência por requisição foi de 9,45 ms e 1,59 ms, respectivamente, diante de 1,16 ms do proxy sem classificação. Com a cache e 10% de domínios distintos, a latência mediana ficou igual à do proxy sem classificação, e, diferentemente da Unidade II, o p95 também ficou próximo dela (1,31 ms), porque o percurso direto tornou barata a própria ausência na cache. O resultado da Unidade II se mantém com dados reais: o caminho de inferência, e não a extração, determina o custo, e o percurso direto o reduz a uma fração de milissegundo. Essas medições isolam o custo computacional em loopback; a latência fim a fim com tráfego reproduzido e a navegação real (E5 e E6) não foram executadas.

**Tabela 4.** Latência por requisição no microbenchmark: Unidade II (modelo sintético) e Unidade III (modelo e domínios reais), em ms

| Configuração | Unid. II mediana | Unid. II p95 | Unid. III mediana | Unid. III p95 | Unid. III p99 |
|---|---|---|---|---|---|
| Acesso direto, sem proxy | 0,31 | 0,43 | 0,46 | 0,55 | 0,63 |
| Proxy sem classificação | 0,93 | 1,17 | 0,95 | 1,16 | 1,36 |
| Proxy + RF (predict_proba) | 5,87 | 8,61 | 6,88 | 9,45 | 10,66 |
| Proxy + RF (percurso direto) | 1,56 | 2,64 | 1,30 | 1,59 | 1,78 |
| Proxy + RF + cache LRU (10% distintos) | 1,10 | 6,22 | 0,94 | 1,31 | 1,69 |

![Latência mediana por requisição no microbenchmark, Unidade II (sintético) e Unidade III (modelo e domínios reais)](../figures_quick/fig_e4_unit2_vs_unit3.png)

**Figura 2.** Latência mediana por requisição no microbenchmark, Unidade II (sintético) e Unidade III (modelo e domínios reais)

## 4. Resultados

Esta seção apresenta os resultados dos experimentos E1 a E4, executados na configuração reduzida descrita na Seção 3.2, em uma única máquina (AMD Ryzen 5 5600X 6-Core Processor, 12 processadores lógicos, 15,9 GB de memória, Windows 11). Os intervalos de confiança (IC) de 95% foram obtidos por bootstrap percentil com 10 mil reamostragens. O conjunto de teste foi usado uma única vez, depois de fixados o modelo e o limiar na validação.

### 4.1. Qualidade offline

O teste da divisão aleatória tem 6.412 domínios, dos quais 2.421 maliciosos. A Tabela 5 resume as métricas. Com o limiar usual τ = 0,5, a Random Forest obteve F1 de 0,867 (IC de 0,856 a 0,877), precisão de 0,892, revocação de 0,843, TFP de 6,19% e AUC de 0,934. Com o τ calibrado para o critério de falsos positivos, a TFP caiu para 0,050% e a precisão subiu para 0,999, mas a revocação caiu para 0,551 e o F1 para 0,710. A regressão logística e a árvore única tiveram AUC menor (0,931 e 0,907) e, com τ = 0,5, TFP bem maior (12,7% e 10,2%). A árvore única não consegue operar no limiar exigido: suas folhas são puras e atribuem probabilidade 1 a parte dos benignos da validação, de modo que nenhum τ atende a TFP-alvo e o limiar calibrado não bloqueia nada. A lista estática não bloqueou nenhum domínio do teste, o que é esperado por construção: como a divisão é feita por eTLD+1, nenhum domínio registrado do teste aparece no período de treino, exatamente a situação de um domínio malicioso recém-criado. A Figura 3 mostra as curvas ROC com a TFP em escala logarítmica; a região relevante para o bloqueio em linha, abaixo de 0,1% de TFP, é aquela em que a revocação de todos os modelos cai mais.

**Tabela 5.** Qualidade offline no teste da divisão aleatória por eTLD+1 (E1)

| Modelo | Limiar | Precisão | Revocação | F1 [IC 95%] | TFP (%) | AUC |
|---|---|---|---|---|---|---|
| Random Forest | τ calibrado | 0,999 | 0,551 | 0,710 [0,694; 0,727] | 0,050 | 0,934 |
| Random Forest | 0,5 | 0,892 | 0,843 | 0,867 [0,856; 0,877] | 6,189 | 0,934 |
| Regressão logística | τ calibrado | 0,996 | 0,473 | 0,641 [0,622; 0,659] | 0,125 | 0,931 |
| Regressão logística | 0,5 | 0,804 | 0,857 | 0,830 [0,818; 0,841] | 12,679 | 0,931 |
| Árvore de decisão | τ calibrado | – | 0,000 | 0,000 [0,000; 0,000] | 0,000 | 0,907 |
| Árvore de decisão | 0,5 | 0,832 | 0,839 | 0,836 [0,825; 0,847] | 10,248 | 0,907 |
| Lista estática | – | – | 0,000 | 0,000 [0,000; 0,000] | 0,000 | – |

*Nota: "–" indica precisão indefinida (nenhum domínio bloqueado) ou AUC inexistente (a lista estática não produz escore).*

![Curvas ROC no teste da divisão aleatória (E1), com TFP em escala logarítmica; a linha vertical marca a TFP-alvo derivada de n = 28](../figures_quick/fig_e1_roc.png)

**Figura 3.** Curvas ROC no teste da divisão aleatória (E1), com TFP em escala logarítmica; a linha vertical marca a TFP-alvo derivada de n = 28

Por classe, com τ = 0,5, a revocação foi de 0,987 para DGA, 0,870 para phishing e apenas 0,484 para malware/C2, classe em que muitos domínios são sites comuns comprometidos e cujo nome nada tem de anômalo. Os falsos positivos concentram-se nos domínios menos populares: com τ = 0,5, a TFP foi de 4,4% entre os 10 mil primeiros do Tranco e de 8,2% entre as posições 100 mil a 1 milhão, o que confirma a ameaça de viés da Seção 3.7: avaliar só com domínios populares superestimaria a qualidade. As características mais importantes pela redução média de impureza (MDI, Mean Decrease in Impurity) foram o escore de trigramas, o comprimento do domínio e o escore de bigramas.

### 4.2. Generalização: divisão temporal e famílias de DGA não vistas

A Tabela 6 e a Figura 4 comparam a revocação da Random Forest por classe e por cenário. Na divisão temporal, com o modelo treinado apenas com o phishing anterior ao corte, a revocação com τ = 0,5 foi de 0,789 (IC de 0,771 a 0,807), contra 0,843 (IC de 0,829 a 0,857) na divisão aleatória, sem sobreposição dos intervalos. A lista estática do período de treino detectou só 1,06% do phishing posterior ao corte, o que ilustra a natureza reativa das listas. Nas famílias de DGA retidas, a revocação foi de 0,641, mas a média esconde comportamentos opostos: as famílias aleatórias continuaram sendo detectadas (revocação de 0,860 para necurs e 0,988 para qakbot), enquanto o DGA de dicionário suppobox, que concatena palavras do inglês, praticamente escapou do modelo (0,074), como previsto pela ameaça de evasão da Seção 3.7 [Peck et al. 2019]. Com o τ calibrado, todas essas revocações caem de forma acentuada, e a de suppobox chega a zero.

**Tabela 6.** Revocação da Random Forest por classe e por cenário de teste (E1 e E2)

| Cenário | Maliciosos | Revocação τ = 0,5 [IC 95%] | Revocação τ calibrado |
|---|---|---|---|
| Aleatório — phishing | 1.252 | 0,870 [0,851; 0,888] | 0,565 |
| Aleatório — malware/C2 | 401 | 0,484 [0,435; 0,533] | 0,157 |
| Aleatório — DGA (famílias vistas) | 768 | 0,987 [0,978; 0,995] | 0,733 |
| Temporal — phishing após o corte | 1.885 | 0,789 [0,771; 0,807] | 0,488 |
| DGA — famílias retidas | 1.500 | 0,641 [0,616; 0,665] | 0,166 |
| família retida necurs | 500 | 0,860 | 0,114 |
| família retida qakbot | 500 | 0,988 | 0,384 |
| família retida suppobox | 500 | 0,074 | 0,000 |

![Revocação e F1 da Random Forest por cenário de teste, com τ = 0,5 e τ calibrado (barras de erro: IC 95% por bootstrap)](../figures_quick/fig_e2_scenarios.png)

**Figura 4.** Revocação e F1 da Random Forest por cenário de teste, com τ = 0,5 e τ calibrado (barras de erro: IC 95% por bootstrap)

### 4.3. Seleção orientada à latência

A Figura 5 e a Tabela 7 mostram o F1 da validação cruzada e o p95 da decisão (extração e inferência de uma amostra) das 4 configurações da grade reduzida. Todas respeitaram B = 10 ms nas duas formas de inferência, mas com folgas muito diferentes: com predict_proba, o p95 chegou a 7,93 ms com 100 árvores, próximo do orçamento, enquanto com o percurso direto não passou de 0,69 ms; na mediana das configurações, o percurso direto foi 16,3 vezes mais rápido. O F1 variou pouco entre as configurações (de 0,8844 a 0,8895). Como o custo de predict_proba cresceu de forma aproximadamente proporcional ao número de árvores, as configurações de 200 e 300 árvores da grade completa provavelmente ultrapassariam B com essa interface, mas elas não foram medidas nesta execução. O resultado, portanto, sustenta o critério de seleção proposto apenas em parte: ele não alterou a escolha dentro da grade reduzida, e o seu efeito seria visível na grade completa.

**Tabela 7.** F1 da validação cruzada e p95 da decisão por configuração da grade reduzida (E3)

| Configuração | Pareto (direto) | F1 (VC) | p95 predict_proba (ms) | p95 percurso direto (ms) | Nós (total) |
|---|---|---|---|---|---|
| n25_d20_sqrt | sim | 0,8866 | 2,16 | 0,186 | 89.937 |
| n25_dNone_sqrt | sim | 0,8844 | 1,83 | 0,184 | 105.797 |
| n100_d20_sqrt | não | 0,8892 | 7,93 | 0,695 | 358.862 |
| n100_dNone_sqrt (escolhida) | sim | 0,8895 | 7,84 | 0,670 | 420.440 |

![F1 da validação cruzada × p95 da decisão, com predict_proba e com percurso direto; a linha vertical marca B = 10 ms](../figures_quick/fig_e3_pareto.png)

**Figura 5.** F1 da validação cruzada × p95 da decisão, com predict_proba e com percurso direto; a linha vertical marca B = 10 ms

### 4.4. Custo por componente

Os resultados do E4 estão na Seção 3.6 (Tabela 4 e Figura 2).

## 5. Discussão

**H1 (não confirmada).** A Random Forest atingiu F1 de 0,867 com τ = 0,5 e de 0,710 com o τ calibrado, abaixo do limiar de 0,95. O valor fica abaixo dos relatados por Mamun et al. (2016), com precisão e revocação de cerca de 0,97 no cenário multiclasse, por Sahingoz et al. (2019), com 97,98% de acurácia, e por Schüppen et al. (2018), acima de 0,99 para DGA, e também abaixo dos 92% de acurácia de Joshi et al. (2019), embora acurácia e F1 não sejam diretamente comparáveis. Quatro diferenças explicam a distância: este trabalho usa apenas o nome do domínio, e não a URL completa; mistura phishing, malware/C2 e DGA; divide os dados por eTLD+1 e inclui benignos de baixa popularidade; e, nesta execução, treinou com um conjunto reduzido. A classe malware/C2 concentra o problema (revocação de 0,484), enquanto DGAs aritméticos já vistos são quase todos detectados. Mais importante para a operação em linha é a diferença entre os dois limiares: o F1 usual pressupõe que um falso positivo custa o mesmo que um falso negativo, enquanto no proxy o falso positivo interrompe um serviço legítimo.

**H2 (não testada fim a fim; evidência parcial favorável).** O replay com tráfego real (E5) não foi executado. O microbenchmark em loopback (E4), porém, mediu um p95 de 1,59 ms por requisição com o percurso direto, contra 1,16 ms sem classificação, e o p95 da decisão isolada da configuração escolhida foi de 0,67 ms, uma ordem de grandeza abaixo de B. Diferentemente de Schüppen et al. (2018), que relatam 2,5 ms de predição por amostra offline, e de Joshi et al. (2019) e Sahingoz et al. (2019), que apenas argumentam baixa latência, esses números foram medidos no caminho da requisição de um proxy, ainda que sob carga sintética. Com predict_proba, a mesma floresta já levou o p95 por requisição a 9,45 ms, perto do orçamento, o que confirma que o caminho de inferência faz parte do problema.

**H3 (não testada).** A navegação real (E6) foi interrompida antes de produzir resultados, de modo que n e os bloqueios indevidos por página não foram medidos. Apenas como estimativa offline, a TFP do teste com o τ calibrado (0,050%) e n = 28 dariam 0,014 de probabilidade de ao menos um bloqueio indevido por página, acima do limite de 0,01; com τ = 0,5 seriam 0,83. A estimativa reforça o argumento de Drichel et al. (2020) de que taxas de falsos positivos aparentemente baixas tornam-se inaceitáveis em operação, mas depende do n real, que a cache e a repetição de terceiros populares tendem a reduzir.

**H4 (confirmada).** O desempenho caiu de forma mensurável nos dois cenários: na divisão temporal, a revocação caiu de 0,843 para 0,789, e nas famílias de DGA retidas, para 0,641, ambos com IC disjuntos do cenário aleatório. A queda está concentrada no DGA de dicionário, o que reforça o resultado de Peck et al. (2019) com o CharBot: características léxicas generalizam para DGAs aritméticos novos, mas não para geradores que imitam a distribuição de caracteres de nomes benignos.

Em termos práticos, os resultados indicam que a latência computacional não é o obstáculo para classificar em linha: uma vez tratado o caminho de inferência, a decisão custa uma fração de milissegundo. O obstáculo passa a ser a TFP exigida pela navegação, que obriga a operar o modelo em um limiar conservador e reduz a revocação, em especial para malware/C2. Isso sugere usar o proxy como camada complementar às listas de bloqueio, e não como substituta.

## Ameaças à validade (substituir a Seção 3.7)

(i) Escopo da execução: os experimentos foram feitos na configuração reduzida, com 33.426 hosts e uma grade de 4 configurações, e a latência fim a fim com replay, a navegação real, a detecção em linha, a vazão e a sensibilidade ao limiar e ao orçamento (E5 a E9) não foram executadas; as hipóteses H2 e H3 permanecem, portanto, sem teste direto. (ii) Viés dos dados: a TFP cresce nos domínios de baixa popularidade; o conjunto incluiu as posições 100 mil a 1 milhão do Tranco e domínios do Majestic ausentes do Tranco, mas domínios ainda menos populares podem ter TFP maior. (iii) Ruído de rótulos e cobertura das fontes: o URLhaus passou a exigir chave, e o espelho usado não tem datas, de modo que a divisão temporal cobre só o phishing; a classe malware/C2 tem 2.130 hosts e contém sites legítimos comprometidos; e os DGAs vieram de reimplementações, e não de tráfego real. (iv) Evasão adversarial: o DGA de dicionário retido praticamente não foi detectado. (v) Validade externa: as medições de latência foram feitas em loopback, em uma única máquina Windows, com requisições sequenciais, e não representam redes de longa distância nem a concorrência de um navegador.

## Conclusão (substituir a Seção 4, Considerações Finais)

Este trabalho implementou um proxy local, em duas variantes (asyncio e addon do mitmproxy), que classifica o domínio de cada requisição com uma Random Forest antes de deixá-la seguir, com cache de decisões, inferência por percurso direto das árvores, orçamento de latência com contingência e uma trava que impede qualquer conexão a destinos maliciosos no laboratório. Com dados públicos divididos por eTLD+1, o modelo de características léxicas obteve AUC de 0,934 e F1 de 0,867, abaixo da meta de 0,95, e perdeu desempenho em phishing posterior ao treino e, sobretudo, em DGAs de dicionário. No caminho da requisição, o percurso direto reduziu o custo da inferência em 15,1 vezes em relação à interface do scikit-learn, mantendo a decisão bem abaixo de 10 ms. Os resultados indicam que o custo de colocar o classificador em linha é pequeno quando a inferência é tratada como parte do projeto, e que o critério decisivo passa a ser a TFP por página. Como trabalhos futuros, ficam a execução dos experimentos fim a fim já implementados (replay de tráfego real, navegação automatizada, detecção em linha, vazão e sensibilidade), o conjunto de dados completo, a obtenção do URLhaus oficial com datas e características resistentes a DGAs de dicionário.

## Propostas de Abstract e Resumo

**Abstract.** Blocklists react hours after a malicious domain goes live, and machine-learning detectors are usually evaluated offline. We implemented a lightweight local proxy that classifies the domain of each web request with a Random Forest before letting it through, under an explicit latency budget, and evaluated it on public data split by registered domain. Lexical features reached an area under the curve of 0.934 but an F1 score of 0.87, below our target, and recall dropped on phishing seen after training and on dictionary-based generated domains. Traversing the trees directly made inference 15 times faster than the library call, keeping each decision well below one millisecond on the request path.

**Resumo.** Listas de bloqueio reagem horas após um domínio malicioso entrar no ar, e os detectores por aprendizado de máquina costumam ser avaliados fora do fluxo de rede. Implementou-se um proxy local leve que classifica o domínio de cada requisição com Random Forest antes de liberá-la, sob um orçamento de latência, e avaliou-se o modelo com dados públicos divididos por domínio registrado. As características léxicas atingiram área sob a curva de 0,934, mas medida F1 de 0,87, abaixo da meta, e a revocação caiu em phishing posterior ao treino e em domínios gerados a partir de dicionário. Percorrer as árvores diretamente tornou a inferência 15 vezes mais rápida que a chamada da biblioteca, mantendo cada decisão bem abaixo de um milissegundo.

## O que mudar no artigo

- Resumo e Abstract: substituir pelas versões acima.
- Seção 1: trocar "contribuições esperadas" e "Um microbenchmark preliminar, apresentado na Seção 3.6" pela referência aos resultados (Seções 4 e 5); atualizar o parágrafo de organização com as novas Seções 4 (Resultados), 5 (Discussão) e 6 (Conclusão).
- Seção 3.2 (Dados): substituir pelos dois parágrafos acima (registram o desvio do URLhaus, a lista Tranco usada, as famílias de DGA, a configuração reduzida e a data de corte) e inserir a Tabela 3.
- Seção 3.3: acrescentar o parágrafo sobre o léxico aprendido no treino e a exclusão das características de URL.
- Seção 3.4: acrescentar a configuração escolhida e o τ calibrado; trocar o futuro ("será") pelo passado.
- Seção 3.5: trocar o futuro pelo passado no que foi feito e deixar explícito que o n por página não foi medido nesta versão (o limite de TFP continua derivado de n = 28).
- Seção 3.6: substituir integralmente pelo texto acima e pela Tabela 4 e Figura 2; a Tabela 2 pode ser removida, pois a Tabela 4 contém os números da Unidade II. Tabelas e figuras novas foram numeradas na ordem em que aparecem no artigo.
- Seção 3.7: substituir pelo texto de ameaças à validade acima e remover o plano para a Unidade III.
- Seção 4 (Considerações Finais): substituir pela Conclusão acima.
- Referências: acrescentar as entradas de `REFERENCIAS_NOVAS.md` e atualizar as datas de acesso.
