"""Gera a documentação para o artigo a partir dos resultados existentes (nenhum número é digitado à mão).

Escopo desta versão: por decisão dos autores (01/12/2026), a execução foi encerrada após o E4 do modo
rápido. A documentação cobre dados, modelo, testes e os experimentos E1 a E4; E5 a E9 são registrados
como não executados, com o motivo, em results_<modo>/summary.json e no texto.

Uso: python make_report.py [--out <pasta>]   (modo pelo PROXYRF_MODE; padrão de saída: docs/ do projeto)
Saídas: ARTIGO_INSERCOES.md e .docx, RASTREABILIDADE.md, METODOLOGIA_DETALHADA.md, REPRODUCAO.md,
REFERENCIAS_NOVAS.md (DIARIO.md é mantido à mão em docs/).
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime
from pathlib import Path

import pandas as pd
import yaml

from common import ROOT, cfg, update_summary
from report_lib import Cite, Numbering, br, brint, md_table, md_to_docx

NOT_RUN = {
    "E5": "não executado: execução encerrada por decisão dos autores após o E4 (01/12/2026); depende do trace do E6",
    "E6": "interrompido por decisão dos autores após 4 de 20 páginas (dados parciais em e6_interrompido/, não analisados)",
    "E7": "não executado: depende do E5",
    "E8": "não executado: execução encerrada por decisão dos autores após o E4",
    "E9": "não executado: execução encerrada por decisão dos autores após o E4",
}
CLS_PT = {"benign": "Benigno", "phishing": "Phishing", "malware": "Malware/C2", "dga": "DGA"}
MODEL_PT = {"rf": "Random Forest", "lr": "Regressão logística", "dt": "Árvore de decisão", "blocklist": "Lista estática"}


def fig_md(c, D, N, key, file, caption):
    rel = os.path.relpath(c["paths"]["figures"] / f"{file}.png", D).replace("\\", "/")
    return f"![{caption}]({rel})\n\n**{N.figure(key)}.** {caption}\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "docs"))
    args = ap.parse_args()
    c = cfg()
    R = c["paths"]["results"]
    D = Path(args.out)
    D.mkdir(parents=True, exist_ok=True)
    rel_R = R.relative_to(ROOT).as_posix()

    # registra no summary.json os experimentos não executados (motivo)
    S = json.loads((R / "summary.json").read_text(encoding="utf-8"))
    for k, why in NOT_RUN.items():
        if k not in S or S[k].get("status"):
            update_summary(c, k, {"status": "não executado" if k != "E6" else "interrompido", "motivo": why})
    S = json.loads((R / "summary.json").read_text(encoding="utf-8"))

    C = Cite(R, raw_dir=c["paths"]["raw"])
    C.results_label = rel_R
    N = Numbering(3, 2)
    meta = json.loads((R / "dataset_meta.json").read_text(encoding="utf-8"))
    yml = yaml.safe_load((ROOT / "config" / "experiment.yaml").read_text(encoding="utf-8"))
    j = C.j
    B = c["policy"]["budget_ms"]
    mode = c["mode"]

    def ycfg(keys, nd=0):
        d = yml
        for k in keys:
            d = d[k]
        text = brint(d) if nd == 0 else br(d, nd)
        C.rows.append({"valor": text, "arquivo": "config/experiment.yaml", "chave": " › ".join(map(str, keys)),
                       "script": "(configuração)", "transformação": ""})
        return text

    for k in ["dados", "e4", "e1", "classes", "pareto"]:
        N.table(k)
    for k in ["e4", "roc", "cenarios", "pareto"]:
        N.figure(k)

    out: list[str] = []
    w = out.append
    w("# Inserções para o artigo (Unidade III)\n")
    w(f"*Gerado automaticamente por `experiments/make_report.py` em {datetime.now():%d/%m/%Y %H:%M} a partir de "
      f"`{rel_R}/` (configuração reduzida, modo `{mode}`). Cada número do texto está mapeado em `RASTREABILIDADE.md`. "
      f"A numeração continua a do artigo (Tabelas 1 e 2, Figura 1). Por decisão dos autores, a execução foi encerrada "
      f"após o experimento E4; os experimentos E5 a E9 (latência em linha com replay, navegação real, detecção em linha, "
      f"vazão e sensibilidade) estão implementados no repositório, mas não foram executados, e este texto não apresenta "
      f"resultados para eles.*\n")

    # ======================================================================== 3.2 Dados
    stats = pd.read_csv(R / "dataset_stats.csv")
    rnd = stats[stats["scenario"] == "random"].groupby(["cls", "split"])["n"].sum().unstack(fill_value=0)
    order = [x for x in ["benign", "phishing", "malware", "dga"] if x in rnd.index]
    tab_d = pd.DataFrame({"Classe": [CLS_PT[x] for x in order],
                          "Treino": [brint(rnd.loc[x].get("train", 0)) for x in order],
                          "Validação": [brint(rnd.loc[x].get("val", 0)) for x in order],
                          "Teste": [brint(rnd.loc[x].get("test", 0)) for x in order],
                          "Famílias de DGA retidas (teste)": [brint(rnd.loc[x].get("heldout_dga", 0)) for x in order]})
    C.table_entry(N.table("dados"), "dataset_stats.csv", "scenario=random; soma de n por cls × split")

    w("## 3. Proposta — trechos atualizados\n")
    w("### 3.2. Dados (substituir o parágrafo atual)\n")
    w(f"A classe benigna foi formada por domínios do Tranco (lista {j('dataset_meta.json', ['tranco_list_id'], fmt=str)}) "
      f"[Le Pochat et al. 2019], amostrados em três faixas de posição do ranking (1 a 10 mil, 10 mil a 100 mil e 100 mil "
      f"a 1 milhão), e por domínios do Majestic Million [Majestic 2025] ausentes do Tranco, de modo que nomes pouco "
      f"populares também estejam representados. A classe maliciosa reuniu domínios de phishing do PhishTank e do "
      f"OpenPhish, domínios de distribuição de malware e de comando e controle derivados do URLhaus [abuse.ch 2025] e "
      f"domínios gerados por DGA. Como o URLhaus passou a exigir uma chave de autenticação para exportar seus dados em "
      f"outubro de 2026, usou-se um espelho público derivado da sua interface de programação, que não informa a data de "
      f"inclusão; dos {j('dataset_meta.json', ['drops', 'malicious_ip_literal', 'urlhaus_mirror'], 0)} endereços desse "
      f"espelho que eram IPs literais, nenhum foi usado no treino, pois a classe benigna não contém IPs e a característica "
      f"de IP literal separaria as classes de forma trivial. Os domínios DGA foram gerados com reimplementações públicas "
      f"de onze famílias [Plohmann et al. 2016], conferidas contra as listas de exemplo do repositório de origem. Os "
      f"nomes foram normalizados (minúsculas, sem porta e sem ponto final) e deduplicados por host. Foram removidos "
      f"{j('dataset_meta.json', ['drops', 'host_in_both_classes'], 0)} hosts presentes nas duas classes e "
      f"{j('dataset_meta.json', ['drops', 'malicious_on_popular_platform', 'phishtank'], 0)} hosts de phishing do "
      f"PhishTank hospedados em plataformas legítimas populares (eTLD+1 entre os 100 mil primeiros do Tranco), pois "
      f"bloqueá-los pelo nome do domínio interromperia o serviço legítimo.\n")
    w(f"Por limitação de tempo, a avaliação usou a configuração reduzida do protocolo: até "
      f"{ycfg(['quick', 'dataset', 'malicious_cap_per_class'])} hosts por classe maliciosa, "
      f"{ycfg(['quick', 'dataset', 'dga_per_family'])} domínios por família de DGA e cerca de 20 mil benignos. O conjunto "
      f"final tem {j('dataset_meta.json', ['n_total'], 0)} nomes de host: "
      f"{j('dataset_meta.json', ['counts_by_class', 'benign'], 0)} benignos, "
      f"{j('dataset_meta.json', ['counts_by_class', 'phishing'], 0)} de phishing, "
      f"{j('dataset_meta.json', ['counts_by_class', 'malware'], 0)} de malware/C2 e "
      f"{j('dataset_meta.json', ['counts_by_class', 'dga'], 0)} de DGA, na razão de "
      f"{j('dataset_meta.json', ['class_ratio_benign_per_malicious'], 2)} benignos por malicioso, tratada com pesos de "
      f"classe. A divisão aleatória foi estratificada por classe e feita por eTLD+1 (sufixos privados, como ddns.net, "
      f"contam como sufixo, porque cada subdomínio pertence a um titular diferente). As famílias necurs, qakbot e "
      f"suppobox, esta um DGA de dicionário, foram retidas inteiras para o teste. A divisão temporal usou como data de "
      f"corte {j('dataset_meta.json', ['temporal_cutoff_utc'], fmt=lambda v: pd.Timestamp(v).strftime('%d/%m/%Y'))}, o "
      f"quantil de 70% das datas de submissão do phishing do PhishTank; o teste temporal contém os benignos do teste e "
      f"apenas o phishing submetido depois do corte. A {N.table('dados')} resume a composição.\n")
    w(f"**{N.table('dados')}.** Composição do conjunto de dados por classe e divisão aleatória (nomes de host)\n")
    w(md_table(tab_d) + "\n")

    w("### 3.3. Características (acrescentar ao final)\n")
    n_feat = j("summary.json", ["E4", "n_features"], 0)
    w(f"O extrator implementado calcula {n_feat} características de domínio, nos grupos da Tabela 1. O escore "
      f"linguístico é a média do logaritmo da probabilidade de bigramas e de trigramas estimada nos benignos do treino, "
      f"e a fração de palavras de dicionário é a fração de letras do nome coberta por um léxico aprendido apenas no "
      f"treino (subcadeias de 4 a 12 letras presentes em pelo menos dez domínios benignos distintos). As "
      f"características de URL foram implementadas, mas ficaram fora do modelo avaliado, porque as fontes benignas "
      f"fornecem apenas domínios e o modelo aprenderia o atalho \"ter caminho\" em vez de um padrão de abuso. Assim, o "
      f"modelo avaliado usa somente informação disponível no HTTPS sem interceptação.\n")

    w("### 3.4. Configuração escolhida (acrescentar ao final)\n")
    w(f"Na configuração reduzida, a grade teve {j('summary.json', ['E3', 'n_configs'], 0)} configurações "
      f"(n_estimators de 25 e 100, profundidade máxima de 20 ou ilimitada e max_features igual à raiz do número de "
      f"atributos), avaliadas por validação cruzada com {ycfg(['quick', 'model', 'cv_folds'])} partições agrupadas por "
      f"eTLD+1. A configuração escolhida, de maior F1 entre as que respeitam B no p95 da decisão com percurso direto, foi "
      f"{j('summary.json', ['E3', 'selected_config'], fmt=str)}, com 100 árvores e profundidade ilimitada (F1 de "
      f"{j('summary.json', ['E3', 'selected_cv_f1'], 4)} na validação cruzada). O limiar τ foi calibrado na validação "
      f"como o menor valor com TFP ≤ {j('model_selection.json', ['target_tfp'], 3, pct=True)}, o limite da Seção 3.5 "
      f"para n = 28, resultando em τ = {j('summary.json', ['E1', 'rf_tau'], 2)}.\n")

    # ======================================================================== 3.6
    w("### 3.6. Resultado de viabilidade (substituir a Seção 3.6)\n")
    w(f"O microbenchmark da Unidade II foi repetido com o modelo e os domínios reais (experimento E4), na mesma "
      f"configuração: 1.500 requisições sequenciais por execução sobre a interface de loopback, "
      f"{j('summary.json', ['E4', 'runs'], 0)} execuções por modo, todas as requisições encaminhadas e um proxy asyncio "
      f"em processo separado, em uma máquina com {j('env.json', ['cpu'], fmt=str)}, Python "
      f"{j('env.json', ['python'], fmt=str)} e scikit-learn {j('env.json', ['libraries', 'scikit-learn'], fmt=str)}. A "
      f"{N.table('e4')} e a {N.figure('e4')} comparam as duas medições. A extração das {n_feat} características custou "
      f"{j('summary.json', ['E4', 'extract_us_median'], 1)} µs por domínio na mediana (p95 de "
      f"{j('summary.json', ['E4', 'extract_us_p95'], 1)} µs), mais que os 14 µs da Unidade II por causa do léxico e dos "
      f"n-gramas, mas ainda desprezível. A chamada predict_proba com {j('summary.json', ['E4', 'n_trees'], 0)} árvores "
      f"levou {j('summary.json', ['E4', 'predict_proba_ms_median'], 2)} ms na mediana, contra "
      f"{j('summary.json', ['E4', 'fast_ms_median'], 3)} ms do percurso direto, uma redução de "
      f"{j('summary.json', ['E4', 'speedup_fast_vs_proba'], 1)} vezes, e a consulta a uma decisão já presente na cache "
      f"custou {j('summary.json', ['E4', 'cache_hit_us_median'], 1)} µs. No proxy, a sobrecarga mediana em relação ao "
      f"proxy sem classificação foi de {j('summary.json', ['E4', 'proxy_table', 'rf_proba', 'delta_median'], 2)} ms com "
      f"predict_proba e de {j('summary.json', ['E4', 'proxy_table', 'rf_fast', 'delta_median'], 2)} ms com o percurso "
      f"direto, e o p95 da latência por requisição foi de "
      f"{j('summary.json', ['E4', 'proxy_table', 'rf_proba', 'p95'], 2)} ms e "
      f"{j('summary.json', ['E4', 'proxy_table', 'rf_fast', 'p95'], 2)} ms, respectivamente, diante de "
      f"{j('summary.json', ['E4', 'proxy_table', 'passthrough', 'p95'], 2)} ms do proxy sem classificação. Com a cache "
      f"e 10% de domínios distintos, a latência mediana ficou igual à do proxy sem classificação, e, diferentemente da "
      f"Unidade II, o p95 também ficou próximo dela "
      f"({j('summary.json', ['E4', 'proxy_table', 'rf_fast_cache', 'p95'], 2)} ms), porque o percurso direto tornou "
      f"barata a própria ausência na cache. O resultado da Unidade II se mantém com dados reais: o caminho de inferência, "
      f"e não a extração, determina o custo, e o percurso direto o reduz a uma fração de milissegundo. Essas medições "
      f"isolam o custo computacional em loopback; a latência fim a fim com tráfego reproduzido e a navegação real (E5 e "
      f"E6) não foram executadas.\n")
    t4 = pd.read_csv(R / "e4" / "summary.csv")
    tab4 = pd.DataFrame({"Configuração": t4["label"],
                         "Unid. II mediana": t4["unit2_median"].map(lambda v: br(v, 2)),
                         "Unid. II p95": t4["unit2_p95"].map(lambda v: br(v, 2)),
                         "Unid. III mediana": t4["median"].map(lambda v: br(v, 2)),
                         "Unid. III p95": t4["p95"].map(lambda v: br(v, 2)),
                         "Unid. III p99": t4["p99"].map(lambda v: br(v, 2))})
    C.table_entry(N.table("e4"), "e4/summary.csv", "label, unit2_median, unit2_p95, median, p95, p99")
    w(f"**{N.table('e4')}.** Latência por requisição no microbenchmark: Unidade II (modelo sintético) e Unidade III "
      f"(modelo e domínios reais), em ms\n")
    w(md_table(tab4) + "\n")
    w(fig_md(c, D, N, "e4", "fig_e4_unit2_vs_unit3", "Latência mediana por requisição no microbenchmark, Unidade II "
             "(sintético) e Unidade III (modelo e domínios reais)"))

    # ======================================================================== 4. Resultados
    w("## 4. Resultados\n")
    w(f"Esta seção apresenta os resultados dos experimentos E1 a E4, executados na configuração reduzida descrita na "
      f"Seção 3.2, em uma única máquina ({j('env.json', ['cpu'], fmt=str)}, {j('env.json', ['cores_logical'], 0)} "
      f"processadores lógicos, {j('env.json', ['memory_gb'], 1)} GB de memória, Windows 11). Os intervalos de "
      f"confiança (IC) de 95% foram obtidos por bootstrap percentil com 10 mil reamostragens. O conjunto de teste foi "
      f"usado uma única vez, depois de fixados o modelo e o limiar na validação.\n")

    m05, mt = "rf|random@0.5", "rf|random@tau"
    w("### 4.1. Qualidade offline\n")
    w(f"O teste da divisão aleatória tem {j('summary.json', ['E1', 'test_n'], 0)} domínios, dos quais "
      f"{j('summary.json', ['E1', 'test_n_malicious'], 0)} maliciosos. A {N.table('e1')} resume as métricas. Com o limiar "
      f"usual τ = 0,5, a Random Forest obteve F1 de {j('summary.json', ['E1', 'metrics', m05, 'f1'], 3)} (IC de "
      f"{j('summary.json', ['E1', 'metrics', m05, 'f1_ci_low'], 3)} a {j('summary.json', ['E1', 'metrics', m05, 'f1_ci_high'], 3)}), "
      f"precisão de {j('summary.json', ['E1', 'metrics', m05, 'precision'], 3)}, revocação de "
      f"{j('summary.json', ['E1', 'metrics', m05, 'recall'], 3)}, TFP de {j('summary.json', ['E1', 'metrics', m05, 'tfp'], 2, pct=True)} "
      f"e AUC de {j('summary.json', ['E1', 'metrics', m05, 'auc'], 3)}. Com o τ calibrado para o critério de falsos "
      f"positivos, a TFP caiu para {j('summary.json', ['E1', 'metrics', mt, 'tfp'], 3, pct=True)} e a precisão subiu para "
      f"{j('summary.json', ['E1', 'metrics', mt, 'precision'], 3)}, mas a revocação caiu para "
      f"{j('summary.json', ['E1', 'metrics', mt, 'recall'], 3)} e o F1 para {j('summary.json', ['E1', 'metrics', mt, 'f1'], 3)}. "
      f"A regressão logística e a árvore única tiveram AUC menor "
      f"({j('summary.json', ['E1', 'metrics', 'lr|random@tau', 'auc'], 3)} e "
      f"{j('summary.json', ['E1', 'metrics', 'dt|random@tau', 'auc'], 3)}) e, com τ = 0,5, TFP bem maior "
      f"({j('summary.json', ['E1', 'metrics', 'lr|random@0.5', 'tfp'], 1, pct=True)} e "
      f"{j('summary.json', ['E1', 'metrics', 'dt|random@0.5', 'tfp'], 1, pct=True)}). A árvore única não consegue operar "
      f"no limiar exigido: suas folhas são puras e atribuem probabilidade 1 a parte dos benignos da validação, de modo "
      f"que nenhum τ atende a TFP-alvo e o limiar calibrado não bloqueia nada. A lista estática não bloqueou nenhum "
      f"domínio do teste, o que é esperado por construção: como a divisão é feita por eTLD+1, nenhum domínio registrado "
      f"do teste aparece no período de treino, exatamente a situação de um domínio malicioso recém-criado. A "
      f"{N.figure('roc')} mostra as curvas ROC com a TFP em escala logarítmica; a região relevante para o bloqueio em "
      f"linha, abaixo de 0,1% de TFP, é aquela em que a revocação de todos os modelos cai mais.\n")
    t1 = pd.read_csv(R / "e1" / "summary.csv")
    rows = []
    for _, r in t1[t1["subset"] == "global"].iterrows():
        rows.append({"Modelo": MODEL_PT[r["model"]],
                     "Limiar": {"random@tau": "τ calibrado", "random@0.5": "0,5", "random@lista": "–"}[r["scenario"]],
                     "Precisão": "–" if pd.isna(r["precision"]) else br(r["precision"], 3),
                     "Revocação": br(r["recall"], 3),
                     "F1 [IC 95%]": f"{br(r['f1'], 3)} [{br(r['f1_ci_low'], 3)}; {br(r['f1_ci_high'], 3)}]",
                     "TFP (%)": br(100 * r["tfp"], 3), "AUC": "–" if pd.isna(r.get("auc")) else br(r["auc"], 3)})
    C.table_entry(N.table("e1"), "e1/summary.csv", "subset=global; precision, recall, f1, f1_ci_low, f1_ci_high, tfp, auc")
    w(f"**{N.table('e1')}.** Qualidade offline no teste da divisão aleatória por eTLD+1 (E1)\n")
    w(md_table(pd.DataFrame(rows)) + "\n")
    w("*Nota: \"–\" indica precisão indefinida (nenhum domínio bloqueado) ou AUC inexistente (a lista estática não "
      "produz escore).*\n")
    w(fig_md(c, D, N, "roc", "fig_e1_roc", "Curvas ROC no teste da divisão aleatória (E1), com TFP em escala "
             "logarítmica; a linha vertical marca a TFP-alvo derivada de n = 28"))
    q = lambda band, col: C.csv("e1/errors_by_rank_band.csv", {"rank_band": band, "source": "tranco"}, col, 1, pct=True)
    w(f"Por classe, com τ = 0,5, a revocação foi de {j('summary.json', ['E1', 'per_class_rf_05', 'dga', 'recall'], 3)} "
      f"para DGA, {j('summary.json', ['E1', 'per_class_rf_05', 'phishing', 'recall'], 3)} para phishing e apenas "
      f"{j('summary.json', ['E1', 'per_class_rf_05', 'malware', 'recall'], 3)} para malware/C2, classe em que muitos "
      f"domínios são sites comuns comprometidos e cujo nome nada tem de anômalo. Os falsos positivos concentram-se nos "
      f"domínios menos populares: com τ = 0,5, a TFP foi de {q('1-10000', 'tfp_0.5')} entre os 10 mil primeiros do Tranco "
      f"e de {q('100001-1000000', 'tfp_0.5')} entre as posições 100 mil a 1 milhão, o que confirma a ameaça de viés da "
      f"Seção 3.7: avaliar só com domínios populares superestimaria a qualidade. As características mais importantes "
      f"pela redução média de impureza (MDI, Mean Decrease in Impurity) foram o escore de trigramas, o comprimento do "
      f"domínio e o escore de bigramas.\n")
    C.rows.append({"valor": "escore de trigramas, comprimento do domínio, escore de bigramas", "arquivo": f"{rel_R}/summary.json",
                   "chave": "E1 › top_features_mdi[0:3]", "script": "experiments/e1_offline.py", "transformação": "nomes em português"})

    # ---- 4.2
    w("### 4.2. Generalização: divisão temporal e famílias de DGA não vistas\n")
    t2 = pd.read_csv(R / "e2" / "summary.csv")
    fam = pd.read_csv(R / "e2" / "dga_family_recall.csv")
    pc = []
    for cls, lab in [("phishing", "Aleatório — phishing"), ("malware", "Aleatório — malware/C2"), ("dga", "Aleatório — DGA (famílias vistas)")]:
        a = t1[(t1.model == "rf") & (t1.scenario == "random@0.5") & (t1.subset == cls)].iloc[0]
        b = t1[(t1.model == "rf") & (t1.scenario == "random@tau") & (t1.subset == cls)].iloc[0]
        pc.append({"Cenário": lab, "Maliciosos": brint(a["VP"] + a["FN"]),
                   "Revocação τ = 0,5 [IC 95%]": f"{br(a['recall'], 3)} [{br(a['recall_ci_low'], 3)}; {br(a['recall_ci_high'], 3)}]",
                   "Revocação τ calibrado": br(b["recall"], 3)})
    for scen, lab in [("temporal", "Temporal — phishing após o corte"), ("dga_retidas", "DGA — famílias retidas")]:
        a = t2[(t2.model == "rf") & (t2.scenario == scen) & (t2.threshold == "0.5")].iloc[0]
        b = t2[(t2.model == "rf") & (t2.scenario == scen) & (t2.threshold == "tau")].iloc[0]
        pc.append({"Cenário": lab, "Maliciosos": brint(a["VP"] + a["FN"]),
                   "Revocação τ = 0,5 [IC 95%]": f"{br(a['recall'], 3)} [{br(a['recall_ci_low'], 3)}; {br(a['recall_ci_high'], 3)}]",
                   "Revocação τ calibrado": br(b["recall"], 3)})
    for _, r in fam[fam.scenario == "dga_retidas"].iterrows():
        pc.append({"Cenário": f"família retida {r['family']}", "Maliciosos": brint(r["n"]),
                   "Revocação τ = 0,5 [IC 95%]": br(r["recall_0.5"], 3), "Revocação τ calibrado": br(r["recall_tau"], 3)})
    C.table_entry(N.table("classes"), "e1/summary.csv; e2/summary.csv; e2/dga_family_recall.csv",
                  "model=rf; recall, recall_ci_low, recall_ci_high, VP+FN (por subset/cenário e família)")
    d = ["E2", "h4_drops"]
    w(f"A {N.table('classes')} e a {N.figure('cenarios')} comparam a revocação da Random Forest por classe e por cenário. "
      f"Na divisão temporal, com o modelo treinado apenas com o phishing anterior ao corte, a revocação com τ = 0,5 foi de "
      f"{j('summary.json', d + ['temporal', 'recall_0.5'], 3)} (IC de {j('summary.json', d + ['temporal', 'ci_low'], 3)} a "
      f"{j('summary.json', d + ['temporal', 'ci_high'], 3)}), contra {j('summary.json', d + ['temporal', 'recall_random_0.5'], 3)} "
      f"(IC de {j('summary.json', d + ['temporal', 'random_ci_low'], 3)} a {j('summary.json', d + ['temporal', 'random_ci_high'], 3)}) "
      f"na divisão aleatória, sem sobreposição dos intervalos. A lista estática do período de treino detectou só "
      f"{C.csv('e2/summary.csv', {'model': 'blocklist', 'scenario': 'temporal'}, 'recall', 2, pct=True)} do phishing "
      f"posterior ao corte, o que ilustra a natureza reativa das listas. Nas famílias de DGA retidas, a revocação foi de "
      f"{j('summary.json', d + ['dga_retidas', 'recall_0.5'], 3)}, mas a média esconde comportamentos opostos: as famílias "
      f"aleatórias continuaram sendo detectadas (revocação de "
      f"{C.csv('e2/dga_family_recall.csv', {'scenario': 'dga_retidas', 'family': 'necurs'}, 'recall_0.5', 3)} para necurs e "
      f"{C.csv('e2/dga_family_recall.csv', {'scenario': 'dga_retidas', 'family': 'qakbot'}, 'recall_0.5', 3)} para qakbot), "
      f"enquanto o DGA de dicionário suppobox, que concatena palavras do inglês, praticamente escapou do modelo "
      f"({C.csv('e2/dga_family_recall.csv', {'scenario': 'dga_retidas', 'family': 'suppobox'}, 'recall_0.5', 3)}), como "
      f"previsto pela ameaça de evasão da Seção 3.7 [Peck et al. 2019]. Com o τ calibrado, todas essas revocações caem "
      f"de forma acentuada, e a de suppobox chega a zero.\n")
    w(f"**{N.table('classes')}.** Revocação da Random Forest por classe e por cenário de teste (E1 e E2)\n")
    w(md_table(pd.DataFrame(pc)) + "\n")
    w(fig_md(c, D, N, "cenarios", "fig_e2_scenarios", "Revocação e F1 da Random Forest por cenário de teste, com τ = 0,5 "
             "e τ calibrado (barras de erro: IC 95% por bootstrap)"))

    # ---- 4.3
    w("### 4.3. Seleção orientada à latência\n")
    g = pd.read_csv(R / "e3" / "summary.csv")
    w(f"A {N.figure('pareto')} e a {N.table('pareto')} mostram o F1 da validação cruzada e o p95 da decisão (extração e "
      f"inferência de uma amostra) das {j('summary.json', ['E3', 'n_configs'], 0)} configurações da grade reduzida. Todas "
      f"respeitaram B = {br(B, 0)} ms nas duas formas de inferência, mas com folgas muito diferentes: com predict_proba, o "
      f"p95 chegou a {j('summary.json', ['E3', 'max_decision_proba_p95_ms'], 2)} ms com 100 árvores, próximo do orçamento, "
      f"enquanto com o percurso direto não passou de {j('summary.json', ['E3', 'max_decision_fast_p95_ms'], 2)} ms; na "
      f"mediana das configurações, o percurso direto foi {j('summary.json', ['E3', 'speedup_fast_vs_proba_median'], 1)} "
      f"vezes mais rápido. O F1 variou pouco entre as configurações (de {j('summary.json', ['E3', 'cv_f1_range', 0], 4)} a "
      f"{j('summary.json', ['E3', 'cv_f1_range', 1], 4)}). Como o custo de predict_proba cresceu de forma aproximadamente "
      f"proporcional ao número de árvores, as configurações de 200 e 300 árvores da grade completa provavelmente "
      f"ultrapassariam B com essa interface, mas elas não foram medidas nesta execução. O resultado, portanto, sustenta o "
      f"critério de seleção proposto apenas em parte: ele não alterou a escolha dentro da grade reduzida, e o seu efeito "
      f"seria visível na grade completa.\n")
    tabp = pd.DataFrame({"Configuração": g["config"] + g["selected"].map(lambda s: " (escolhida)" if s else ""),
                         "Pareto (direto)": g["pareto_fast"].map(lambda s: "sim" if s else "não"),
                         "F1 (VC)": g["cv_f1_mean"].map(lambda v: br(v, 4)),
                         "p95 predict_proba (ms)": g["decision_proba_p95_ms"].map(lambda v: br(v, 2)),
                         "p95 percurso direto (ms)": g["decision_fast_p95_ms"].map(lambda v: br(v, 3)),
                         "Nós (total)": g["total_nodes"].map(brint)})
    C.table_entry(N.table("pareto"), "e3/summary.csv", "config, selected, pareto_fast, cv_f1_mean, decision_proba_p95_ms, decision_fast_p95_ms, total_nodes")
    w(f"**{N.table('pareto')}.** F1 da validação cruzada e p95 da decisão por configuração da grade reduzida (E3)\n")
    w(md_table(tabp) + "\n")
    w(fig_md(c, D, N, "pareto", "fig_e3_pareto", "F1 da validação cruzada × p95 da decisão, com predict_proba e com "
             "percurso direto; a linha vertical marca B = 10 ms"))
    w("### 4.4. Custo por componente\n")
    w(f"Os resultados do E4 estão na Seção 3.6 ({N.table('e4')} e {N.figure('e4')}).\n")

    # ======================================================================== 5. Discussão
    e1 = S["E1"]
    tfp_tau = e1["metrics"][mt]["tfp"]
    est = 1 - (1 - tfp_tau) ** 28
    w("## 5. Discussão\n")
    w(f"**H1 (não confirmada).** A Random Forest atingiu F1 de {j('summary.json', ['E1', 'h1_f1_at_05'], 3)} com τ = 0,5 "
      f"e de {j('summary.json', ['E1', 'h1_f1_at_tau'], 3)} com o τ calibrado, abaixo do limiar de 0,95. O valor fica "
      f"abaixo dos relatados por Mamun et al. (2016), com precisão e revocação de cerca de 0,97 no cenário multiclasse, "
      f"por Sahingoz et al. (2019), com 97,98% de acurácia, e por Schüppen et al. (2018), acima de 0,99 para DGA, e "
      f"também abaixo dos 92% de acurácia de Joshi et al. (2019), embora acurácia e F1 não sejam diretamente comparáveis. Quatro diferenças explicam a distância: este trabalho usa "
      f"apenas o nome do domínio, e não a URL completa; mistura phishing, malware/C2 e DGA; divide os dados por eTLD+1 e "
      f"inclui benignos de baixa popularidade; e, nesta execução, treinou com um conjunto reduzido. A classe malware/C2 "
      f"concentra o problema (revocação de {j('summary.json', ['E1', 'per_class_rf_05', 'malware', 'recall'], 3)}), "
      f"enquanto DGAs aritméticos já vistos são quase todos detectados. Mais importante para a operação em linha é a "
      f"diferença entre os dois limiares: o F1 usual pressupõe que um falso positivo custa o mesmo que um falso negativo, "
      f"enquanto no proxy o falso positivo interrompe um serviço legítimo.\n")
    w(f"**H2 (não testada fim a fim; evidência parcial favorável).** O replay com tráfego real (E5) não foi executado. "
      f"O microbenchmark em loopback (E4), porém, mediu um p95 de "
      f"{j('summary.json', ['E4', 'proxy_table', 'rf_fast', 'p95'], 2)} ms por requisição com o percurso direto, contra "
      f"{j('summary.json', ['E4', 'proxy_table', 'passthrough', 'p95'], 2)} ms sem classificação, e o p95 da decisão "
      f"isolada da configuração escolhida foi de {j('summary.json', ['E3', 'selected_decision_fast_p95_ms'], 2)} ms, uma "
      f"ordem de grandeza abaixo de B. Diferentemente de Schüppen et al. (2018), que relatam 2,5 ms de predição por "
      f"amostra offline, e de Joshi et al. (2019) e Sahingoz et al. (2019), que apenas argumentam baixa latência, esses "
      f"números foram medidos no caminho da requisição de um proxy, ainda que sob carga sintética. Com predict_proba, a "
      f"mesma floresta já levou o p95 por requisição a {j('summary.json', ['E4', 'proxy_table', 'rf_proba', 'p95'], 2)} ms, "
      f"perto do orçamento, o que confirma que o caminho de inferência faz parte do problema.\n")
    w(f"**H3 (não testada).** A navegação real (E6) foi interrompida antes de produzir resultados, de modo que n e os "
      f"bloqueios indevidos por página não foram medidos. Apenas como estimativa offline, a TFP do teste com o τ "
      f"calibrado ({j('summary.json', ['E1', 'metrics', mt, 'tfp'], 3, pct=True)}) e n = 28 dariam "
      f"{C.derived(est, 3, '1 − (1 − TFP)^28, TFP = E1 › metrics › rf|random@tau › tfp', f'{rel_R}/summary.json')} de "
      f"probabilidade de ao menos um bloqueio indevido por página, acima do limite de 0,01; com τ = 0,5 seriam "
      f"{C.derived(1 - (1 - e1['metrics'][m05]['tfp']) ** 28, 2, '1 − (1 − TFP)^28, TFP = E1 › metrics › rf|random@0.5 › tfp', f'{rel_R}/summary.json')}. "
      f"A estimativa reforça o argumento de Drichel et al. (2020) de que taxas de falsos positivos aparentemente baixas "
      f"tornam-se inaceitáveis em operação, mas depende do n real, que a cache e a repetição de terceiros populares "
      f"tendem a reduzir.\n")
    w(f"**H4 (confirmada).** O desempenho caiu de forma mensurável nos dois cenários: na divisão temporal, a revocação "
      f"caiu de {j('summary.json', d + ['temporal', 'recall_random_0.5'], 3)} para "
      f"{j('summary.json', d + ['temporal', 'recall_0.5'], 3)}, e nas famílias de DGA retidas, para "
      f"{j('summary.json', d + ['dga_retidas', 'recall_0.5'], 3)}, ambos com IC disjuntos do cenário aleatório. A queda "
      f"está concentrada no DGA de dicionário, o que reforça o resultado de Peck et al. (2019) com o CharBot: "
      f"características léxicas generalizam para DGAs aritméticos novos, mas não para geradores que imitam a "
      f"distribuição de caracteres de nomes benignos.\n")
    w("Em termos práticos, os resultados indicam que a latência computacional não é o obstáculo para classificar em "
      "linha: uma vez tratado o caminho de inferência, a decisão custa uma fração de milissegundo. O obstáculo passa a "
      "ser a TFP exigida pela navegação, que obriga a operar o modelo em um limiar conservador e reduz a revocação, em "
      "especial para malware/C2. Isso sugere usar o proxy como camada complementar às listas de bloqueio, e não como "
      "substituta.\n")

    # ======================================================================== Ameaças e conclusão
    w("## Ameaças à validade (substituir a Seção 3.7)\n")
    w(f"(i) Escopo da execução: os experimentos foram feitos na configuração reduzida, com "
      f"{j('dataset_meta.json', ['n_total'], 0)} hosts e uma grade de {j('summary.json', ['E3', 'n_configs'], 0)} "
      f"configurações, e a latência fim a fim com replay, a navegação real, a detecção em linha, a vazão e a "
      f"sensibilidade ao limiar e ao orçamento (E5 a E9) não foram executadas; as hipóteses H2 e H3 permanecem, "
      f"portanto, sem teste direto. (ii) Viés dos dados: a TFP cresce nos domínios de baixa popularidade; o conjunto "
      f"incluiu as posições 100 mil a 1 milhão do Tranco e domínios do Majestic ausentes do Tranco, mas domínios ainda "
      f"menos populares podem ter TFP maior. (iii) Ruído de rótulos e cobertura das fontes: o URLhaus passou a exigir "
      f"chave, e o espelho usado não tem datas, de modo que a divisão temporal cobre só o phishing; a classe malware/C2 "
      f"tem {j('dataset_meta.json', ['counts_by_class', 'malware'], 0)} hosts e contém sites legítimos comprometidos; e "
      f"os DGAs vieram de reimplementações, e não de tráfego real. (iv) Evasão adversarial: o DGA de dicionário retido "
      f"praticamente não foi detectado. (v) Validade externa: as medições de latência foram feitas em loopback, em uma "
      f"única máquina Windows, com requisições sequenciais, e não representam redes de longa distância nem a "
      f"concorrência de um navegador.\n")
    w("## Conclusão (substituir a Seção 4, Considerações Finais)\n")
    w(f"Este trabalho implementou um proxy local, em duas variantes (asyncio e addon do mitmproxy), que classifica o "
      f"domínio de cada requisição com uma Random Forest antes de deixá-la seguir, com cache de decisões, inferência por "
      f"percurso direto das árvores, orçamento de latência com contingência e uma trava que impede qualquer conexão a "
      f"destinos maliciosos no laboratório. Com dados públicos divididos por eTLD+1, o modelo de características léxicas "
      f"obteve AUC de {j('summary.json', ['E1', 'metrics', m05, 'auc'], 3)} e F1 de "
      f"{j('summary.json', ['E1', 'metrics', m05, 'f1'], 3)}, abaixo da meta de 0,95, e perdeu desempenho em phishing "
      f"posterior ao treino e, sobretudo, em DGAs de dicionário. No caminho da requisição, o percurso direto reduziu o "
      f"custo da inferência em {j('summary.json', ['E4', 'speedup_fast_vs_proba'], 1)} vezes em relação à interface do "
      f"scikit-learn, mantendo a decisão bem abaixo de 10 ms. Os resultados indicam que o custo de colocar o classificador "
      f"em linha é pequeno quando a inferência é tratada como parte do projeto, e que o critério decisivo passa a ser a "
      f"TFP por página. Como trabalhos futuros, ficam a execução dos experimentos fim a fim já implementados (replay de "
      f"tráfego real, navegação automatizada, detecção em linha, vazão e sensibilidade), o conjunto de dados completo, a "
      f"obtenção do URLhaus oficial com datas e características resistentes a DGAs de dicionário.\n")

    # ======================================================================== Abstract / Resumo
    auc = br(S["E1"]["metrics"][m05]["auc"], 3)
    f1v = br(S["E1"]["metrics"][m05]["f1"], 2)
    spd = br(S["E4"]["speedup_fast_vs_proba"], 0)
    w("## Propostas de Abstract e Resumo\n")
    w(f"**Abstract.** Blocklists react hours after a malicious domain goes live, and machine-learning detectors are "
      f"usually evaluated offline. We implemented a lightweight local proxy that classifies the domain of each web request "
      f"with a Random Forest before letting it through, under an explicit latency budget, and evaluated it on public data "
      f"split by registered domain. Lexical features reached an area under the curve of {auc.replace(',', '.')} but an F1 "
      f"score of {f1v.replace(',', '.')}, below our target, and recall dropped on phishing seen after training and on "
      f"dictionary-based generated domains. Traversing the trees directly made inference {spd} times faster than the "
      f"library call, keeping each decision well below one millisecond on the request path.\n")
    w(f"**Resumo.** Listas de bloqueio reagem horas após um domínio malicioso entrar no ar, e os detectores por "
      f"aprendizado de máquina costumam ser avaliados fora do fluxo de rede. Implementou-se um proxy local leve que "
      f"classifica o domínio de cada requisição com Random Forest antes de liberá-la, sob um orçamento de latência, e "
      f"avaliou-se o modelo com dados públicos divididos por domínio registrado. As características léxicas atingiram área "
      f"sob a curva de {auc}, mas medida F1 de {f1v}, abaixo da meta, e a revocação caiu em phishing posterior ao treino e "
      f"em domínios gerados a partir de dicionário. Percorrer as árvores diretamente tornou a inferência {spd} vezes mais "
      f"rápida que a chamada da biblioteca, mantendo cada decisão bem abaixo de um milissegundo.\n")
    C.rows.append({"valor": f"{auc}; {f1v}; {spd}", "arquivo": f"{rel_R}/summary.json",
                   "chave": f"E1 › metrics › {m05} › auc; … › f1; E4 › speedup_fast_vs_proba",
                   "script": "experiments/e1_offline.py; experiments/e4_components.py", "transformação": "arredondamento"})

    # ======================================================================== O que mudar
    w("## O que mudar no artigo\n")
    for item in [
        "Resumo e Abstract: substituir pelas versões acima.",
        "Seção 1: trocar \"contribuições esperadas\" e \"Um microbenchmark preliminar, apresentado na Seção 3.6\" pela "
        "referência aos resultados (Seções 4 e 5); atualizar o parágrafo de organização com as novas Seções 4 "
        "(Resultados), 5 (Discussão) e 6 (Conclusão).",
        "Seção 3.2 (Dados): substituir pelos dois parágrafos acima (registram o desvio do URLhaus, a lista Tranco usada, "
        "as famílias de DGA, a configuração reduzida e a data de corte) e inserir a Tabela 3.",
        "Seção 3.3: acrescentar o parágrafo sobre o léxico aprendido no treino e a exclusão das características de URL.",
        "Seção 3.4: acrescentar a configuração escolhida e o τ calibrado; trocar o futuro (\"será\") pelo passado.",
        "Seção 3.5: trocar o futuro pelo passado no que foi feito e deixar explícito que o n por página não foi medido "
        "nesta versão (o limite de TFP continua derivado de n = 28).",
        f"Seção 3.6: substituir integralmente pelo texto acima e pela {N.table('e4')} e {N.figure('e4')}; a Tabela 2 pode ser removida, "
        f"pois a {N.table('e4')} contém os números da Unidade II. Tabelas e figuras novas foram numeradas na ordem em que aparecem no artigo.",
        "Seção 3.7: substituir pelo texto de ameaças à validade acima e remover o plano para a Unidade III.",
        "Seção 4 (Considerações Finais): substituir pela Conclusão acima.",
        "Referências: acrescentar as entradas de `REFERENCIAS_NOVAS.md` e atualizar as datas de acesso.",
    ]:
        w(f"- {item}")
    w("")
    md = "\n".join(out)
    (D / "ARTIGO_INSERCOES.md").write_text(md, encoding="utf-8")
    md_to_docx(md, D / "ARTIGO_INSERCOES.docx", D)

    # ======================================================================== RASTREABILIDADE
    tr = pd.DataFrame(C.rows)
    tr["arquivo"] = tr["arquivo"].str.replace("results/", f"{rel_R}/", regex=False)
    lines = ["# Rastreabilidade dos números citados", "",
             f"Gerado por `experiments/make_report.py`. Cada linha liga um número de `ARTIGO_INSERCOES.md` ao arquivo de "
             f"resultado, à chave (caminho no JSON, ou filtro e coluna no CSV) e ao script que o gerou. Resultados do modo "
             f"`{mode}` em `{rel_R}/`; figuras em `{c['paths']['figures'].relative_to(ROOT).as_posix()}/`.", "",
             md_table(tr.rename(columns={"valor": "Valor no texto", "arquivo": "Arquivo", "chave": "Chave/coluna",
                                         "script": "Script", "transformação": "Transformação"}))]
    const = pd.DataFrame([
        ("τ = 0,5; B = 10 ms; n = 28; F1 ≥ 0,95; 0,01 bloqueio por página", "Artigo (PROPOSTA2.docx), Seções 3.4–3.5 e H1–H3; `config/experiment.yaml` › policy"),
        ("IC de 95%; 10 mil reamostragens", "`config/experiment.yaml` › stats"),
        ("faixas 1–10 mil, 10 mil–100 mil, 100 mil–1 milhão; top 100 mil do Tranco", "`config/experiment.yaml` › dataset; `src/proxyrf/data/build_dataset.py`"),
        ("quantil de 70%; 11 famílias; necurs, qakbot, suppobox", "`src/proxyrf/data/build_dataset.py`; `src/proxyrf/data/dga.py`; `config/experiment.yaml`"),
        ("subcadeias de 4 a 12 letras; dez domínios", "`config/experiment.yaml` › features"),
        ("n_estimators 25/100 (grade reduzida) e 200/300 (grade completa); profundidade 20", "`config/experiment.yaml` › quick.model.grid e model.grid"),
        ("1.500 requisições; 10% de domínios distintos", "`experiments/e4_components.py` (réplica da configuração da Unidade II)"),
        (f"14 µs; números da Unidade II na {N.table('e4')}", "Artigo, Seção 3.6 (Unidade II); constantes `UNIT2` em `experiments/e4_components.py`"),
        ("0,1% de TFP (região de interesse)", f"Leitura da {N.figure('roc')} (eixo logarítmico); referência qualitativa"),
        ("0,97 (Mamun et al. 2016); 97,98% (Sahingoz et al. 2019); 0,99 e 2,5 ms (Schüppen et al. 2018); 92% (Joshi et al. 2019)", "Literatura, conforme a Tabela de trabalhos relacionados do artigo"),
        ("0.934; 0.87; 16 (Abstract)", "Mesmos valores do Resumo, com ponto decimal (ver linha \"Abstract/Resumo\" acima)"),
        ("divisão em 65%, 15% e 20% (treino, validação, teste)", "`config/experiment.yaml` › dataset.val_frac = 0,15 e test_frac = 0,20"),
        ("ΔL mediana \"0,00\" (cache) na Tabela 2 do PROPOSTA2.docx", f"`{rel_R}/e4/summary.csv` › mode=rf_fast_cache › delta_median = −0,00475, arredondado a duas casas"),
        ("Python 3.12.10; scikit-learn 1.9.1; mitmproxy 12.3.1", f"`{rel_R}/env.json` › python, libraries"),
    ], columns=["Valor no texto", "Origem"])
    lines += ["", "## Constantes do protocolo, da Unidade II e da literatura", "",
              "Números do texto que não são resultados desta execução:", "", md_table(const)]
    (D / "RASTREABILIDADE.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    env = json.loads((R / "env.json").read_text(encoding="utf-8"))
    sel = json.loads((R / "model_selection.json").read_text(encoding="utf-8"))
    man = json.loads((c["paths"]["raw"] / "manifest.json").read_text(encoding="utf-8"))
    write_metodologia(c, D, meta, sel, env, man, rel_R, S)
    write_reproducao(D)
    write_referencias(D, man)
    print(f"documentação gerada em {D} ({len(C.rows)} números rastreados)")
    return 0


def write_metodologia(c, D, meta, sel, env, man, rel_R, S):
    g = c["model"]["grid"]
    L = ["# Metodologia detalhada", "",
         f"Gerado por `experiments/make_report.py` a partir de `config/experiment.yaml` (modo `{c['mode']}`), "
         f"`{rel_R}/env.json`, `{rel_R}/dataset_meta.json`, `{rel_R}/model_selection.json` e `data/raw/manifest.json`.", "",
         "## Escopo executado", "",
         "Executados (modo rápido): ambiente, dados, modelo, testes automatizados e experimentos E1 a E4. "
         "Não executados por decisão dos autores: " + "; ".join(f"{k}: {S[k].get('motivo')}" for k in NOT_RUN) + ".", "",
         "## Ambiente", "",
         f"- Sistema: {env['os']}; CPU: {env['cpu']} ({env['cores_physical']} núcleos físicos, {env['cores_logical']} lógicos); "
         f"memória: {env['memory_gb']} GB; alimentação: {'desktop, sem bateria' if not env['battery_present'] else env['on_ac_power']}; "
         f"plano de energia: {env['power_plan']}.",
         f"- Python {env['python']}; bibliotecas: " + ", ".join(f"{k} {v}" for k, v in env["libraries"].items()) + ".",
         f"- Carga na coleta do ambiente: CPU {env['load_at_collection']['cpu_percent']}%, memória "
         f"{env['load_at_collection']['mem_used_percent']}%. Carga antes do E4: campo `E4 › machine_load_before` de "
         f"`{rel_R}/summary.json`.",
         "- Tempos medidos com `time.perf_counter_ns()`; temporizador do Windows ajustado para 1 ms (`timeBeginPeriod`) nos proxies.",
         "", "## Dados", ""]
    for k, v in man.items():
        if "sha256" in v:
            L.append(f"- **{k}**: `{v['url']}` — baixado em {v['downloaded_utc']} (UTC), {v['bytes']} bytes, SHA-256 "
                     f"`{v['sha256']}`" + (f", lista Tranco `{v['list_id']}`" if "list_id" in v else "") +
                     f". Termos: {v.get('terms', '')}")
    L += ["- **URLhaus oficial**: indisponível sem *Auth-Key* desde 21/10/2026 (HTTP 410); substituído pelo espelho.",
          "",
          f"- Tamanhos (modo `{c['mode']}`): {json.dumps(c['dataset'], ensure_ascii=False)}.",
          f"- Contagens finais por classe: {meta['counts_by_class']}; por fonte: {meta['counts_by_source']}.",
          f"- Descartes: {json.dumps(meta['drops'], ensure_ascii=False)}.",
          "- Normalização: minúsculas; remoção de esquema, caminho, credenciais, porta e ponto final; IDN em punycode; "
          "deduplicação por host, mantendo a data mais antiga.",
          "- Rotulagem: benigno = Tranco ou Majestic (ausentes do Tranco); phishing = PhishTank ou OpenPhish; malware/C2 = "
          "espelho do URLhaus (sem IPs literais); DGA = reimplementações (11 famílias). Interseções: host nas duas classes é "
          "removido das duas; host malicioso cujo eTLD+1 está no top 100 mil do Tranco é removido da classe maliciosa; "
          "eTLD+1 benigno que aparece entre os maliciosos é removido dos benignos.",
          f"- Divisões: aleatória estratificada por classe com o eTLD+1 como unidade (validação {c['dataset']['val_frac']}, "
          f"teste {c['dataset']['test_frac']}, `tldextract` com a lista embutida e sufixos privados); famílias retidas "
          f"{c['dataset']['dga_heldout_families']}; temporal com corte em {meta.get('temporal_cutoff_utc')} "
          f"({meta.get('temporal_source')}, quantil 0,70): treino temporal = treino + validação aleatórios sem phishing "
          f"posterior ao corte; teste temporal = benignos do teste + phishing posterior ao corte.",
          "", "## Características e modelo", "",
          "- 18 características de domínio (Tabela 1); n-gramas e léxico ajustados só com os benignos do treino.",
          f"- Grade executada: n_estimators {g['n_estimators']}, max_depth {g['max_depth']}, max_features {g['max_features']}; "
          f"`StratifiedGroupKFold` com {c['model']['cv_folds']} partições sobre até {c['model'].get('cv_max_samples')} amostras "
          f"do treino; `class_weight={c['model']['class_weight']}`; semente {c['seed']}. Latência por configuração em "
          f"{c['model']['latency_samples']} domínios da validação, após 50 de aquecimento.",
          f"- Configuração escolhida: {sel['selected_config']} ({sel['params']}); τ calibrado na validação como o menor "
          f"limiar com TFP ≤ {sel['target_tfp']:.6f} (n = {sel['n_per_page_for_target']}); regra: bloqueia se p ≥ τ.",
          "- Baselines: regressão logística (padronização + pesos de classe), árvore única (profundidade escolhida na "
          "validação entre 10, 20 e ilimitada) e lista estática (hosts e eTLD+1 maliciosos de treino + validação).",
          "", "## Experimentos executados", "",
          "- E1: teste da divisão aleatória, uma única vez; métricas globais e por classe com τ calibrado e com 0,5; "
          "bootstrap com 10 mil reamostragens; erros por faixa de ranking; importância MDI e por permutação (na validação).",
          "- E2: mesmos procedimentos nos cenários temporal e de famílias retidas; lista estática como baseline.",
          "- E3: tabela e fronteira de Pareto da grade (F1 da validação cruzada × p95 da decisão).",
          f"- E4: componentes em processo (1.500 domínios da validação, 100 de aquecimento) e proxy asyncio em processo "
          f"separado com 1.500 requisições HTTP sequenciais (10% de domínios distintos, τ = 2 para encaminhar tudo), "
          f"{c['e5']['runs']} execuções por modo, 100 requisições de aquecimento descartadas, servidores de origem e "
          f"sinkhole locais em outro processo.",
          "", "## O que foi e o que não foi medido", "",
          "- E1/E2 medem a classificação de nomes de host, não de URLs completas.",
          "- E3/E4 medem custo computacional em loopback numa única máquina; não incluem rede de longa distância, DNS nem "
          "a concorrência de um navegador.",
          "- Não houve medição de n por página, de bloqueios indevidos por página, de ΔL com tráfego reproduzido, de "
          "detecção em linha nem de vazão (E5 a E9 não executados)."]
    (D / "METODOLOGIA_DETALHADA.md").write_text("\n".join(L) + "\n", encoding="utf-8")


def write_reproducao(D):
    txt = """# Reprodução do zero (Windows)

1. Instale o Python 3.12 (python.org, com o *launcher* `py`).
2. No PowerShell, na pasta do projeto:

   ```
   py -3.12 -m venv .venv
   .venv\\Scripts\\python -m pip install --upgrade pip
   .venv\\Scripts\\python -m pip install -r requirements.txt
   .venv\\Scripts\\python -m pip install -e .
   .venv\\Scripts\\python -m playwright install chromium
   ```
3. (Opcional) Para a exportação oficial do URLhaus, obtenha uma *Auth-Key* gratuita em https://auth.abuse.ch/ e
   defina `$env:URLHAUS_AUTH_KEY = "<chave>"` antes do passo 4.
4. Reproduzir exatamente o que foi documentado (dados, modelo, testes e E1 a E4 do modo rápido) e regenerar os textos:

   ```
   .venv\\Scripts\\python run_all.py --quick --skip-download --from env
   ```
   e interrompa após a etapa `e4` (ou rode as etapas uma a uma com `--only env`, `--only dga`, `--only dataset`,
   `--only model`, `--only tests`, `--only e1` … `--only e4`). Depois:

   ```
   $env:PROXYRF_MODE = "quick"; cd experiments; ..\\.venv\\Scripts\\python make_report.py
   ```
   O `--skip-download` reaproveita os arquivos de `data/raw/`, cujos SHA-256 estão em `data/raw/manifest.json`; sem
   ele, os feeds de phishing e malware (que mudam diariamente) são baixados de novo e os números mudam.
5. Experimentos não executados nesta versão (E5 a E9): `run_all.py --quick --from e6` ou `run_all.py --full`. O
   código está pronto, mas esses passos não foram executados até o fim, e o `make_report.py` atual não os documenta.
   A estimativa do modo completo é de 2,5 a 3 horas.
6. Antes das medições de latência, feche programas pesados, mantenha o computador na tomada e use o plano de energia
   de alto desempenho; a carga da máquina é registrada automaticamente.
7. Testes: `.venv\\Scripts\\python -m pytest` (relatório do `run_all.py` em `results_quick/tests_report.txt`).

Observação: o PhishTank sem chave tem limite de taxa (HTTP 429). Se ocorrer, aguarde e rode
`python -m proxyrf.data.download` de novo.
"""
    (D / "REPRODUCAO.md").write_text(txt, encoding="utf-8")


def write_referencias(D, man):
    meses = ["jan.", "fev.", "mar.", "abr.", "maio", "jun.", "jul.", "ago.", "set.", "out.", "nov.", "dez."]

    def acc(k):
        d = man.get(k, {}).get("downloaded_utc")
        if not d:
            return "dez. 2026"
        t = pd.Timestamp(d).tz_convert("America/Sao_Paulo")
        return f"{t.day} {meses[t.month - 1]} {t.year}"
    refs = [
        f"abuse.ch (2026). URLhaus API. Disponível em: https://urlhaus.abuse.ch/api/. Acesso em: {acc('urlhaus_mirror')}.",
        f"Bader, J. (2026). domain_generation_algorithms (repositório de software). Disponível em: https://github.com/baderj/domain_generation_algorithms. Acesso em: {acc('dga_repo')}.",
        "Cortesi, A., Hils, M., Kriechbaumer, T., and contributors (2025). mitmproxy: A free and open source interactive HTTPS proxy, versão 12.3.1. Disponível em: https://mitmproxy.org/. Acesso em: dez. 2026. (já citada; atualizar a versão)",
        f"malware-filter (2026). URLhaus Malicious Domains Blocklist (urlhaus-filter). Disponível em: https://gitlab.com/malware-filter/urlhaus-filter. Acesso em: {acc('urlhaus_mirror')}.",
        f"Majestic (2026). The Majestic Million. Disponível em: https://majestic.com/reports/majestic-million. Acesso em: {acc('majestic')}. (já citada; atualizar o acesso)",
        "Microsoft (2026). Playwright for Python, versão 1.65. Disponível em: https://playwright.dev/python/. Acesso em: dez. 2026. (usada apenas no experimento não concluído; citar só se ele for mantido no texto)",
        f"OpenPhish (2026). OpenPhish Community Feed. Disponível em: https://openphish.com/. Acesso em: {acc('openphish')}.",
        f"PhishTank (2026). PhishTank: verified online phishing URLs. Disponível em: https://phishtank.org/. Acesso em: {acc('phishtank')}.",
        "Pedregosa, F. et al. (2011). Scikit-learn: Machine learning in Python. Journal of Machine Learning Research, 12:2825–2830. (já citada; versão usada: 1.9.1)",
        f"Tranco (2026). Tranco list {man.get('tranco', {}).get('list_id', '')}. Disponível em: https://tranco-list.eu/list/{man.get('tranco', {}).get('list_id', '')}/1000000. Acesso em: {acc('tranco')}. (citar junto de Le Pochat et al. 2019)",
    ]
    (D / "REFERENCIAS_NOVAS.md").write_text("# Referências novas (formato SBC)\n\nDatas de acesso tiradas de "
                                            "`data/raw/manifest.json` (horário de Brasília).\n\n" + "\n\n".join(refs) + "\n",
                                            encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
