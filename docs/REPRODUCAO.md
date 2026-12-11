# Reprodução do zero (Windows)

1. Instale o Python 3.12 (python.org, com o *launcher* `py`).
2. No PowerShell, na pasta do projeto:

   ```
   py -3.12 -m venv .venv
   .venv\Scripts\python -m pip install --upgrade pip
   .venv\Scripts\python -m pip install -r requirements.txt
   .venv\Scripts\python -m pip install -e .
   .venv\Scripts\python -m playwright install chromium
   ```
3. (Opcional) Para a exportação oficial do URLhaus, obtenha uma *Auth-Key* gratuita em https://auth.abuse.ch/ e
   defina `$env:URLHAUS_AUTH_KEY = "<chave>"` antes do passo 4.
4. Reproduzir exatamente o que foi documentado (dados, modelo, testes e E1 a E4 do modo rápido) e regenerar os textos:

   ```
   .venv\Scripts\python run_all.py --quick --skip-download --from env
   ```
   e interrompa após a etapa `e4` (ou rode as etapas uma a uma com `--only env`, `--only dga`, `--only dataset`,
   `--only model`, `--only tests`, `--only e1` … `--only e4`). Depois:

   ```
   $env:PROXYRF_MODE = "quick"; cd experiments; ..\.venv\Scripts\python make_report.py
   ```
   O `--skip-download` reaproveita os arquivos de `data/raw/`, cujos SHA-256 estão em `data/raw/manifest.json`; sem
   ele, os feeds de phishing e malware (que mudam diariamente) são baixados de novo e os números mudam.
5. Experimentos não executados nesta versão (E5 a E9): `run_all.py --quick --from e6` ou `run_all.py --full`. O
   código está pronto, mas esses passos não foram executados até o fim, e o `make_report.py` atual não os documenta.
   A estimativa do modo completo é de 2,5 a 3 horas.
6. Antes das medições de latência, feche programas pesados, mantenha o computador na tomada e use o plano de energia
   de alto desempenho; a carga da máquina é registrada automaticamente.
7. Testes: `.venv\Scripts\python -m pytest` (relatório do `run_all.py` em `results_quick/tests_report.txt`).

Observação: o PhishTank sem chave tem limite de taxa (HTTP 429). Se ocorrer, aguarde e rode
`python -m proxyrf.data.download` de novo.
