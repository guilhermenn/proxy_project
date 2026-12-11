"""Infraestrutura da documentação: registro de citações numéricas (rastreabilidade), formatação pt-BR,
numeração de tabelas e figuras e conversão do Markdown gerado para .docx (python-docx)."""
from __future__ import annotations

import json
import math
import re
from pathlib import Path

import pandas as pd

SCRIPT_OF = {
    "summary.json:E1": "experiments/e1_offline.py", "summary.json:E2": "experiments/e2_generalization.py",
    "summary.json:E3": "experiments/e3_pareto.py", "summary.json:E4": "experiments/e4_components.py",
    "summary.json:E5": "experiments/e5_replay.py", "summary.json:E6": "experiments/e6_browsing.py",
    "summary.json:E7": "experiments/e7_online_detection.py", "summary.json:E8": "experiments/e8_throughput.py",
    "summary.json:E9": "experiments/e9_sensitivity.py",
    "e1/": "experiments/e1_offline.py", "e2/": "experiments/e2_generalization.py", "e3/": "src/proxyrf/model.py",
    "e4/": "experiments/e4_components.py", "e5/": "experiments/e5_replay.py", "e6/": "experiments/e6_browsing.py",
    "e7/": "experiments/e7_online_detection.py", "e8/": "experiments/e8_throughput.py",
    "e9/": "experiments/e9_sensitivity.py", "dataset_meta.json": "src/proxyrf/data/build_dataset.py",
    "dataset_stats.csv": "src/proxyrf/data/build_dataset.py", "model_selection.json": "src/proxyrf/model.py",
    "env.json": "src/proxyrf/envinfo.py", "manifest.json": "src/proxyrf/data/download.py",
    "e3/summary.csv": "experiments/e3_pareto.py",
}


def br(v, nd=2, pct=False, sign=False) -> str:
    """Formata número no padrão brasileiro (vírgula decimal, ponto de milhar)."""
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return "n/d"
    x = float(v) * (100 if pct else 1)
    s = f"{x:+,.{nd}f}" if sign else f"{x:,.{nd}f}"
    s = s.replace(",", "§").replace(".", ",").replace("§", ".")
    return s + ("%" if pct else "")


def brint(v) -> str:
    return br(v, 0)


class Cite:
    """Lê valores de results/ e registra cada número inserido no texto (arquivo, chave, script)."""

    def __init__(self, results: Path, raw_dir: Path | None = None, processed: Path | None = None):
        self.results = results
        self.raw_dir = raw_dir
        self.processed = processed
        self.rows: list[dict] = []
        self._json: dict = {}

    def _load_json(self, rel: str):
        if rel not in self._json:
            if rel == "manifest.json" and self.raw_dir:
                p = self.raw_dir / rel
            else:
                p = self.results / rel
            self._json[rel] = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        return self._json[rel]

    def raw(self, rel: str, keys: list):
        d = self._load_json(rel)
        for k in keys:
            if isinstance(d, dict):
                d = d.get(k)
            elif isinstance(d, list) and isinstance(k, int) and k < len(d):
                d = d[k]
            else:
                return None
        return d

    def _script(self, rel: str, keys) -> str:
        if rel == "summary.json" and keys:
            return SCRIPT_OF.get(f"summary.json:{keys[0]}", "?")
        if rel in SCRIPT_OF:
            return SCRIPT_OF[rel]
        for pre, sc in SCRIPT_OF.items():
            if rel.startswith(pre):
                return sc
        return "?"

    def _log(self, text, rel, key, transform=""):
        self.rows.append({"valor": text, "arquivo": f"results/{rel}" if rel != "manifest.json" else "data/raw/manifest.json",
                          "chave": key, "script": self._script(rel, key.split(" › ") if rel == "summary.json" else []),
                          "transformação": transform})

    def j(self, rel: str, keys: list, nd=2, pct=False, sign=False, fmt=None, transform="") -> str:
        v = self.raw(rel, keys)
        text = fmt(v) if fmt else (brint(v) if nd == 0 else br(v, nd, pct, sign))
        self._log(text, rel, " › ".join(map(str, keys)), transform or ("×100" if pct else ""))
        return text

    def csv(self, rel: str, where: dict, col: str, nd=2, pct=False, sign=False, scale=1.0, transform="") -> str:
        df = pd.read_csv(self.results / rel)
        for k, v in where.items():
            df = df[df[k].astype(str) == str(v)]
        v = df[col].iloc[0] if len(df) else None
        if v is not None and scale != 1.0:
            v = float(v) * scale
        text = brint(v) if nd == 0 else br(v, nd, pct, sign)
        cond = ", ".join(f"{k}={v}" for k, v in where.items())
        self._log(text, rel, f"[{cond}] › {col}", transform or (f"×{scale:g}" if scale != 1.0 else "") +
                  (" ×100" if pct else ""))
        return text

    def val(self, rel: str, where: dict, col: str):
        df = pd.read_csv(self.results / rel)
        for k, v in where.items():
            df = df[df[k].astype(str) == str(v)]
        return None if df.empty or pd.isna(df[col].iloc[0]) else float(df[col].iloc[0])

    def derived(self, value, nd, description: str, sources: str, pct=False, sign=False) -> str:
        text = br(value, nd, pct, sign)
        self.rows.append({"valor": text, "arquivo": sources, "chave": "(derivado)", "script":
                          "experiments/make_report.py", "transformação": description})
        return text

    def table_entry(self, label: str, rel: str, cols: str, script: str | None = None):
        self.rows.append({"valor": f"{label} (todas as células)", "arquivo": f"results/{rel}", "chave": cols,
                          "script": script or self._script(rel, []), "transformação": "formatação pt-BR"})


class Numbering:
    def __init__(self, first_table=3, first_figure=2):
        self.t, self.f = first_table, first_figure
        self.tables, self.figures = {}, {}

    def table(self, key):
        if key not in self.tables:
            self.tables[key] = self.t
            self.t += 1
        return f"Tabela {self.tables[key]}"

    def figure(self, key):
        if key not in self.figures:
            self.figures[key] = self.f
            self.f += 1
        return f"Figura {self.figures[key]}"


def md_table(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    lines = ["| " + " | ".join(cols) + " |", "|" + "|".join(["---"] * len(cols)) + "|"]
    for _, r in df.iterrows():
        lines.append("| " + " | ".join(str(v) for v in r.values) + " |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------- Markdown -> DOCX
def _add_runs(par, text: str):
    """Negrito (**x**) e itálico (*x*) simples."""
    tokens = re.split(r"(\*\*[^*]+\*\*|\*[^*]+\*)", text)
    for t in tokens:
        if not t:
            continue
        if t.startswith("**") and t.endswith("**"):
            par.add_run(t[2:-2]).bold = True
        elif t.startswith("*") and t.endswith("*") and len(t) > 2:
            par.add_run(t[1:-1]).italic = True
        else:
            par.add_run(t)


def md_to_docx(md_text: str, out: Path, base_dir: Path) -> None:
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Cm, Pt
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name = "Times New Roman"
    st.font.size = Pt(12)
    lines = md_text.splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("#"):
            level = len(ln) - len(ln.lstrip("#"))
            doc.add_heading(ln.lstrip("#").strip(), level=min(level, 4))
        elif ln.startswith("!["):
            m = re.match(r"!\[[^\]]*\]\(([^)]+)\)", ln)
            if m:
                p = (base_dir / m.group(1)).resolve()
                if p.exists():
                    doc.add_picture(str(p), width=Cm(15))
                    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
        elif ln.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                if not re.match(r"^\|[\s\-:|]+\|$", lines[i]):
                    rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            if rows:
                t = doc.add_table(rows=len(rows), cols=len(rows[0]))
                t.style = "Table Grid"
                for r, row in enumerate(rows):
                    for cidx, cell in enumerate(row[:len(rows[0])]):
                        cc = t.cell(r, cidx)
                        cc.text = ""
                        run = cc.paragraphs[0].add_run(cell.replace("**", ""))
                        run.font.size = Pt(9)
                        run.bold = (r == 0)
            continue
        elif ln.startswith("- ") or re.match(r"^\d+\. ", ln):
            p = doc.add_paragraph(style="List Bullet" if ln.startswith("- ") else "List Number")
            _add_runs(p, re.sub(r"^(- |\d+\. )", "", ln))
        elif ln.startswith("> "):
            p = doc.add_paragraph()
            _add_runs(p, ln[2:])
            p.paragraph_format.left_indent = Cm(1)
        elif ln.strip():
            p = doc.add_paragraph()
            _add_runs(p, ln)
            if ln.startswith("Tabela ") or ln.startswith("Figura ") or ln.startswith("**Tabela") or ln.startswith("**Figura"):
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            else:
                p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        i += 1
    doc.save(out)
