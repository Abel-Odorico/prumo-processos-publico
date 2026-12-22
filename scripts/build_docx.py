#!/usr/bin/env python3
"""Gera o Word do mapeamento (melhorias, Plano de Ação, PIP, playbook e análises de gestão, segurança e maturidade de IA) a partir de process-data.json, só com a biblioteca padrão.

Oculta só dados sensíveis (sensiveis.py).

Uso: python3 build_docx.py process-data.json saida.docx [--mostrar-sensiveis]
"""
import json
import re
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).resolve().parent))
from export_tables import (  # noqa: E402
    COMM_COLS, DECISION_COLS, GATE_COLS, IMPR_COLS, KPI_COLS, RISK_COLS, ROLE_COLS, RULE_COLS, SUCCESS_FIELDS, TASK_COLS, analise_tabelas, cell, pip_tasks, table,
)
from sensiveis import mask_process  # noqa: E402

FIXED_DATE = (2026, 1, 1, 0, 0, 0)
BAD_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
SHORT_ROLES = [c for c in ROLE_COLS if c[0] in ("id", "name", "kind", "mission", "reportsTo", "receives", "does", "delivers", "reviewer", "asisStatus", "tobeStatus")]
SHORT_IMPR = [c for c in IMPR_COLS if c[0] in ("id", "priority", "title", "problem", "action", "owner", "term", "indicator", "status")]


def t(text):
    return escape(BAD_XML.sub("", str(text)))


def para(text, style=None, bold=False):
    ppr = f'<w:pPr><w:pStyle w:val="{style}"/></w:pPr>' if style else ""
    rpr = "<w:rPr><w:b/></w:rPr>" if bold else ""
    return f'<w:p>{ppr}<w:r>{rpr}<w:t xml:space="preserve">{t(text)}</w:t></w:r></w:p>'


def tbl(rows):
    if len(rows) < 2:
        return para("Nenhum registro ainda.")
    ncol = len(rows[0])
    w = 9000 // ncol

    def row(values, head):
        shade = '<w:shd w:val="clear" w:color="auto" w:fill="0B1F3B"/>' if head else ""
        run = "<w:rPr><w:b/><w:color w:val=\"FAF8F5\"/><w:sz w:val=\"16\"/></w:rPr>" if head else '<w:rPr><w:sz w:val="16"/></w:rPr>'
        cells = "".join(f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{shade}</w:tcPr><w:p><w:r>{run}<w:t xml:space="preserve">{t(v)}</w:t></w:r></w:p></w:tc>' for v in values)
        return f'<w:tr>{"<w:trPr><w:tblHeader/></w:trPr>" if head else ""}{cells}</w:tr>'

    borders = "".join(f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="D4C4B0"/>' for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for _ in range(ncol))
    return f'<w:tbl><w:tblPr><w:tblW w:w="0" w:type="auto"/><w:tblBorders>{borders}</w:tblBorders><w:tblLayout w:type="autofit"/></w:tblPr><w:tblGrid>{grid}</w:tblGrid>' + row(rows[0], True) + "".join(row(r, False) for r in rows[1:]) + "</w:tbl>" + para("")


STYLES = (
    f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles {NS}>'
    '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Inter" w:hAnsi="Inter" w:cs="Inter"/><w:color w:val="0B1F3B"/><w:sz w:val="20"/></w:rPr></w:rPrDefault></w:docDefaults>'
    '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:pPr><w:spacing w:after="120"/></w:pPr></w:style>'
    '<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:rPr><w:rFonts w:ascii="Manrope" w:hAnsi="Manrope"/><w:b/><w:color w:val="0B1F3B"/><w:sz w:val="40"/></w:rPr></w:style>'
    '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="320" w:after="120"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:rFonts w:ascii="Manrope" w:hAnsi="Manrope"/><w:b/><w:color w:val="0A4D5C"/><w:sz w:val="30"/></w:rPr></w:style>'
    '<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="200" w:after="80"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:rFonts w:ascii="Manrope" w:hAnsi="Manrope"/><w:b/><w:color w:val="B85C4E"/><w:sz w:val="24"/></w:rPr></w:style>'
    "</w:styles>"
)


def body_for(data):
    p, pb, pip = data.get("process") or {}, data.get("playbook") or {}, data.get("pip") or {}
    out = [para(p.get("name") or "Processo", "Title")]
    for label, key in (("Objetivo", "objective"), ("Responsável", "owner"), ("Escopo", "scope")):
        if p.get(key):
            out.append(para(f"{label}: {p[key]}"))
    sc = p.get("success") if isinstance(p.get("success"), dict) else {}
    sc_rows = [[label, cell(sc.get(key))] for key, label in SUCCESS_FIELDS if sc.get(key)]
    if sc_rows:
        out += [para("Critérios de sucesso do mapeamento e redesenho", "Heading1"), tbl([["Dimensão", "Definição"]] + sc_rows)]
    out += [para("Melhorias", "Heading1"), tbl(table(data.get("improvements"), SHORT_IMPR))]
    out += [para("Plano de Ação", "Heading1"), tbl(table(pip_tasks(data), TASK_COLS))]
    out.append(para("PIP: Plano de Implantação do Processo", "Heading1"))
    if pip.get("objective"):
        out.append(para(f"Objetivo: {pip['objective']}"))
    out += [para("Riscos", "Heading2"), tbl(table(pip.get("risks"), RISK_COLS)), para("Indicadores", "Heading2"), tbl(table(pip.get("kpis"), KPI_COLS)), para("Comunicação", "Heading2"), tbl(table(pip.get("communication"), COMM_COLS))]
    if pip.get("acceptance"):
        out += [para("Critério de aceite", "Heading2"), para(cell(pip["acceptance"]))]
    out.append(para(f"Playbook (versão {pb.get('version') or '1.0'}, {pb.get('updated') or 'data a confirmar'})", "Heading1"))
    if pb.get("owner"):
        out.append(para(f"Dono do playbook: {pb['owner']}"))
    out += [para("Cargos", "Heading2"), tbl(table(data.get("roles"), SHORT_ROLES)), para("Aprovação humana obrigatória", "Heading2"), tbl(table(pb.get("gates"), GATE_COLS)),
            para("Regras de operação", "Heading2"), tbl(table(pb.get("rules"), RULE_COLS)), para("Registro de decisões", "Heading2"), tbl(table(pb.get("decisions"), DECISION_COLS))]
    try:
        tabs, aviso = analise_tabelas(data)
    except Exception as e:  # análise nunca derruba o Word
        tabs, aviso = [], f"Análises não geradas: {e}"
    if tabs:
        out += [para("Gestão, segurança e maturidade de IA", "Heading1"), para(aviso)]
        for nome, linhas in tabs:
            out += [para(nome, "Heading2"), tbl(linhas)]
    return "".join(out)


def write_docx(path, data):
    doc = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document {NS}><w:body>' + body_for(data)
           + '<w:sectPr><w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/><w:pgMar w:top="1000" w:right="1000" w:bottom="1000" w:left="1000"/></w:sectPr></w:body></w:document>')
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/_rels/document.xml.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        "word/styles.xml": STYLES,
        "word/document.xml": doc,
    }
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            info = zipfile.ZipInfo(name, FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, text.encode("utf-8"))


def self_test():
    import tempfile
    import xml.dom.minidom

    data = {"process": {"name": "A & B"}, "improvements": [{"id": "M1", "title": "x <y>"}], "roles": [{"id": "R1", "name": "Ana"}]}
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "t.docx"
        write_docx(out, data)
        with zipfile.ZipFile(out) as z:
            for n in z.namelist():
                xml.dom.minidom.parseString(z.read(n))
            assert b"A &amp; B" in z.read("word/document.xml") and b"<w:tbl>" in z.read("word/document.xml")
    print("OK: self-test build_docx")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) != 2:
        print(__doc__)
        return 1
    src = Path(args[0])
    data, resumo = mask_process(json.loads(src.read_text(encoding="utf-8")), src.parent, enabled="--mostrar-sensiveis" not in argv)
    Path(args[1]).parent.mkdir(parents=True, exist_ok=True)
    write_docx(args[1], data)
    print(f"OK: {args[1]} (ocultado: {resumo})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
