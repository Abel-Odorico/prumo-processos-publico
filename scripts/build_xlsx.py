#!/usr/bin/env python3
"""Gera o Excel do mapeamento (tabelas e matriz de cargos) a partir de process-data.json, só com a biblioteca padrão.

Abas: Resumo, AS IS, TO BE, Cargos (matriz), Lacunas, Melhorias, Plano de Ação, Riscos, Indicadores, Comunicação,
Portões, Regras, Decisões, Live (se houver) e as análises de gestão, segurança e maturidade de IA. Oculta só dados sensíveis (sensiveis.py).

Uso: python3 build_xlsx.py process-data.json saida.xlsx [--mostrar-sensiveis]
"""
import json
import re
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).resolve().parent))
from export_tables import sheets  # noqa: E402
from sensiveis import mask_process  # noqa: E402

FIXED_DATE = (2026, 1, 1, 0, 0, 0)
BAD_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def col_name(n):
    s = ""
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def sheet_name(name, used):
    base = re.sub(r"[\[\]\*\?/\\:]", " ", name)[:31] or "Aba"
    n, out = 2, base
    while out in used:
        out = f"{base[:28]} {n}"
        n += 1
    used.add(out)
    return out


def sheet_xml(rows):
    widths = [min(60, max(10, max((len(str(r[c])) for r in rows if c < len(r)), default=10) + 2)) for c in range(max(len(r) for r in rows))]
    cols = "".join(f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths))
    body = []
    for ri, row in enumerate(rows, 1):
        cells = "".join(
            f'<c r="{col_name(ci)}{ri}" s="{1 if ri == 1 else 0}" t="inlineStr"><is><t xml:space="preserve">{escape(BAD_XML.sub("", str(v)))}</t></is></c>'
            for ci, v in enumerate(row, 1)
        )
        body.append(f'<row r="{ri}">{cells}</row>')
    last = f"{col_name(len(widths))}{len(rows)}"
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
        f"<cols>{cols}</cols><sheetData>{''.join(body)}</sheetData><autoFilter ref=\"A1:{last}\"/></worksheet>"
    )


STYLES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
    '<fonts count="2"><font><sz val="11"/><color rgb="FF0B1F3B"/><name val="Inter"/></font><font><b/><sz val="11"/><color rgb="FFFAF8F5"/><name val="Inter"/></font></fonts>'
    '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF0B1F3B"/></patternFill></fill></fills>'
    '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
    '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf></cellXfs>'
    "</styleSheet>"
)


def write_xlsx(path, tabs):
    used = set()
    names = [sheet_name(n, used) for n, _ in tabs]
    ct = "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in range(1, len(tabs) + 1))
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' + ct + "</Types>",
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' + "".join(f'<sheet name="{escape(n)}" sheetId="{i}" r:id="rId{i}"/>' for i, n in enumerate(names, 1)) + "</sheets></workbook>",
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + "".join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in range(1, len(tabs) + 1)) + f'<Relationship Id="rId{len(tabs) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml": STYLES,
    }
    for i, (_, rows) in enumerate(tabs, 1):
        files[f"xl/worksheets/sheet{i}.xml"] = sheet_xml(rows)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            info = zipfile.ZipInfo(name, FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, text.encode("utf-8"))
    return names


def self_test():
    import tempfile
    import xml.dom.minidom

    tabs = [("Resumo", [["Campo", "Valor"], ["A & B", "x <y>"]]), ("AS IS", [["ID"], ["A1"]])]
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "t.xlsx"
        write_xlsx(out, tabs)
        with zipfile.ZipFile(out) as z:
            for n in z.namelist():
                xml.dom.minidom.parseString(z.read(n))
            assert "xl/worksheets/sheet2.xml" in z.namelist() and b"A &amp; B" in z.read("xl/worksheets/sheet1.xml")
    print("OK: self-test build_xlsx")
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
    names = write_xlsx(args[1], sheets(data))
    print(f"OK: {args[1]} ({len(names)} abas; ocultado: {resumo})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
