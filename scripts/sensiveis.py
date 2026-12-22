#!/usr/bin/env python3
"""Oculta só dados sensíveis (CPF, CNPJ, RG, e-mail, telefone, endereço, conta, cartão, chave pix,
valores de clientes, nomes de clientes e segredos) em textos e em process-data.json.

Todo o resto do conteúdo continua inteiro. Cada dado vira um marcador legível, por exemplo «CPF oculto»
(sem colchetes, para não quebrar o texto do fluxo Mermaid).

Uso:
  python3 sensiveis.py entrada.json saida.json        # oculta num JSON
  python3 sensiveis.py --texto arquivo.txt            # imprime o texto com ocultação
  python3 sensiveis.py --self-test

Nomes de pessoas: o script acha o nome que vem depois de «cliente», «titular», «correntista», «Sr.», «Sra.»
ou «nome:» e oculta o mesmo nome no resto do texto. Para nomes fora desse padrão, liste um por linha em
`sensiveis.txt` (na pasta do processo) ou no campo `process.sensitiveNames` do JSON.
Limite: nome solto sem esse padrão e sem lista não é detectado; imagens não são alteradas (marque a captura
com `"sensitive": true` para o painel não embuti-la).
"""
import json
import re
import sys
from collections import Counter
from pathlib import Path

SKIP_KEYS = {
    "id", "file", "refs", "liveRef", "activityId", "dependsOn", "createdAt", "due", "startedAt", "endedAt",
    "updated", "date", "runningSince", "sensitive", "sensitiveNames", "version", "kind", "state", "status",
    "captureRefs", "asisIds", "tobeIds", "eliminatesSteps", "activityIds", "toolIds", "category", "action", "phase",
    "approvals", "itemId", "resolved", "clientLogo",
}
CLIENT_WORDS = re.compile(r"(?i)\b(cliente|correntista|titular|saldo|extrato)s?\b")
GENERIC = {"pessoa", "física", "fisica", "jurídica", "juridica", "final", "inter", "pj", "pf", "do", "da", "de", "dos", "das", "e", "que", "com", "sem", "para", "por", "em", "no", "na", "a", "o"}
NAME_AFTER = re.compile(
    r"\b((?i:cliente|correntista|titular|sr\.?|sra\.?|dona?|nome))(\s*[:\-]\s*|\s+)"
    r"((?:[A-ZÁÉÍÓÚÂÊÔÃÕÇ][a-záéíóúâêôãõç]+)(?:\s+(?:d[aeo]s?\s+)?[A-ZÁÉÍÓÚÂÊÔÃÕÇ][a-záéíóúâêôãõç]+){0,3})"
)

SECRET_KV = re.compile(r"(?i)\b(senha|password|token|api[_ -]?key|secret|chave de acesso)\b(\s*[:=]\s*)\S+")
SECRET_RAW = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
CNPJ = re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b")
CPF = re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
RG = re.compile(r"(?i)\bRG\b(\s*[:nº°.]*\s*)[\d.\-xX]{6,}")
PIX = re.compile(r"(?i)\bchave\s+pix\b(\s*[:=]?\s*)\S+")
ACCOUNT = re.compile(r"(?i)\b(ag[êe]ncia|ag\.?|conta(?:\s+corrente|\s+poupan[çc]a)?|c/c)(\s*[:nº°.]*\s*)\d[\d.\-/ ]{2,14}\d")
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
CEP = re.compile(r"\b\d{5}-\d{3}\b")
PHONE = re.compile(r"(?:\+55\s?)?\(\d{2}\)\s?9?\d{4}-?\d{4}|\b\d{2}\s9\d{4}-?\d{4}\b|\b9?\d{4}-\d{4}\b")
ADDRESS = re.compile(r"(?i)\b(rua|av\.?|avenida|alameda|travessa|pra[çc]a|rodovia)\s+[^,;\n]{3,60}(?:,\s*(?:n[º°.]?\s*)?\d+[^;\n]{0,30})?")
MONEY = re.compile(r"\bR\$\s?\d[\d.,]*(?:\s*(?:[kKmMbB]\b|mil(?:h(?:ões|oes|ão|ao))?|bilh(?:ões|oes|ão|ao)))?")


def luhn(digits):
    s, alt = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        s += n
        alt = not alt
    return s % 10 == 0


class Masker:
    def __init__(self, names=()):
        self.names = {n.strip() for n in names if n and n.strip()}
        self.count = Counter()

    def _sub(self, rx, label, text, keep=None):
        def rep(m):
            self.count[label] += 1
            mark = f"«{label} oculto»"
            return m.group(1) + m.group(2) + mark if keep == "kv" else mark
        return rx.sub(rep, text)

    def text(self, s):
        if not isinstance(s, str) or not s.strip():
            return s
        for name in sorted(self.names, key=len, reverse=True):
            if name in s:
                self.count["nome"] += s.count(name)
                s = s.replace(name, "«nome oculto»")

        def found_name(m):
            nm = m.group(3)
            words = nm.split()
            while words and words[-1].lower() in GENERIC:
                words.pop()
            while words and words[0].lower() in GENERIC:
                words.pop(0)
            if not words:
                return m.group(0)
            full = " ".join(words)
            self.names.add(full)
            self.count["nome"] += 1
            return m.group(1) + m.group(2) + "«nome oculto»" + nm[len(full):]

        s = NAME_AFTER.sub(found_name, s)
        for name in sorted(self.names, key=len, reverse=True):
            if name in s:
                self.count["nome"] += s.count(name)
                s = s.replace(name, "«nome oculto»")
        s = self._sub(SECRET_KV, "segredo", s, "kv")
        s = self._sub(SECRET_RAW, "segredo", s)
        s = self._sub(EMAIL, "e-mail", s)
        s = self._sub(CNPJ, "CNPJ", s)
        s = self._sub(CPF, "CPF", s)
        s = RG.sub(lambda m: self._count_ret("RG", "RG «RG oculto»"), s)
        s = PIX.sub(lambda m: self._count_ret("chave pix", "chave pix «chave pix oculta»"), s)
        s = ACCOUNT.sub(lambda m: self._count_ret("conta", f"{m.group(1)} «conta oculta»"), s)
        s = CARD.sub(lambda m: self._count_ret("cartão", "«cartão oculto»") if luhn(re.sub(r"\D", "", m.group(0))) else m.group(0), s)
        s = self._sub(CEP, "CEP", s)
        s = self._sub(PHONE, "telefone", s)
        s = ADDRESS.sub(lambda m: self._count_ret("endereço", f"{m.group(1)} «endereço oculto»"), s)
        if CLIENT_WORDS.search(s):
            s = self._sub(MONEY, "valor", s)
        return s

    def _count_ret(self, label, out):
        self.count[label] += 1
        return out

    def data(self, obj, key=None):
        if key in SKIP_KEYS:
            return obj
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, list):
            return [self.data(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.data(v, k) for k, v in obj.items()}
        return obj

    def summary(self):
        if not self.count:
            return "nenhum dado sensível encontrado"
        return ", ".join(f"{k} {v}" for k, v in sorted(self.count.items()))


def names_for(data, base_dir):
    names = list((data.get("process") or {}).get("sensitiveNames") or [])
    f = Path(base_dir) / "sensiveis.txt"
    if f.is_file():
        names += [x.strip() for x in f.read_text(encoding="utf-8").splitlines() if x.strip() and not x.startswith("#")]
    return names


PII_CATEGORY_PATTERNS = (
    ("Identificação", re.compile(r"(?i)\b(cpf|rg\b|cnh|passaporte|t[íi]tulo de eleitor|nome completo|data de nascimento|dados? pessoa(?:l|is)|titular|correntista|cliente|paciente|aluno|colaborador)\b"), "Médio"),
    ("Contato", re.compile(r"(?i)\b(e-?mail|telefone|celular|whatsapp|whats|endere[çc]o|cep\b|contato)\b"), "Médio"),
    ("Financeiro", re.compile(r"(?i)\b(conta(?:\s+corrente|\s+poupan[çc]a)?|ag[êe]ncia|cart[ãa]o|pix\b|sal[áa]rio|holerite|extrato|saldo|fatura\w*|boleto)\b"), "Alto"),
    ("Corporativo", re.compile(r"(?i)\b(cnpj|raz[ãa]o social|contrato social)\b"), "Baixo"),
    ("Dado Sensível (Art. 5º, II)", re.compile(r"(?i)\b(sa[úu]de|prontu[áa]rio|cid\b|biom[ée]tric\w*|biometria|gen[ée]tic\w*|religi[ãa]o|sindical|filia[çc][ãa]o pol[íi]tica|menor de idade|crian[çc]a)\b"), "Crítico"),
    ("Credenciais", re.compile(r"(?i)\b(senha|password|token|api[_ -]?key|secret|chave de acesso)\b"), "Crítico"),
)


def detect_pii_categories(text: str) -> list[dict]:
    """Identifica categorias LGPD presentes no texto (somente leitura, sem mascarar)."""
    s = str(text or "")
    if not s.strip():
        return []
    found = []
    for cat, rx, level in PII_CATEGORY_PATTERNS:
        hits = rx.findall(s)
        if hits:
            terms = sorted({str(h).strip().lower() for h in hits if str(h).strip()})[:4]
            found.append({"categoria": cat, "nivel": level, "termos": terms})
    return found


def mask_process(data, base_dir=".", enabled=True):
    """Devolve (cópia ocultada do JSON, resumo). Capturas com sensitive:true saem marcadas como omitidas."""
    if not enabled:
        return data, "ocultação desligada"
    m = Masker(names_for(data, base_dir))
    out = m.data(json.loads(json.dumps(data)))
    for ev in out.get("evidences") or []:
        for cap in ev.get("captures") or []:
            if cap.get("sensitive"):
                cap["omitted"] = True
    return out, m.summary()


def self_test():
    m = Masker()
    cases = {
        "CPF 123.456.789-09 do cliente": "CPF",
        "fale com ana.silva@exemplo.com.br": "e-mail",
        "CNPJ 12.345.678/0001-95 ativo": "CNPJ",
        "ligue (11) 98765-4321": "telefone",
        "chave pix: 123abc-teste": "chave pix",
        "agência 1234 conta 56789-0": "conta",
        "senha: abc12345": "segredo",
        "Rua das Flores, 120, centro": "endereço",
        "cartão 4539 1488 0343 6467": "cartão",
        "cliente Maria Souza pediu saldo de R$ 1.500,00": "nome",
    }
    for src, label in cases.items():
        out = m.text(src)
        assert "oculto" in out or "oculta" in out, (src, out)
    keep = "A1 · Receber pedido em até 3 dias úteis, prazo de 2026-12-03, norma 4.893 e R$ 5.000 de alçada"
    assert m.text(keep) == keep, m.text(keep)
    out = m.text("Maria Souza ligou de novo")
    assert "Maria" not in out, out
    out_suf = m.text("cliente com saldo de R$ 100M e extrato de R$ 50k")
    assert "100M" not in out_suf and "50k" not in out_suf and "«valor oculto»M" not in out_suf, out_suf
    d = {"id": "A1", "asis": {"mermaid": "flowchart LR\nA1[Pedido de cliente João Dias]", "activities": [{"id": "A1", "activity": "CPF 123.456.789-09"}]}}
    r = Masker().data(d)
    assert r["id"] == "A1" and "123.456" not in json.dumps(r) and "João" not in json.dumps(r)
    assert "flowchart LR" in r["asis"]["mermaid"]
    cats = {x["categoria"] for x in detect_pii_categories("Cliente envia CPF, WhatsApp e prontuário de saúde")}
    assert {"Identificação", "Contato", "Dado Sensível (Art. 5º, II)"} <= cats, cats
    print("OK: self-test sensiveis")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    if len(argv) == 3 and argv[1] == "--texto":
        m = Masker()
        print(m.text(Path(argv[2]).read_text(encoding="utf-8")))
        print("# " + m.summary(), file=sys.stderr)
        return 0
    if len(argv) != 3:
        print(__doc__)
        return 1
    src = Path(argv[1])
    data = json.loads(src.read_text(encoding="utf-8"))
    out, resumo = mask_process(data, src.parent)
    Path(argv[2]).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"OK: {argv[2]} ({resumo})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
