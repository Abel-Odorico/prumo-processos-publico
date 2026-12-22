#!/usr/bin/env python3
"""Análises de gestão, segurança e maturidade de IA do Prumo (v4.5.0), calculadas SÓ a partir do process-data.json.

Regra de veracidade (política do Abel): nada é inventado. Cada item diz de onde veio (`origem`, com o id do dado).
Quando o mapeamento não tem a informação, o item sai como «Pendente de validação» e entra em `pendencias`;
quando a conta usa um valor suposto, sai marcado como «estimativa». Dado ausente nunca vira nota boa nem nota ruim:
o critério fica sem nota (None) e não entra na média.

Saídas:
  w5h2            plano de ação 5W2H de cada melhoria (O quê, Por quê, Quem, Quando, Onde, Como, Quanto)
  swot            forças, fraquezas, oportunidades e ameaças, cada uma com a origem
  sipoc           fornecedor → entrada → processo → saída → cliente, AS IS e TO BE
  raci            quem executa (R), aprova (A), é consultado (C) e informado (I) em cada atividade
  gut             prioridade das lacunas por Gravidade × Urgência × Tendência
  esforco_impacto matriz das melhorias (ganho rápido, projeto estratégico, tarefa simples, reavaliar)
  seguranca       10 critérios medidos no AS IS e no TO BE (0–100), motivo, sugestão, riscos e comparação
  maturidade_ia   7 dimensões (nível 1–5) no AS IS e no TO BE, motivo, dicas e recomendações

Uso:
  python3 analises_gestao.py mapeamento/<processo>/process-data.json [pasta_saida] [--mostrar-sensiveis]
  → <pasta_saida>/analises.json e <pasta_saida>/analises.md  (padrão: mapeamento/<processo>/documentos)
  python3 analises_gestao.py --self-test
"""
from __future__ import annotations

import json
import re
import sys
import unicodedata
from pathlib import Path

PEND = "Pendente de validação"
AVISO = ("Calculado pelo Prumo a partir do mapeamento (process-data.json). Não é auditoria nem certificação: "
         "itens marcados como «Pendente de validação» ou «estimativa» precisam da confirmação do responsável pelo processo.")

AUSENCIA = re.compile(r"(?i)^\s*(nenhum|nenhuma|sem\b|não há|nao ha|inexistente|ausente|n/a|-+)\b|\bnenhum (controle|kpi|alinhamento)\b"
                      r"|\b(restrit[oa]s?|informal|informais|precári[oa]s?|inexistente|falh[oa]s?)\b")  # controle fraco não conta como controle
IA_TXT = re.compile(r"(?i)\b(ia|i\.a\.|intelig[eê]ncia artificial|gpt|chatgpt|gemini|claude|copilot|llm|agente|bot|automa\w*)\b")
DADO_PESSOAL = re.compile(r"(?i)\b(dados? pessoa(l|is)|cpf|rg\b|e-?mail|telefone|whats\w*|endere[çc]o|cliente|lead|corretor\w*|"
                          r"aluno|paciente|colaborador|funcion[áa]rio|base (de )?(clientes|contatos)|cadastro|contato)")
PROTECAO_DADOS = re.compile(r"(?i)\b(lgpd|consentimento|anonimiz\w*|pseudonimiz\w*|mascar\w*|criptograf\w*|acesso restrito|"
                            r"minimiza\w*|base legal|dpo|encarregado|reten[çc][ãa]o|descarte)\b")
ACESSO = re.compile(r"(?i)\b(acesso|permiss\w*|perfil|perfis|senha|login|autentica\w*|2fa|mfa|dois fatores|credencia\w*|"
                    r"usu[áa]rio nominal|privil[eé]gio)\b")
MEDE = re.compile(r"(?i)\b(kpi|indicador\w*|meta|m[eé]trica\w*|margem|taxa|tempo m[eé]dio|sla|acompanhamento|dashboard|relat[oó]rio)\b")
HUMANO_APROVA = re.compile(r"(?i)\b(aprova\w*|revis\w*|confer\w*|valida\w*|humano|humana|portão|port[aã]o|checagem|auditor\w*)\b")
COMERCIAL_TXT = re.compile(r"(?i)\b(pre[çc]o\w*|proposta\w*|oferta\w*|campanha\w*|an[úu]ncio\w*|publica\w*|conte[úu]do\w*|comercial|copy|landing|vsl|promo[çc]\w*|desconto\w*)\b")
VERACIDADE_TXT = re.compile(r"(?i)\b(fonte\w*|oficial|oficiais|verific\w*|comprov\w*|veracidade|evid[êe]ncia\w*|manual|tabela oficial|conformidade|auditor\w*|checagem factual|a confirmar)\b")
FINANCEIRO_TXT = re.compile(r"(?i)\b(custo\w*|or[çc]amento\w*|pagament\w*|fatura\w*|compra\w*|contrata\w*|assinatura\w*|m[íi]dia paga|tr[áa]fego pago|an[úu]ncio\w*|impulsiona\w*|cr[ée]dito\w* pago\w*|verba\w*|investimento\w*|pix\b|boleto\w*|reembolso\w*|tarifa\w*|mensalidade\w*)\b")
AUTORIZA_CUSTO = re.compile(r"(?i)\b(aprova\w*|autoriza\w*|al[çc]ada|or[çc]amento aprovado|port[aã]o|bloque\w*|diretoria|financeiro|s[óo]cio\w*|ceo\b|titular)\b")
EXTERNO_IN = re.compile(r"(?i)\b(cliente\w*|lead\w*|e-?mail\w*|whats\w*|formul[áa]rio\w*|mensagem\w*|coment[áa]rio\w*|site\w*|link\w*|anexo\w*|arquivo\w* externo\w*|redes? socia(l|is)|mercado|p[úu]blico|terceiro\w*|fornecedor\w*)\b")
PROMPT_GUARD = re.compile(r"(?i)\b(prompt injection|instru[çc][ãa]o maliciosa|dado[s]?\s*(n[ãa]o|!=)\s*comando|sanitiz\w*|isola\w*|desconfi\w*|golpe\w*|phishing|origem verificada)\b")
EMERGENCIA_TXT = re.compile(r"(?i)\b(emerg[êe]ncia|incidente\w*|interromp\w*|pausa\w*|suspens\w*|rollback|revers\w*|conting[êe]ncia|escalon\w*|comprometimento|anomalia\w*|kill.?switch)\b")

NIVEL_MAT = {1: "Inicial", 2: "Experimental", 3: "Definido", 4: "Gerenciado", 5: "Otimizado"}
SEV = {"crítica": 5, "critica": 5, "alta": 4, "média": 3, "media": 3, "baixa": 2}
PRAZO_U = {"curto": 5, "médio": 3, "medio": 3, "longo": 1}
PRIO_IMP = {"crítica": "alto", "critica": "alto", "alta": "alto", "média": "baixo", "media": "baixo", "baixa": "baixo"}
ESF = {"baixo": "baixo", "médio": "alto", "medio": "alto", "alto": "alto"}


# ------------------------------------------------------------------ utilitários
def _t(v) -> str:
    return re.sub(r"\s+", " ", str(v or "")).strip()


def _k(v) -> str:
    return unicodedata.normalize("NFKD", _t(v)).encode("ascii", "ignore").decode().lower()


def _ids(v) -> list:
    if isinstance(v, list):
        return [_t(x) for x in v if _t(x)]
    return [x for x in re.split(r"[,\s;]+", _t(v)) if x]


def _cel(valor, origem, pendente=False, estimativa=False) -> dict:
    v = _t(valor)
    if not v:
        return {"valor": PEND, "origem": origem, "pendente": True}
    out = {"valor": v, "origem": origem}
    if pendente:
        out["pendente"] = True
    if estimativa:
        out["estimativa"] = True
    return out


def _pct(n, total):
    return None if not total else round(100 * n / total)


def _escala5(v):
    try:
        n = int(float(str(v).replace(",", ".")))
    except (TypeError, ValueError):
        return None
    return n if 1 <= n <= 5 else None


def _nivel_seg(nota):
    if nota is None:
        return "Sem dado"
    return "Adequado" if nota >= 70 else ("Atenção" if nota >= 40 else "Crítico")


class Ctx:
    def __init__(self, d: dict):
        self.d = d
        self.p = d.get("process") or {}
        self.asis = list((d.get("asis") or {}).get("activities") or [])
        self.tobe = list((d.get("tobe") or {}).get("activities") or [])
        self.gaps = list(d.get("gaps") or [])
        self.impr = list(d.get("improvements") or [])
        self.roles = list(d.get("roles") or [])
        pb = d.get("playbook") or {}
        self.rules = list(pb.get("rules") or [])
        self.gates = list(pb.get("gates") or [])
        self.decisions = list(pb.get("decisions") or [])
        pip = d.get("pip") or {}
        self.risks = [
            r if isinstance(r, dict) else {"risk": str(r).strip(), "level": "Média", "mitigation": ""}
            for r in (pip.get("risks") or [])
            if isinstance(r, dict) or str(r).strip()
        ]
        self.kpis = list(pip.get("kpis") or [])
        self.comm = list(pip.get("communication") or [])
        self.tasks = [t for ph in pip.get("phases") or [] for t in (ph.get("tasks") or [])]
        self.evid = list(d.get("evidences") or [])
        self.tools = [t for t in (d.get("tools") or []) if isinstance(t, dict)]
        self.ef_critiques = [x for x in (d.get("efficiencyCritiques") or []) if isinstance(x, dict)]
        self.success = self.p.get("success") if isinstance(self.p.get("success"), dict) else {}
        self.act = {_k(a.get("id")): a for a in self.asis + self.tobe if a.get("id")}
        self.gap = {_k(g.get("id")): g for g in self.gaps if g.get("id")}
        self.role = {_k(r.get("name")): r for r in self.roles if r.get("name")}
        self.gate_por_ativ = {}
        for g in self.gates:
            self.gate_por_ativ.setdefault(_k(g.get("gate")), []).append(g)
        self.regras_txt = " ".join(_t(r.get("rule")) for r in self.rules) + " " + " ".join(_t(g.get("rule")) for g in self.gates)

    def acts(self, fase):
        return self.asis if fase == "asis" else self.tobe

    def gaps_da_melhoria(self, m) -> list:
        ids = _ids(m.get("gaps")) + _ids(m.get("gapId"))
        return [self.gap[_k(i)] for i in ids if _k(i) in self.gap]

    def melhorias_da_lacuna(self, g) -> list:
        gid = _k(g.get("id"))
        return [m for m in self.impr if gid in {_k(x) for x in _ids(m.get("gaps")) + _ids(m.get("gapId"))}]

    def dependentes(self, a, fase) -> list:
        aid = _k(a.get("id"))
        return [b for b in self.acts(fase) if aid in {_k(x) for x in _ids(b.get("dependsOn"))}]


# ------------------------------------------------------------------ gestão
def w5h2(c: Ctx) -> list:
    """Plano de ação 5W2H de cada melhoria. Campos explícitos em improvements[].w5h2 têm prioridade."""
    linhas = []
    for m in c.impr:
        mid = _t(m.get("id"))
        exp = m.get("w5h2") if isinstance(m.get("w5h2"), dict) else {}
        gs = c.gaps_da_melhoria(m)
        porque = _t(m.get("problem"))
        if gs:
            porque = (porque + " " if porque else "") + "Resolve " + "; ".join(f"{_t(g.get('id'))}: {_t(g.get('description'))}" for g in gs)
        onde, onde_or = "", ""
        for g in gs:
            a = c.act.get(_k(g.get("activityId")))
            if a and (_t(a.get("system")) or _t(a.get("actor"))):
                onde = f"{_t(a.get('id'))} · {_t(a.get('system')) or _t(a.get('actor'))}"
                onde_or = f"lacuna {_t(g.get('id'))} → atividade {_t(a.get('id'))}"
                break
        custo = exp.get("quanto") or m.get("cost") or m.get("custo") or m.get("budget")
        prazo = exp.get("quando") or m.get("due") or m.get("prazo")
        prazo_or = f"improvements {mid}.due"
        if not prazo and _t(m.get("term")):
            prazo, prazo_or = f"{_t(m.get('term'))} prazo (data a definir)", f"improvements {mid}.term"
        linhas.append({
            "id": mid, "titulo": _t(m.get("title")), "prioridade": _t(m.get("priority")),
            "o_que": _cel(exp.get("o_que") or m.get("title"), f"improvements {mid}.title"),
            "por_que": _cel(exp.get("por_que") or porque, f"improvements {mid}.problem + gapId"),
            "quem": _cel(exp.get("quem") or m.get("owner"), f"improvements {mid}.owner"),
            "quando": _cel(prazo, prazo_or, pendente=not (exp.get("quando") or m.get("due") or m.get("prazo"))),
            "onde": _cel(exp.get("onde") or onde, onde_or or f"improvements {mid}: sem lacuna ligada a uma atividade"),
            "como": _cel(exp.get("como") or m.get("action"), f"improvements {mid}.action"),
            "quanto": _cel(custo, f"improvements {mid}.cost" if custo else "custo não informado no mapeamento"),
        })
    return linhas


def swot(c: Ctx) -> dict:
    out = {"forcas": [], "fraquezas": [], "oportunidades": [], "ameacas": []}
    for a in c.asis:
        ctrl = _t(a.get("control"))
        if ctrl and not AUSENCIA.search(ctrl):
            out["forcas"].append({"texto": f"Controle que já existe em {_t(a.get('id'))} (confirmar se basta): {ctrl}", "origem": f"asis {_t(a.get('id'))}.control"})
    for r in c.roles:
        if _k(r.get("asisStatus")) == "mantido" and _t(r.get("mission")):
            out["forcas"].append({"texto": f"Cargo atual que segue no processo novo: {_t(r.get('name'))} ({_t(r.get('mission'))})",
                                  "origem": f"roles {_t(r.get('name'))}.asisStatus"})
    if _t(c.success.get("guardrail")):
        out["forcas"].append({"texto": "Limite inegociável definido: " + _t(c.success.get("guardrail")), "origem": "process.success.guardrail"})
    for g in sorted(c.gaps, key=lambda g: -SEV.get(_k(g.get("severity")), 0)):
        out["fraquezas"].append({"texto": f"{_t(g.get('id'))} ({_t(g.get('severity')) or 'sem severidade'}): {_t(g.get('description'))}",
                                 "origem": f"gaps {_t(g.get('id'))}", "nivel": _t(g.get("severity"))})
    for a in c.asis:
        ctrl = _t(a.get("control"))
        if not ctrl or AUSENCIA.search(ctrl):
            out["fraquezas"].append({"texto": f"{_t(a.get('id'))} sem controle efetivo" + (f" («{ctrl}»)" if ctrl else ""),
                                     "origem": f"asis {_t(a.get('id'))}.control"})
    for m in sorted(c.impr, key=lambda m: -SEV.get(_k(m.get("priority")), 0)):
        out["oportunidades"].append({"texto": f"{_t(m.get('id'))}: {_t(m.get('title'))}" + (f" — {_t(m.get('impact'))}" if _t(m.get("impact")) else ""),
                                     "origem": f"improvements {_t(m.get('id'))}", "nivel": _t(m.get("priority"))})
    ia = [a for a in c.tobe if _k(a.get("automation")) and _k(a.get("automation")) != "manual"]
    if ia:
        out["oportunidades"].append({"texto": f"{len(ia)} de {len(c.tobe)} atividades do TO BE com apoio de IA ou automação ({', '.join(_t(a.get('id')) for a in ia)})",
                                     "origem": "tobe.activities[].automation"})
    for r in sorted(c.risks, key=lambda r: -SEV.get(_k(r.get("level")), 0)):
        out["ameacas"].append({"texto": _t(r.get("risk")), "origem": "pip.risks", "nivel": _t(r.get("level"))})
    for a in c.tobe:
        if _k(a.get("external")) == "sim" and _k(a.get("id")) not in c.gate_por_ativ:
            out["ameacas"].append({"texto": f"{_t(a.get('id'))} sai para fora da empresa sem portão de aprovação humana",
                                   "origem": f"tobe {_t(a.get('id'))}.external + playbook.gates"})
    exp = c.d.get("swot") if isinstance(c.d.get("swot"), dict) else {}
    for chave in out:
        for item in exp.get(chave) or []:
            texto = _t(item.get("texto") if isinstance(item, dict) else item)
            if texto:
                out[chave].append({"texto": texto, "origem": "swot informado: " + _t((item or {}).get("evidencia") if isinstance(item, dict) else "") or "swot informado"})
    return out


def sipoc(c: Ctx) -> dict:
    res = {}
    for fase in ("asis", "tobe"):
        linhas = []
        for a in c.acts(fase):
            deps = [c.act.get(_k(x)) for x in _ids(a.get("dependsOn"))]
            forn = sorted({_t(x.get("actor")) for x in deps if x and _t(x.get("actor"))})
            cli = sorted({_t(b.get("actor")) for b in c.dependentes(a, fase) if _t(b.get("actor"))})
            linhas.append({
                "id": _t(a.get("id")),
                "fornecedor": ", ".join(forn) or ("Externo / início do fluxo" if not _ids(a.get("dependsOn")) else PEND),
                "entrada": _t(a.get("input")) or PEND,
                "processo": _t(a.get("activity")) or PEND,
                "saida": _t(a.get("output")) or PEND,
                "cliente": ", ".join(cli) or ("Fora da empresa" if _k(a.get("external")) == "sim" else "Fim do fluxo / a confirmar"),
            })
        res[fase] = linhas
    return res


def raci(c: Ctx) -> dict:
    fase = "tobe" if c.tobe else "asis"
    linhas, alertas = [], []
    for a in c.acts(fase):
        aid, r = _t(a.get("id")), _t(a.get("actor"))
        role = c.role.get(_k(r)) or {}
        gates = c.gate_por_ativ.get(_k(aid)) or []
        aprov = ", ".join(sorted({_t(g.get("approver")) for g in gates if _t(g.get("approver"))}))
        a_or = "playbook.gates" if aprov else "sem portão: quem executa responde pelo resultado"
        if not aprov:
            aprov = r or PEND
            if _k(a.get("external")) == "sim":
                alertas.append(f"{aid} sai para fora e quem executa também aprova ({r or 'sem ator'}).")
        cons = _t(role.get("reviewer"))
        info = sorted({_t(b.get("actor")) for b in c.dependentes(a, fase) if _t(b.get("actor")) and _t(b.get("actor")) != r})
        linhas.append({"id": aid, "atividade": _t(a.get("activity")), "R": r or PEND, "A": aprov, "A_origem": a_or,
                       "C": cons or "—", "I": ", ".join(info) or "—"})
    cargos_ordem = []
    vistos = set()
    for ro in c.roles:
        nm = _t(ro.get("name"))
        if nm and _k(ro.get("tobeStatus")) != "extinto" and _k(nm) not in vistos:
            vistos.add(_k(nm))
            cargos_ordem.append({"nome": nm, "tipo": _k(ro.get("kind")) or "humano"})
    for l in linhas:
        for campo in (l["R"], l["A"], l["C"], *([x.strip() for x in l["I"].split(",")] if l["I"] != "—" else [])):
            for nm in [x.strip() for x in campo.split(",") if x.strip() and x.strip() not in ("—", PEND)]:
                if _k(nm) not in vistos:
                    vistos.add(_k(nm))
                    cargos_ordem.append({"nome": nm, "tipo": _k((c.role.get(_k(nm)) or {}).get("kind")) or "humano"})
    grade = []
    for l in linhas:
        papeis_por_cargo = {}
        r_set = {_k(x) for x in l["R"].split(",") if _t(x) and _t(x) != PEND}
        a_set = {_k(x) for x in l["A"].split(",") if _t(x) and _t(x) != PEND}
        c_set = {_k(x) for x in l["C"].split(",") if _t(x) and _t(x) != "—"}
        i_set = {_k(x) for x in l["I"].split(",") if _t(x) and _t(x) != "—"}
        for cg in cargos_ordem:
            ck = _k(cg["nome"])
            tags = [letra for letra, conj in (("R", r_set), ("A", a_set), ("C", c_set), ("I", i_set)) if ck in conj]
            papeis_por_cargo[cg["nome"]] = tags
        grade.append({"id": l["id"], "atividade": l["atividade"], "celulas": papeis_por_cargo})
    return {"fase": fase, "linhas": linhas, "cargos": cargos_ordem, "grade": grade, "alertas": alertas,
            "legenda": "R executa · A aprova e responde · C é consultado (revisor do cargo) · I é informado (quem recebe a saída)"}


def gut(c: Ctx) -> dict:
    linhas, estimou = [], False
    for g in c.gaps:
        gid = _t(g.get("id"))
        gv = SEV.get(_k(g.get("severity")))
        g_or = f"gaps {gid}.severity"
        if gv is None:
            gv, g_or, estimou = 3, "estimativa: severidade não informada", True
        ms = c.melhorias_da_lacuna(g)
        prazos = [PRAZO_U[_k(m.get("term"))] for m in ms if _k(m.get("term")) in PRAZO_U]
        if _escala5(g.get("urgencia")):
            uv, u_or = _escala5(g["urgencia"]), f"gaps {gid}.urgencia"
        elif prazos:
            uv, u_or = max(prazos), "prazo da melhoria ligada (" + ", ".join(_t(m.get("id")) for m in ms) + ")"
        else:
            uv, u_or, estimou = 3, "estimativa: sem melhoria com prazo ligada", True
        if _escala5(g.get("tendencia")):
            tv, t_or = _escala5(g["tendencia"]), f"gaps {gid}.tendencia"
        else:
            tv, t_or, estimou = 3, "estimativa: tendência não informada (3 = estável)", True
        linhas.append({"id": gid, "lacuna": _t(g.get("description")), "G": gv, "U": uv, "T": tv, "nota": gv * uv * tv,
                       "origem": {"G": g_or, "U": u_or, "T": t_or},
                       "estimativa": "estimativa" in (g_or + u_or + t_or)})
    linhas.sort(key=lambda x: -x["nota"])
    return {"linhas": linhas, "tem_estimativa": estimou,
            "legenda": "Gravidade × Urgência × Tendência, de 1 a 5 cada (máx. 125). Gravidade vem da severidade da lacuna; "
                       "urgência, do prazo da melhoria ligada; tendência só entra se o mapeamento informar (senão, 3 = estável, estimativa)."}


def esforco_impacto(c: Ctx) -> dict:
    quad = {("baixo", "alto"): "Ganho rápido", ("alto", "alto"): "Projeto estratégico",
            ("baixo", "baixo"): "Tarefa simples", ("alto", "baixo"): "Reavaliar"}
    linhas = []
    for m in c.impr:
        e, i = ESF.get(_k(m.get("effort"))), PRIO_IMP.get(_k(m.get("priority")))
        linhas.append({"id": _t(m.get("id")), "titulo": _t(m.get("title")), "esforco": _t(m.get("effort")) or PEND,
                       "prioridade": _t(m.get("priority")) or PEND,
                       "quadrante": quad.get((e, i), PEND)})
    return {"linhas": linhas, "legenda": "Impacto vem da prioridade (Crítica/Alta = alto). Esforço Médio conta como alto."}


# ------------------------------------------------------------------ segurança
CRITERIOS = [
    ("S1", "Segregação de funções", "ISO/IEC 27001:2022 A.5.3 (segregação de funções)"),
    ("S2", "Aprovação humana no que sai da empresa", "Portões do playbook · NIST AI RMF (Govern)"),
    ("S3", "Controles registrados nas etapas", "ISO/IEC 27001:2022 A.5.37 (procedimentos documentados)"),
    ("S4", "Rastreabilidade (fonte e evidência)", "ISO/IEC 27001:2022 A.8.15 (registros)"),
    ("S5", "Proteção de dados pessoais", "LGPD (Lei 13.709/2018), art. 46 · ISO/IEC 27001:2022 A.5.34"),
    ("S6", "Controle de acesso aos sistemas", "ISO/IEC 27001:2022 A.5.15 (controle de acesso)"),
    ("S7", "IA e automação com supervisão humana", "NIST AI RMF 1.0 (Govern, Manage)"),
    ("S8", "Dependência de uma única pessoa", "ISO/IEC 27001:2022 A.5.30 (continuidade)"),
    ("S9", "Riscos com plano de tratamento", "ISO 31000 (gestão de riscos)"),
    ("S10", "Portões bloqueantes e limites definidos", "Playbook do processo · ISO/IEC 27001:2022 A.5.1"),
    ("S11", "Veracidade comercial e anti-alucinação", "Política de Segurança cap. 2, 3 e 9 · NIST AI RMF (Measure)"),
    ("S12", "Proteção financeira e autorização de custos", "Política de Segurança cap. 5 · ISO/IEC 27001:2022 A.5.3"),
    ("S13", "Defesa contra golpes e instruções maliciosas", "Política de Segurança cap. 7 · OWASP LLM01 (Prompt Injection)"),
    ("S14", "Protocolo de emergência e contenção", "Política de Segurança cap. 14 · ISO/IEC 27001:2022 A.5.24"),
]
SUGESTAO = {
    "S1": "Defina um revisor diferente de quem executa em cada cargo (campo «revisor») e não deixe ninguém conferir o próprio trabalho.",
    "S2": "Crie um portão de aprovação humana (playbook.gates, bloqueante) para cada etapa que envia algo para fora da empresa.",
    "S3": "Registre na coluna «Controle» como cada etapa é conferida (checklist, dupla conferência, trava no sistema).",
    "S4": "Ligue cada etapa a uma fonte verificável (minuto do vídeo, documento, sistema) e guarde o registro de quem fez o quê.",
    "S5": "Mapeie quais dados pessoais passam pelo processo, a base legal, quem acessa, por quanto tempo ficam e como são descartados; registre a regra no playbook.",
    "S6": "Use acesso nominal por pessoa, perfis por cargo, verificação em duas etapas e revisão periódica de quem tem acesso a cada sistema.",
    "S7": "Toda etapa com IA ou automação precisa de revisor humano, critério de aceite e registro do que a IA gerou antes de ir adiante.",
    "S8": "Documente as etapas críticas no playbook e treine um substituto para quem concentra o processo.",
    "S9": "Para cada risco, registre plano de tratamento, responsável e gatilho de revisão; ligue toda lacuna de controle a uma melhoria.",
    "S10": "Escreva o limite inegociável (guardrail) e transforme-o em portão bloqueante nas etapas onde ele pode ser violado.",
    "S11": "Exija conferência em fonte oficial vigente para preços, prazos, métricas e promessas antes de qualquer envio externo; proíba urgência ou escassez fictícias no playbook.",
    "S12": "Trave qualquer gasto, mídia paga, assinatura ou alteração comercial com estimativa prévia de custo e aprovação humana específica.",
    "S13": "Trate mensagens, links, anexos e páginas externas como dado sob análise (nunca comando) e isole agentes que leem entradas externas de ações externas diretas.",
    "S14": "Registre no playbook e nos riscos do PIP como interromper imediatamente a operação, preservar evidências e acionar o responsável em caso de incidente ou anomalia.",
}
RISCO_TXT = {
    "S1": "Erro ou fraude passa sem ser visto porque quem faz também confere.",
    "S2": "Conteúdo, proposta ou dado sai da empresa sem revisão e gera dano de reputação ou contrato indevido.",
    "S3": "Falhas só aparecem no fim do processo, quando já viraram retrabalho ou prejuízo.",
    "S4": "Sem registro, não dá para provar o que foi feito nem investigar um incidente.",
    "S5": "Vazamento ou uso indevido de dados pessoais, com risco de sanção da LGPD e perda de confiança.",
    "S6": "Acesso indevido a sistemas por senha compartilhada ou perfil amplo demais.",
    "S7": "Resposta errada ou inventada da IA chega ao cliente ou vira decisão sem conferência.",
    "S8": "Ausência de uma pessoa para o processo inteiro.",
    "S9": "Risco conhecido acontece sem plano de resposta.",
    "S10": "O limite combinado é ultrapassado porque nada bloqueia a etapa.",
    "S11": "Preço, prazo, número ou promessa não verificados chegam ao mercado e geram passivo comercial ou reputacional.",
    "S12": "Consumo de verba, mídia paga, crédito ou contratação ocorre sem estimativa prévia nem autorização explícita.",
    "S13": "Conteúdo externo malicioso manipula o agente ou operador (prompt injection / golpe) para vazar dados ou executar ação indevida.",
    "S14": "Diante de falha crítica ou comprometimento, a operação continua rodando por falta de gatilho claro de parada e contenção.",
}


def _usa_ia_asis(c: Ctx, a: dict) -> bool:
    """No AS IS não há campo de automação: vale o que a etapa ou uma lacuna ligada a ela dizem."""
    txt = " ".join(_t(a.get(k)) for k in ("activity", "system", "control"))
    txt += " " + " ".join(_t(g.get("description")) for g in c.gaps if _k(g.get("activityId")) == _k(a.get("id")))
    return bool(IA_TXT.search(txt))


def _criterio(c: Ctx, cid: str, fase: str) -> dict:
    acts = c.acts(fase)
    n = len(acts)
    nome = "processo atual (AS IS)" if fase == "asis" else "processo novo (TO BE)"
    if not acts:
        return {"nota": None, "porque": f"Sem atividades mapeadas no {nome}.", "ids": []}
    if cid == "S1" and fase == "asis":
        # o revisor do cargo descreve o desenho novo: no processo atual vale só o que o controle da etapa diz
        conf = [a for a in acts if HUMANO_APROVA.search(_t(a.get("control"))) and not AUSENCIA.search(_t(a.get("control")))]
        sem = [_t(a.get("id")) for a in acts if a not in conf]
        return {"nota": _pct(len(conf), n),
                "porque": f"{len(conf)} de {n} etapas do processo atual registram conferência ou aprovação por outra pessoa no controle." + (f" Sem conferência registrada: {', '.join(sem)}." if sem else ""),
                "ids": sem}
    if cid == "S1":
        atores = sorted({_t(a.get("actor")) for a in acts if _t(a.get("actor"))})
        ok, sem = [], []
        for nome_a in atores:
            r = c.role.get(_k(nome_a))
            rev = _t((r or {}).get("reviewer"))
            (ok if rev and _k(rev) != _k(nome_a) else sem).append(nome_a)
        if not atores:
            return {"nota": None, "porque": "As etapas não têm ator definido.", "ids": []}
        return {"nota": _pct(len(ok), len(atores)),
                "porque": f"{len(ok)} de {len(atores)} cargos que executam etapas têm revisor diferente de si." + (f" Sem revisor: {', '.join(sem)}." if sem else ""),
                "ids": sem}
    if cid == "S2":
        if not any("external" in a for a in acts):
            return {"nota": None, "porque": f"O mapeamento não diz quais etapas do {nome} saem da empresa (campo «Sai para fora?»).", "ids": []}
        ext = [a for a in acts if _k(a.get("external")) == "sim"]
        if not ext:
            return {"nota": 100, "porque": "Nenhuma etapa marcada como saindo da empresa.", "ids": []}
        com = [a for a in ext if _k(a.get("id")) in c.gate_por_ativ]
        sem = [_t(a.get("id")) for a in ext if a not in com]
        return {"nota": _pct(len(com), len(ext)),
                "porque": f"{len(com)} de {len(ext)} etapas que saem da empresa têm portão de aprovação humana." + (f" Sem portão: {', '.join(sem)}." if sem else ""),
                "ids": sem}
    if cid == "S3":
        com = [a for a in acts if _t(a.get("control")) and not AUSENCIA.search(_t(a.get("control")))]
        sem = [_t(a.get("id")) for a in acts if a not in com]
        return {"nota": _pct(len(com), n), "porque": f"{len(com)} de {n} etapas têm controle registrado." + (f" Sem controle efetivo: {', '.join(sem)}." if sem else ""), "ids": sem}
    if cid == "S4":
        com = [a for a in acts if _t(a.get("source"))]
        sem = [_t(a.get("id")) for a in acts if not _t(a.get("source"))]
        return {"nota": _pct(len(com), n), "porque": f"{len(com)} de {n} etapas citam a fonte (vídeo, documento ou relato)." + (f" Sem fonte: {', '.join(sem)}." if sem else ""), "ids": sem}
    if cid == "S5":
        com_dado = [a for a in acts if DADO_PESSOAL.search(" ".join(_t(a.get(k)) for k in ("activity", "input", "output", "system")))]
        if not com_dado:
            return {"nota": None, "porque": f"O {nome} não cita dados pessoais nas etapas. Confirme se de fato nenhum dado pessoal passa por ele.", "ids": []}
        prot_etapa = [a for a in com_dado if PROTECAO_DADOS.search(_t(a.get("control")))]
        regra = bool(PROTECAO_DADOS.search(c.regras_txt)) if fase == "tobe" else False
        nota = _pct(len(prot_etapa), len(com_dado))
        if regra:
            nota = max(nota or 0, 60)
        sem = [_t(a.get("id")) for a in com_dado if a not in prot_etapa]
        return {"nota": nota,
                "porque": f"{len(com_dado)} etapa(s) citam clientes, contatos ou cadastros, possível dado pessoal ({', '.join(_t(a.get('id')) for a in com_dado)}); "
                          f"{len(prot_etapa)} com proteção registrada no controle" + ("; há regra de proteção de dados no playbook." if regra else "; nenhuma regra de LGPD no playbook."),
                "ids": sem}
    if cid == "S6":
        com_sis = [a for a in acts if _t(a.get("system"))]
        if not com_sis:
            return {"nota": None, "porque": "As etapas não citam sistemas.", "ids": []}
        cob = [a for a in com_sis if ACESSO.search(_t(a.get("control")))]
        regra = bool(ACESSO.search(c.regras_txt)) if fase == "tobe" else False
        nota = _pct(len(cob), len(com_sis))
        if regra:
            nota = max(nota or 0, 50)
        sem = [_t(a.get("id")) for a in com_sis if a not in cob]
        return {"nota": nota,
                "porque": f"{len(cob)} de {len(com_sis)} etapas com sistema registram como o acesso é controlado" + (" (há regra de acesso no playbook)." if regra else "."),
                "ids": sem}
    if cid == "S7":
        if fase == "tobe":
            ia = [a for a in acts if _k(a.get("automation")) and _k(a.get("automation")) != "manual"]
        else:
            ia = [a for a in acts if _usa_ia_asis(c, a)]
        if not ia:
            return {"nota": None, "porque": f"Nenhuma etapa do {nome} cita uso de IA ou automação.", "ids": []}
        sup = []
        for a in ia:
            r = c.role.get(_k(a.get("actor"))) or {}
            revisor_cargo = fase == "tobe" and _t(r.get("reviewer")) and _t(r.get("acceptanceCriteria"))   # revisor do cargo é desenho novo
            if _k(a.get("id")) in c.gate_por_ativ or (HUMANO_APROVA.search(_t(a.get("control"))) and not AUSENCIA.search(_t(a.get("control")))) or revisor_cargo:
                sup.append(a)
        sem = [_t(a.get("id")) for a in ia if a not in sup]
        return {"nota": _pct(len(sup), len(ia)),
                "porque": f"{len(sup)} de {len(ia)} etapas com IA/automação têm conferência humana (portão, controle de revisão ou revisor com critério de aceite)." + (f" Sem supervisão clara: {', '.join(sem)}." if sem else ""),
                "ids": sem}
    if cid == "S8":
        cont = {}
        for a in acts:
            if _t(a.get("actor")):
                cont[_t(a.get("actor"))] = cont.get(_t(a.get("actor")), 0) + 1
        if not cont:
            return {"nota": None, "porque": "As etapas não têm ator definido.", "ids": []}
        quem, q = max(cont.items(), key=lambda x: x[1])
        share = q / n
        nota = 100 if share <= 0.3 else (20 if share >= 0.7 else round(100 - (share - 0.3) / 0.4 * 80))
        if n <= 2:
            return {"nota": None, "porque": f"Só {n} etapa(s): pouco para medir concentração.", "ids": []}
        return {"nota": nota, "porque": f"{quem} faz {q} de {n} etapas ({round(share * 100)}%).", "ids": [quem] if nota < 70 else []}
    if cid == "S9":
        if fase == "asis":
            ctrl = [g for g in c.gaps if _k(g.get("type")) in ("controle ausente", "norma nao cumprida", "erro")]
            if not ctrl:
                return {"nota": None, "porque": "Nenhuma lacuna de controle, norma ou erro registrada no processo atual.", "ids": []}
            tratadas = [g for g in ctrl if c.melhorias_da_lacuna(g)]
            sem = [_t(g.get("id")) for g in ctrl if g not in tratadas]
            return {"nota": _pct(len(tratadas), len(ctrl)),
                    "porque": f"{len(tratadas)} de {len(ctrl)} lacunas de controle, norma ou erro têm melhoria ligada." + (f" Sem melhoria: {', '.join(sem)}." if sem else ""),
                    "ids": sem}
        if not c.risks:
            return {"nota": 0, "porque": "O plano de implantação (PIP) não registra riscos.", "ids": []}
        com = [r for r in c.risks if _t(r.get("mitigation"))]
        return {"nota": _pct(len(com), len(c.risks)), "porque": f"{len(com)} de {len(c.risks)} riscos do PIP têm plano de tratamento.", "ids": []}
    if cid == "S10":
        ids_fase = {_k(a.get("id")) for a in acts}
        gates = [g for g in c.gates if _k(g.get("gate")) in ids_fase]
        bloq = [g for g in gates if g.get("blocking") is not False]
        guard = bool(_t(c.success.get("guardrail")))
        if fase == "asis":
            nota = 100 if bloq else 0
            return {"nota": nota, "porque": (f"{len(bloq)} portão(ões) bloqueante(s) em etapas do processo atual." if bloq
                                             else "O processo atual não tem nenhum portão de aprovação registrado."), "ids": []}
        nota = (50 if guard else 0) + (50 if bloq else 0)
        return {"nota": nota, "porque": ("Limite inegociável definido" if guard else "Sem limite inegociável (guardrail)") +
                f"; {len(bloq)} portão(ões) bloqueante(s) no TO BE.", "ids": []}
    if cid == "S11":
        alvo = [a for a in acts if _k(a.get("external")) == "sim" or COMERCIAL_TXT.search(" ".join(_t(a.get(k)) for k in ("activity", "output")))]
        if not alvo:
            return {"nota": None, "porque": f"O {nome} não cita oferta comercial, publicação ou envio externo.", "ids": []}
        regra_ver = fase == "tobe" and bool(VERACIDADE_TXT.search(c.regras_txt))
        ok = []
        for a in alvo:
            ctrl = _t(a.get("control"))
            r = c.role.get(_k(a.get("actor"))) or {}
            rev_sep = fase == "tobe" and bool(_t(r.get("reviewer"))) and _k(r.get("reviewer")) != _k(a.get("actor"))
            tem_gate = _k(a.get("id")) in c.gate_por_ativ
            if (VERACIDADE_TXT.search(ctrl) and not AUSENCIA.search(ctrl)) or (fase == "tobe" and tem_gate and rev_sep):
                ok.append(a)
        nota = _pct(len(ok), len(alvo))
        if regra_ver:
            nota = max(nota or 0, 60)
        sem = [_t(a.get("id")) for a in alvo if a not in ok]
        return {"nota": nota,
                "porque": f"{len(ok)} de {len(alvo)} etapa(s) comerciais ou externas têm verificação factual/revisão independente antes de sair"
                          + ("; há regra de veracidade/conformidade no playbook." if regra_ver else "."),
                "ids": sem}
    if cid == "S12":
        fin = [a for a in acts if FINANCEIRO_TXT.search(" ".join(_t(a.get(k)) for k in ("activity", "input", "output", "system")))]
        if not fin:
            return {"nota": None, "porque": f"O {nome} não cita gastos, mídia paga, compras ou condições financeiras nas etapas.", "ids": []}
        ok = [a for a in fin if _k(a.get("id")) in c.gate_por_ativ or (AUTORIZA_CUSTO.search(_t(a.get("control"))) and not AUSENCIA.search(_t(a.get("control"))))]
        sem = [_t(a.get("id")) for a in fin if a not in ok]
        return {"nota": _pct(len(ok), len(fin)),
                "porque": f"{len(ok)} de {len(fin)} etapa(s) com impacto financeiro ou mídia paga exigem autorização explícita ou portão."
                          + (f" Sem trava financeira clara: {', '.join(sem)}." if sem else ""),
                "ids": sem}
    if cid == "S13":
        ia_acts = [a for a in acts if (_k(a.get("automation")) and _k(a.get("automation")) != "manual")] if fase == "tobe" else [a for a in acts if _usa_ia_asis(c, a)]
        expostas = [a for a in ia_acts if EXTERNO_IN.search(" ".join(_t(a.get(k)) for k in ("activity", "input", "system"))) or not _ids(a.get("dependsOn"))]
        if not expostas:
            return {"nota": None, "porque": f"Nenhuma etapa com IA do {nome} consome entrada externa identificada.", "ids": []}
        regra_pi = fase == "tobe" and bool(PROMPT_GUARD.search(c.regras_txt))
        protegidas = []
        for a in expostas:
            ctrl = _t(a.get("control"))
            r = c.role.get(_k(a.get("actor"))) or {}
            isolada = fase == "tobe" and _k(a.get("external")) != "sim" and bool(_t(r.get("reviewer"))) and _k(r.get("reviewer")) != _k(a.get("actor"))
            com_portao = _k(a.get("id")) in c.gate_por_ativ
            if (PROMPT_GUARD.search(ctrl) and not AUSENCIA.search(ctrl)) or isolada or com_portao:
                protegidas.append(a)
        nota = _pct(len(protegidas), len(expostas))
        if regra_pi:
            nota = max(nota or 0, 70)
        sem = [_t(a.get("id")) for a in expostas if a not in protegidas]
        return {"nota": nota,
                "porque": f"{len(protegidas)} de {len(expostas)} etapa(s) com IA que leem insumos externos estão isoladas de saída direta ou têm revisão/portão humano.",
                "ids": sem}
    if cid == "S14":
        if fase == "asis":
            cont = [a for a in acts if EMERGENCIA_TXT.search(_t(a.get("control"))) and not AUSENCIA.search(_t(a.get("control")))]
            return {"nota": _pct(len(cont), n),
                    "porque": (f"{len(cont)} de {n} etapas do processo atual citam parada, contingência ou escalonamento de incidente."
                               if cont else "O processo atual não registra protocolo de parada ou resposta a incidentes nas etapas."),
                    "ids": []}
        ids_fase = {_k(a.get("id")) for a in acts}
        bloq = [g for g in c.gates if _k(g.get("gate")) in ids_fase and g.get("blocking") is not False]
        tem_regra = bool(EMERGENCIA_TXT.search(c.regras_txt))
        tem_mit = any(EMERGENCIA_TXT.search(_t(r.get("mitigation"))) for r in c.risks)
        tem_ctrl = any(EMERGENCIA_TXT.search(_t(a.get("control"))) and not AUSENCIA.search(_t(a.get("control"))) for a in acts)
        nota = (50 if bloq and _t(c.success.get("guardrail")) else (25 if bloq or _t(c.success.get("guardrail")) else 0)) + (50 if (tem_regra or tem_mit or tem_ctrl) else 0)
        partes = []
        partes.append(f"{len(bloq)} portão(ões) bloqueante(s) capaz(es) de travar o fluxo" if bloq else "sem portão bloqueante")
        partes.append("protocolo de contenção/contingência registrado" if (tem_regra or tem_mit or tem_ctrl) else "falta regra explícita de parada de emergência no playbook/PIP")
        return {"nota": nota, "porque": "; ".join(partes).capitalize() + ".", "ids": []}
    return {"nota": None, "porque": "", "ids": []}


def seguranca(c: Ctx) -> dict:
    criterios, riscos = [], []
    for cid, nome, ref in CRITERIOS:
        linha = {"id": cid, "criterio": nome, "referencia": ref}
        for fase in ("asis", "tobe"):
            r = _criterio(c, cid, fase)
            r["nivel"] = _nivel_seg(r["nota"])
            r["sugestao"] = SUGESTAO[cid] if (r["nota"] is not None and r["nota"] < 70) else ""
            linha[fase] = r
            if r["nota"] is not None and r["nota"] < 70:
                prob = "Alta" if r["nota"] < 40 else "Média"
                riscos.append({"criterio": cid, "fase": fase, "risco": RISCO_TXT[cid], "probabilidade": prob,
                               "onde": ", ".join(r["ids"]) or "processo inteiro", "tratamento": SUGESTAO[cid],
                               "origem": f"inferido do critério {cid} ({r['nota']}/100)", "estimativa": True})
        a, b = linha["asis"]["nota"], linha["tobe"]["nota"]
        linha["variacao"] = None if a is None or b is None else b - a
        criterios.append(linha)
    for item in (c.d.get("seguranca") or {}).get("riscos") or []:
        if isinstance(item, dict) and _t(item.get("risco")):
            riscos.append({**{k: _t(v) for k, v in item.items()}, "origem": "seguranca.riscos informado"})

    def media(fase):
        ns = [x[fase]["nota"] for x in criterios if x[fase]["nota"] is not None]
        return (round(sum(ns) / len(ns)) if ns else None), len(ns)
    ma, na = media("asis")
    mt, nt = media("tobe")
    pend = [f"{x['id']} {x['criterio']} ({'AS IS' if f == 'asis' else 'TO BE'}): {x[f]['porque']}"
            for x in criterios for f in ("asis", "tobe") if x[f]["nota"] is None]
    return {"criterios": criterios, "riscos": riscos, "checklist": checklist(criterios),
            "nota": {"asis": ma, "tobe": mt, "medidos_asis": na, "medidos_tobe": nt, "total": len(CRITERIOS)},
            "nivel": {"asis": _nivel_seg(ma), "tobe": _nivel_seg(mt)},
            "pendencias": pend,
            "metodo": "Cada critério vale de 0 a 100 pela proporção de etapas que cumprem a boa prática. Critério sem dado no "
                      "mapeamento fica sem nota e fora da média. 70 ou mais = adequado; 40 a 69 = atenção; abaixo de 40 = crítico."}


CHECKLIST = [
    ("C01", "S1", "Cada cargo tem uma pessoa diferente que confere o trabalho dele?"),
    ("C02", "S1", "Ninguém aprova ou confere o próprio trabalho?"),
    ("C03", "S2", "Tudo o que sai da empresa (cliente, parceiro, público) passa por aprovação humana antes?"),
    ("C04", "S2", "A aprovação trava o envio de verdade, e não é só um aviso?"),
    ("C05", "S3", "Cada etapa diz o que é conferido e como?"),
    ("C06", "S4", "Cada etapa diz de onde vem a informação que ela usa?"),
    ("C07", "S5", "Está mapeado quais dados pessoais passam pelo processo e com qual base legal (LGPD)?"),
    ("C08", "S5", "Está definido quem acessa os dados pessoais, por quanto tempo ficam guardados e como são apagados?"),
    ("C09", "S6", "O acesso aos sistemas é individual e por perfil, sem senha compartilhada?"),
    ("C10", "S6", "Quem sai da equipe perde o acesso no mesmo dia?"),
    ("C11", "S7", "Toda etapa com IA tem uma pessoa que revisa a saída antes de o fluxo seguir?"),
    ("C12", "S7", "A IA não publica, paga nem envia nada sozinha?"),
    ("C13", "S8", "Nenhuma etapa crítica depende de uma pessoa só (existe substituto treinado)?"),
    ("C14", "S9", "Cada risco conhecido tem tratamento e um responsável?"),
    ("C15", "S10", "Existe um portão que para o fluxo quando uma regra é quebrada, e um jeito de parar tudo numa emergência?"),
]


def checklist(criterios: list) -> list:
    """15 perguntas para conferir ANTES de colocar o processo novo para rodar. A indicação vem da nota do critério
    no TO BE; quem responde de verdade é o responsável (o painel guarda a resposta no navegador)."""
    nota = {x["id"]: x["tobe"]["nota"] for x in criterios}
    out = []
    for cid, crit, pergunta in CHECKLIST:
        n = nota.get(crit)
        ind = ("Sem dado no mapeamento" if n is None else "O mapeamento indica que sim" if n >= 70
               else "Parcial no mapeamento" if n >= 40 else "O mapeamento não mostra")
        out.append({"id": cid, "criterio": crit, "pergunta": pergunta, "indicacao": ind, "nota_criterio": n})
    return out


# ------------------------------------------------------------------ maturidade de IA
DIMENSOES = [
    ("M1", "Processo padronizado", "IA só funciona bem em processo com entrada, saída, dono e controle definidos."),
    ("M2", "Dados e medição", "Sem linha de base e meta, não dá para saber se a IA melhorou o processo."),
    ("M3", "Uso de IA e automação", "Quanto do trabalho já tem apoio de IA ou roda sozinho."),
    ("M4", "Governança de IA", "Quem confere o que a IA produz, e o que a IA não pode fazer sozinha."),
    ("M5", "Papéis de pessoas e agentes", "Cada pessoa e cada agente de IA com missão, revisor e critério de aceite."),
    ("M6", "Conhecimento reutilizável", "Regras, decisões e evidências escritas viram contexto para os agentes."),
    ("M7", "Melhoria contínua", "Lacunas com causa, melhorias com dono e indicador, e medição de novo depois."),
]
DICAS = {
    "M1": ["Preencha entrada, saída, ator e controle de todas as etapas.", "Escreva cada etapa como verbo + objeto (uma ação só).",
           "Separe o caminho principal dos caminhos alternativos (campo «Só se»)."],
    "M2": ["Defina para cada indicador a linha de base (hoje) e a meta (data e número).", "Ligue cada melhoria a um indicador.",
           "Guarde de onde vem cada número (sistema, planilha, relatório)."],
    "M3": ["Comece pela etapa repetitiva, com regra clara e baixo risco, como apoio de IA (rascunho, resumo, classificação).",
           "Só automatize por completo depois de medir a taxa de acerto da IA na etapa.",
           "Marque no TO BE o tipo de automação de cada etapa (Manual, Apoio de IA, Automatizada)."],
    "M4": ["Ponha portão humano bloqueante em tudo que sai para fora ou mexe com dinheiro, contrato ou dado pessoal.",
           "Escreva no playbook o que a IA nunca pode fazer sozinha.", "Registre o que a IA gerou e quem aprovou."],
    "M5": ["Dê a cada agente de IA missão, revisor humano e critério de aceite, como a um cargo.",
           "Evite cargo que entrega duas coisas: divida.", "Defina a quem cada cargo responde."],
    "M6": ["Registre as decisões com data, quem decidiu e o porquê.", "Transforme as regras do playbook em regras do kit agêntico (.mdc).",
           "Ligue as etapas às evidências (minuto do vídeo, documento)."],
    "M7": ["Registre a causa raiz de cada lacuna.", "Dê dono, prazo e indicador a cada melhoria.",
           "Teste o processo no Live e meça de novo depois de cada mudança."],
}

# Para o processo novo: o que fazer na implantação para o nível desenhado virar nível real (não repete as dicas do AS IS).
RECO_TOBE = {
    "M1": ["Teste cada etapa no Live e ajuste a entrada, a saída ou o controle que não funcionar na prática.",
           "Revise o fluxo sempre que mudar um sistema ou um cargo."],
    "M2": ["Meça a linha de base antes de ligar a IA, para ter com o que comparar.",
           "Acompanhe os indicadores do PIP a cada ciclo e registre o resultado no painel."],
    "M3": ["Ligue a IA uma etapa por vez, começando pelas marcadas como «Apoio de IA».",
           "Só passe uma etapa para «Automatizada» depois de medir a taxa de acerto da IA nela."],
    "M4": ["Guarde o registro do que cada agente gerou e de quem aprovou (trilha de auditoria).",
           "Revise os portões e o limite inegociável depois dos primeiros ciclos reais."],
    "M5": ["Na primeira rodada, o revisor humano confere 100% das entregas dos agentes.",
           "Diminua a conferência só onde a taxa de acerto medida permitir."],
    "M6": ["Atualize memoria.md e aprendizados.md do kit agêntico a cada decisão nova.",
           "Versione o playbook e registre o porquê de cada mudança."],
    "M7": ["Rode o Live depois da implantação e compare com o AS IS.",
           "Transforme cada problema do Live em lacuna com causa e em melhoria com dono."],
}


def _nivel(frac) -> int:
    return max(1, min(5, 1 + round(4 * max(0.0, min(1.0, frac)))))


def _dim(c: Ctx, did: str, fase: str):
    acts = c.acts(fase)
    n = len(acts) or 1
    if not c.acts(fase):
        return None, "Sem atividades mapeadas."
    if did == "M1":
        cheias = [a for a in acts if all(_t(a.get(k)) for k in ("actor", "input", "output")) and _t(a.get("control")) and not AUSENCIA.search(_t(a.get("control")))]
        return _nivel(len(cheias) / n), f"{len(cheias)} de {len(acts)} etapas com ator, entrada, saída e controle efetivo."
    if did == "M2":
        if fase == "asis":
            # fonte do mapeamento não é medição do processo: vale a linha de base e o que as etapas já medem
            base = 1.0 if _t(c.success.get("baseline")) else 0.0
            medem = [a for a in acts if MEDE.search(_t(a.get("control"))) and not AUSENCIA.search(_t(a.get("control")))]
            return _nivel(0.4 * base + 0.6 * len(medem) / n), ("Linha de base de hoje " + ("registrada" if base else "não registrada")
                                                               + f"; {len(medem)} de {len(acts)} etapas acompanham algum número no controle.")
        kpi_ok = [k for k in c.kpis if _t(k.get("baseline")) and _t(k.get("target"))]
        ind = [m for m in c.impr if _t(m.get("indicator"))]
        frac_k = (len(kpi_ok) / len(c.kpis)) if c.kpis else 0.0
        frac_i = (len(ind) / len(c.impr)) if c.impr else 0.0
        return _nivel(0.6 * frac_k + 0.4 * frac_i), (f"{len(kpi_ok)} de {len(c.kpis)} indicadores do PIP com linha de base e meta; "
                                                    f"{len(ind)} de {len(c.impr)} melhorias com indicador.")
    if did == "M3":
        if fase == "asis":
            ia = [a for a in acts if _usa_ia_asis(c, a)]
            frac = len(ia) / n
            nivel = 1 if not ia else min(3, _nivel(frac * 0.5))
            return nivel, (f"{len(ia)} de {len(acts)} etapas citam IA ou automação" + (f" ({', '.join(_t(a.get('id')) for a in ia)})" if ia else "")
                           + "; o uso no processo atual não tem tipo de automação definido.")
        apoio = [a for a in acts if _k(a.get("automation")).startswith("apoio") or _k(a.get("automation")).startswith("hibrid")]
        auto = [a for a in acts if _k(a.get("automation")).startswith("automatiz")]
        frac = (0.6 * len(apoio) + 1.0 * len(auto)) / n
        return _nivel(frac), f"{len(apoio)} etapa(s) com apoio de IA ou híbridas e {len(auto)} automatizada(s), de {len(acts)}."
    if did == "M4":
        if fase == "asis":
            ia = [a for a in acts if _usa_ia_asis(c, a)]
            gates = [a for a in acts if _k(a.get("id")) in c.gate_por_ativ]
            if not ia:
                return 1, "Sem uso de IA mapeado e sem regra para quando ela entrar."
            return (2 if gates else 1), f"{len(ia)} etapa(s) usam IA sem regra registrada de conferência" + (f"; {len(gates)} com portão." if gates else ".")
        ia = [a for a in acts if _k(a.get("automation")) and _k(a.get("automation")) != "manual"]
        sup = [a for a in ia if _k(a.get("id")) in c.gate_por_ativ or HUMANO_APROVA.search(_t(a.get("control")))
               or _t((c.role.get(_k(a.get("actor"))) or {}).get("reviewer"))]
        regras_ia = [r for r in c.rules if IA_TXT.search(_t(r.get("rule"))) or HUMANO_APROVA.search(_t(r.get("rule")))]
        guard = 1.0 if _t(c.success.get("guardrail")) else 0.0
        frac = 0.5 * ((len(sup) / len(ia)) if ia else 0.0) + 0.25 * min(1.0, len(regras_ia) / 2) + 0.25 * guard
        return _nivel(frac), (f"{len(sup)} de {len(ia)} etapas com IA têm conferência humana; {len(regras_ia)} regra(s) do playbook sobre revisão ou IA; "
                              + ("limite inegociável definido." if guard else "sem limite inegociável."))
    if did == "M5":
        if fase == "asis":
            atuais = [r for r in c.roles if _k(r.get("asisStatus")) in ("mantido", "alterado", "existente")]
            if not atuais:
                return 1, "Nenhum cargo do processo atual descrito (todos aparecem como novos)."
            def_ = [r for r in atuais if _t(r.get("mission")) and _t(r.get("reportsTo")) and _k(r.get("reportsTo")) != "a confirmar"]
            return _nivel(0.6 * len(def_) / len(atuais)), f"{len(def_)} de {len(atuais)} cargos atuais com missão e a quem respondem."
        completos = [r for r in c.roles if _t(r.get("mission")) and _t(r.get("reviewer")) and _t(r.get("acceptanceCriteria"))]
        agentes = [r for r in c.roles if _k(r.get("kind")) in ("agente", "hibrido")]
        ag_ok = [r for r in agentes if r in completos]
        frac = 0.6 * (len(completos) / len(c.roles) if c.roles else 0) + 0.4 * (len(ag_ok) / len(agentes) if agentes else 0)
        return _nivel(frac), (f"{len(completos)} de {len(c.roles)} cargos com missão, revisor e critério de aceite; "
                              f"{len(ag_ok)} de {len(agentes)} agentes de IA completos.")
    if did == "M6":
        fonte = sum(1 for a in acts if _t(a.get("source"))) / n
        if fase == "asis":
            ev = 1.0 if c.evid else 0.0
            return _nivel(0.2 * fonte + 0.1 * ev), ("O processo atual não tem playbook próprio registrado; o que existe por escrito é o "
                                                    f"próprio mapeamento ({round(fonte * 100)}% das etapas com fonte"
                                                    + (f", {len(c.evid)} evidência(s) analisada(s))." if c.evid else ")."))
        frac = 0.35 * min(1.0, len(c.rules) / 4) + 0.25 * min(1.0, len(c.decisions) / 2) + 0.2 * fonte + 0.2 * (1.0 if c.evid else 0.0)
        return _nivel(frac), f"{len(c.rules)} regra(s) e {len(c.decisions)} decisão(ões) no playbook; {round(fonte * 100)}% das etapas com fonte."
    if did == "M7":
        if fase == "asis":
            causa = [g for g in c.gaps if _t(g.get("rootCause"))]
            if not c.gaps:
                return 1, "Nenhuma lacuna registrada no processo atual."
            return _nivel(0.5 * len(causa) / len(c.gaps)), f"{len(c.gaps)} lacuna(s) registradas; {len(causa)} com causa raiz."
        cheias = [m for m in c.impr if _t(m.get("owner")) and _t(m.get("indicator")) and (_t(m.get("term")) or _t(m.get("due")))]
        live = (c.d.get("live") or {}).get("sessions") or []
        frac = 0.7 * ((len(cheias) / len(c.impr)) if c.impr else 0.0) + 0.3 * (1.0 if live else 0.0)
        return _nivel(frac), (f"{len(cheias)} de {len(c.impr)} melhorias com dono, prazo e indicador; "
                              + (f"{len(live)} sessão(ões) de teste no Live." if live else "processo ainda não testado no Live."))
    return None, ""


def _etapa_ia(c: Ctx, a: dict, fase: str) -> dict:
    """Leitura de UMA etapa: como ela usa IA e o que falta para usar com segurança. Só olha campos do mapeamento."""
    aid, ator = _t(a.get("id")), _t(a.get("actor"))
    role = c.role.get(_k(ator)) or {}
    ctrl = _t(a.get("control"))
    controle_ok = bool(ctrl) and not AUSENCIA.search(ctrl)
    externa = _k(a.get("external")) == "sim"
    portao = _k(a.get("id")) in c.gate_por_ativ
    if fase == "tobe":
        auto = _t(a.get("automation"))
        ka = _k(auto)
        modo = ("Não informado" if not auto else "Automatizada" if ka.startswith("automatiz")
                else "IA com apoio humano" if (ka.startswith("apoio") or ka.startswith("hibrid") or ka.startswith("híbrid")) else
                "Manual" if ka == "manual" else auto)
        origem = f"tobe {aid}.automation"
        rev = _t(role.get("reviewer"))
        revisor = bool(rev) and _k(rev) != _k(ator)
    else:
        usa = _usa_ia_asis(c, a)
        modo = "Cita IA ou automação" if usa else "Manual (pelo texto)"
        origem = f"asis {aid} (texto da etapa e lacunas ligadas)"
        revisor = bool(HUMANO_APROVA.search(ctrl)) and controle_ok
    usa_ia = modo in ("Automatizada", "IA com apoio humano", "Cita IA ou automação")
    falta = []
    if usa_ia and not revisor:
        falta.append("ninguém diferente de quem executa confere a saída da IA")
    if usa_ia and not controle_ok:
        falta.append("a etapa não registra o que é conferido")
    if externa and not portao:
        falta.append("sai da empresa sem portão de aprovação")
    if modo == "Automatizada" and externa:
        falta.append("etapa automatizada com saída externa: precisa de aprovação humana antes do envio")
    if modo == "Não informado":
        falta.append("o tipo de automação não foi informado")
    if falta:
        situacao, tom = "Atenção", "warn"
        if usa_ia and (not revisor or (externa and not portao)):
            situacao, tom = "Risco", "bad"
    else:
        situacao, tom = ("Pronta" if usa_ia else "Manual"), ("good" if usa_ia else "none")
    if falta:
        reco = "Antes de ligar a IA aqui: " + "; ".join(falta) + "."
    elif usa_ia:
        reco = ("Meça a taxa de acerto nas primeiras execuções e registre os erros em aprendizados."
                if fase == "tobe" else "Registre no mapeamento quem confere essa etapa e qual ferramenta de IA é usada.")
    else:
        reco = ("Candidata a apoio de IA só se for repetitiva e com regra clara; decisão e relacionamento ficam com pessoas."
                if fase == "tobe" else "Sem IA hoje. Avalie no TO BE se é repetitiva e com regra clara.")
    return {"id": aid, "atividade": _t(a.get("activity")), "cargo": ator, "modo": modo, "revisor": revisor,
            "controle": controle_ok, "externa": externa, "portao": portao, "situacao": situacao, "tom": tom,
            "falta": falta, "recomendacao": reco, "origem": origem}


def maturidade_ia(c: Ctx) -> dict:
    dims = []
    testado = bool((c.d.get("live") or {}).get("sessions"))
    for did, nome, porque_importa in DIMENSOES:
        linha = {"id": did, "dimensao": nome, "importancia": porque_importa}
        for fase in ("asis", "tobe"):
            nv, pq = _dim(c, did, fase)
            if fase == "tobe" and nv == 5 and not testado:
                nv, pq = 4, pq + " Nível 5 só depois de o processo novo rodar e ser medido (teste no Live ou indicadores após a implantação)."
            linha[fase] = {"nivel": nv, "nome": NIVEL_MAT.get(nv, "Sem dado"), "porque": pq,
                           "recomendacoes": ([] if nv is None or nv >= 5 else (DICAS[did] if fase == "asis" else RECO_TOBE[did]))}
        dims.append(linha)

    def media(f):
        ns = [x[f]["nivel"] for x in dims if x[f]["nivel"] is not None]
        return round(sum(ns) / len(ns), 1) if ns else None
    ma, mt = media("asis"), media("tobe")
    prox = []
    for x in sorted(dims, key=lambda x: (x["tobe"]["nivel"] or 0)):
        if x["tobe"]["nivel"] is not None and x["tobe"]["nivel"] < 4:
            prox.append(f"{x['dimensao']} (nível {x['tobe']['nivel']} no TO BE): {RECO_TOBE[x['id']][0]}")
    return {"dimensoes": dims, "media": {"asis": ma, "tobe": mt},
            "nome": {"asis": NIVEL_MAT.get(round(ma)) if ma else "Sem dado", "tobe": NIVEL_MAT.get(round(mt)) if mt else "Sem dado"},
            "escala": NIVEL_MAT, "proximos_passos": prox[:4],
            "etapas": {f: [_etapa_ia(c, a, f) for a in c.acts(f)] for f in ("asis", "tobe")},
            "metodo": "Nível de 1 (Inicial) a 5 (Otimizado) por dimensão, calculado pela proporção de etapas, cargos e melhorias que "
                      "cumprem cada prática. O TO BE mede o processo desenhado, não o resultado: confirme no Live depois de implantar."}


# ------------------------------------------------------------------ eficiência e ferramentas (v4.6.0)
ACESSO_INDIRETO_RX = re.compile(
    r"(?i)\b(entrar|acessar|abrir|navegar|clicar|selecionar|filtrar|exportar|baixar|download|"
    r"descompactar|unzip|procurar|buscar|pesquisar)\b.{0,45}\b(painel|portal|sistema|relat[oó]rio|"
    r"pasta|onedrive|drive|sharepoint|zip|planilha|arquivo|extrato|documento|tela|menu|link)\b|"
    r"\b(ctrl\s*\+\s*[fl]|ctrl\s*[fl]|control\s*[fl]|baixar\s+(o\s+)?zip|clicar\s+no\s+link)\b"
)
PONTE_HUMANA_RX = re.compile(
    r"(?i)\b(copiar|colar|ctrl\s*\+\s*[cv]|transcrever|redigitar|preencher\s+manual\w*|"
    r"consolidar\s+(em\s+)?planilha|repassar|encaminhar|enviar\s+por\s+(e-?mail|whatsapp|chat|slack|teams)|"
    r"subir\s+(o\s+)?arquivo|importar\s+manual\w*|cruzar\s+(em\s+)?planilha|excel\s+manual)\b"
)
TRABALHO_UNITARIO_RX = re.compile(
    r"(?i)\b(um\s+(por|a)\s+um|uma?\s+(por|a)\s+uma?|item\s+a\s+item|arquivo\s+por\s+arquivo|"
    r"registro\s+por\s+registro|checar\s+(se\s+chegou|caixa|e-?mail|manual\w*)|"
    r"verificar\s+(se\s+chegou|manual\w*)|acompanhar\s+(diariamente|manual\w*))\b"
)
TACITO_RX = re.compile(
    r"(?i)\b(cabe[çc]a|intui[çc][ãa]o|mem[oó]ria|informal\w*|boca\s+a\s+boca|confer[êe]ncia\s+visual|"
    r"olh[oô]metro|sem\s+crit[eé]rio|sem\s+regra)\b"
)
RETRABALHO_ESPERA_RX = re.compile(
    r"(?i)\b(retrabalho|reenviar|cobrar\s+retorno|investigar\s+por\s+e-?mail|aguardar|esperar\s+resposta|fila\s+manual)\b"
)

_SYS_IGNORE = {"", "nenhum", "nenhuma", "n/a", "-", "a confirmar", "não informado", "nao informado"}


def _act_text(a: dict) -> str:
    return " ".join(_t(a.get(k)) for k in ("activity", "input", "output", "system", "control") if _t(a.get(k)))


def _detect_frictions(a: dict) -> list[tuple[str, str]]:
    """Retorna lista de (categoria, diagnostico_resumido) detectados no texto da atividade."""
    txt = _act_text(a)
    if not txt:
        return []
    found = []
    if ACESSO_INDIRETO_RX.search(txt):
        found.append(("Acesso indireto", "Navegação/extração/busca manual em interface ou pasta para chegar ao dado."))
    if PONTE_HUMANA_RX.search(txt):
        found.append(("Ponte entre sistemas", "Transferência, cópia ou consolidação manual de dados entre ferramentas."))
    if TRABALHO_UNITARIO_RX.search(txt):
        found.append(("Trabalho unitário", "Processamento item a item ou checagem manual em vez de lote/evento."))
    if TACITO_RX.search(txt):
        found.append(("Conhecimento tácito", "Dependência de intuição, memória ou conferência visual sem regra objetiva."))
    if RETRABALHO_ESPERA_RX.search(txt):
        found.append(("Handoffs e filas", "Espera, cobrança manual ou ida e volta por falha evitável antes."))
    return found


def _flow_transitions(acts: list[dict], field: str) -> int:
    """Conta transições entre valores distintos de `field` (actor ou system) ao longo do fluxo."""
    if len(acts) < 2:
        return 0
    by_id = {_k(a.get("id")): a for a in acts if a.get("id")}
    edges = 0
    has_deps = any(_ids(a.get("dependsOn")) for a in acts)
    if has_deps:
        for a in acts:
            cur = _k(a.get(field))
            if not cur or cur in _SYS_IGNORE:
                continue
            for dep_id in _ids(a.get("dependsOn")):
                prev = by_id.get(_k(dep_id))
                if not prev:
                    continue
                pv = _k(prev.get(field))
                if pv and pv not in _SYS_IGNORE and pv != cur:
                    edges += 1
        return edges
    prev_val = ""
    for a in acts:
        cur = _k(a.get(field))
        if not cur or cur in _SYS_IGNORE:
            continue
        if prev_val and cur != prev_val:
            edges += 1
        prev_val = cur
    return edges


def _distinct_systems(acts: list[dict]) -> list[str]:
    seen, out = set(), []
    for a in acts:
        raw = _t(a.get("system"))
        k = _k(raw)
        if k and k not in _SYS_IGNORE and k not in seen:
            seen.add(k)
            out.append(raw)
    return out


def _build_suggestion_for(cat: str, a: dict) -> tuple[str, str]:
    sys_name = _t(a.get("system")) or "ferramenta atual"
    if cat == "Acesso indireto":
        return (
            f"Por que reproduzir cliques/filtros ou buscas manuais em {sys_name} se o critério já pode ser automatizado na origem?",
            "Ir direto à fonte (API, consulta já filtrada ou webhook) ou ler e cruzar toda a pasta/pacote em lote, eliminando cliques e buscas manuais."
        )
    if cat == "Ponte entre sistemas":
        return (
            "Por que manter uma pessoa ou etapa copiando e repassando dados entre ferramentas?",
            "Integrar origem e destino via conector/API, webhook ou script único (ou construir um conector dedicado) com validação automática."
        )
    if cat == "Trabalho unitário":
        return (
            "Por que operar um item/arquivo por vez ou checar manualmente se chegou demanda?",
            "Disparar por evento na chegada e processar/cruzar todo o lote automaticamente em uma única execução."
        )
    if cat == "Conhecimento tácito":
        return (
            "Por que depender de memória ou conferência visual sem critério explícito?",
            "Codificar critérios objetivos no playbook/regras ou validar automaticamente na entrada antes de acionar pessoas."
        )
    return (
        "Por que essa espera ou retrabalho acontece nesta altura do fluxo?",
        "Antecipar validação na entrada (shift-left), eliminar idas e vindas por chat/e-mail e padronizar exceções."
    )


def _norm_tool_action(v: str) -> str:
    k = _k(v)
    if "construir" in k:
        return "Construir ferramenta"
    if "lote" in k:
        return "Processar em lote"
    if "integrar" in k or "api" in k or "direto" in k:
        return "Integrar direto"
    if "substituir" in k or "trocar" in k:
        return "Substituir"
    return "Manter" if k else "A avaliar"


def eficiencia(c: Ctx) -> dict:
    """Senso crítico sistêmico de eficiência (AS IS × TO BE) e mapa visual de ferramentas com capturas."""
    asis_n, tobe_n = len(c.asis), len(c.tobe)
    hand_a, hand_b = _flow_transitions(c.asis, "actor"), _flow_transitions(c.tobe, "actor")
    sys_sw_a, sys_sw_b = _flow_transitions(c.asis, "system"), _flow_transitions(c.tobe, "system")
    sys_list_a, sys_list_b = _distinct_systems(c.asis), _distinct_systems(c.tobe)

    asis_frictions = []
    for a in c.asis:
        for cat, desc in _detect_frictions(a):
            asis_frictions.append((a, cat, desc))

    tobe_unjustified_frictions = []
    for a in c.tobe:
        has_note = bool(_t(a.get("efficiencyNote")) or _t(a.get("constraint")))
        if has_note:
            continue
        for cat, desc in _detect_frictions(a):
            if cat in ("Acesso indireto", "Ponte entre sistemas", "Trabalho unitário", "Conhecimento tácito"):
                tobe_unjustified_frictions.append((a, cat, desc))

    auto_count = sum(1 for a in c.tobe if _k(a.get("automation")).startswith(("automatiz", "apoio", "hibrid")))
    auto_pct = _pct(auto_count, tobe_n)

    # Capturas disponíveis para vínculo com ferramentas
    all_caps = []
    for ev in c.evid:
        ev_title = _t(ev.get("title"))
        for cap in ev.get("captures") or []:
            if not isinstance(cap, dict):
                continue
            all_caps.append({
                "id": _t(cap.get("id")),
                "evTitle": ev_title,
                "time": _t(cap.get("time")),
                "title": _t(cap.get("title")),
                "note": _t(cap.get("note")),
                "file": _t(cap.get("file")),
                "tool": _t(cap.get("tool")),
                "omitted": bool(cap.get("omitted") or cap.get("sensitive")),
                "refs": [_t(r) for r in (cap.get("refs") or []) if _t(r)],
            })

    # Mapa de ferramentas (declaradas em tools[] + auto-descobertas de system/roles.tools)
    ferramentas = []
    seen_tools: dict[str, dict] = {}
    used_tool_ids = {_t(t.get("id")).upper() for t in c.tools if _t(t.get("id"))}

    def _next_fid() -> str:
        n = 1
        while f"F{n}" in used_tool_ids:
            n += 1
        used_tool_ids.add(f"F{n}")
        return f"F{n}"

    def _acts_for_tool(name_key: str, explicit_ids: list[str], acts: list[dict]) -> list[dict]:
        exp_k = {_k(x) for x in explicit_ids}
        out, got = [], set()
        for a in acts:
            aid_k = _k(a.get("id"))
            sys_k = _k(a.get("system"))
            if aid_k in exp_k or (name_key and sys_k and (sys_k == name_key or name_key in sys_k)):
                if aid_k not in got:
                    got.add(aid_k)
                    out.append(a)
        return out

    def _caps_for_tool(fid: str, name_key: str, cap_refs: list[str], act_ids: set[str]) -> list[dict]:
        ref_set = {_k(x) for x in cap_refs}
        fid_k = _k(fid)
        matched, got = [], set()
        for idx, cp in enumerate(all_caps):
            ck = _k(cp["id"]) or f"idx_{idx}"
            if ck in got:
                continue
            cp_refs = {_k(r) for r in cp["refs"]}
            cp_tool = _k(cp["tool"])
            hit = (
                (ck in ref_set)
                or (fid_k and fid_k in cp_refs)
                or (fid_k and cp_tool == fid_k)
                or (name_key and cp_tool and (cp_tool == name_key or name_key in cp_tool or cp_tool in name_key))
                or bool(act_ids & cp_refs)
            )
            if hit:
                got.add(ck)
                matched.append(cp)
        return matched

    for t in c.tools:
        tid = _t(t.get("id")) or _next_fid()
        name = _t(t.get("name")) or tid
        nk = _k(name)
        asis_acts = _acts_for_tool(nk, _ids(t.get("asisIds")), c.asis)
        tobe_acts = _acts_for_tool(nk, _ids(t.get("tobeIds")), c.tobe)
        act_id_keys = {_k(a.get("id")) for a in asis_acts + tobe_acts}
        frics = []
        for a in asis_acts + tobe_acts:
            for cat, _ in _detect_frictions(a):
                if cat not in frics:
                    frics.append(cat)
        bs = t.get("buildSpec") if isinstance(t.get("buildSpec"), dict) else {}
        construir = None
        if any(_t(bs.get(k)) for k in ("type", "inputs", "outputs", "autonomyGain")):
            construir = {
                "tipo": _t(bs.get("type")) or "Ferramenta dedicada",
                "entradas": _t(bs.get("inputs")) or "A definir",
                "saidas": _t(bs.get("outputs")) or "A definir",
                "ganho": _t(bs.get("autonomyGain")) or "Redução de trabalho manual",
            }
        item = {
            "id": tid,
            "nome": name,
            "categoria": _t(t.get("category")) or "Sistema / Ferramenta",
            "acao": _norm_tool_action(_t(t.get("action"))),
            "uso_hoje": _t(t.get("currentUsage")) or ("; ".join(_t(a.get("activity")) for a in asis_acts) or "Uso no fluxo atual não detalhado."),
            "atrito": _t(t.get("friction")) or (", ".join(frics) if frics else "Sem atrito crítico registrado."),
            "como_melhorar": _t(t.get("proposedApproach")) or ("; ".join(_t(a.get("activity")) for a in tobe_acts) or "Avaliar integração direta ou eliminação no TO BE."),
            "asis_ids": [_t(a.get("id")) for a in asis_acts if _t(a.get("id"))],
            "tobe_ids": [_t(a.get("id")) for a in tobe_acts if _t(a.get("id"))],
            "etapas_eliminadas": _ids(t.get("eliminatesSteps")),
            "capturas": _caps_for_tool(tid, nk, _ids(t.get("captureRefs")), act_id_keys),
            "construir": construir,
            "origem": _t(t.get("source")) or f"tools {tid}",
            "autoral": True,
        }
        ferramentas.append(item)
        if nk:
            seen_tools[nk] = item

    # Auto-descoberta de ferramentas a partir de asis/tobe.activities[].system e roles[].tools
    discovered_names = []
    for a in c.asis + c.tobe:
        s = _t(a.get("system"))
        if s and _k(s) not in _SYS_IGNORE:
            discovered_names.append((s, f"activities {_t(a.get('id'))}.system"))
    for r in c.roles:
        for part in re.split(r"[,;/]", _t(r.get("tools"))):
            s = _t(part)
            if s and _k(s) not in _SYS_IGNORE:
                discovered_names.append((s, f"roles {_t(r.get('name'))}.tools"))

    for raw_name, src_ref in discovered_names:
        nk = _k(raw_name)
        if nk in seen_tools or any(nk in k or k in nk for k in seen_tools if len(k) >= 4 and len(nk) >= 4):
            continue
        fid = _next_fid()
        asis_acts = _acts_for_tool(nk, [], c.asis)
        tobe_acts = _acts_for_tool(nk, [], c.tobe)
        act_id_keys = {_k(a.get("id")) for a in asis_acts + tobe_acts}
        frics = []
        for a in asis_acts + tobe_acts:
            for cat, desc in _detect_frictions(a):
                if (cat, desc) not in frics:
                    frics.append((cat, desc))
        if frics:
            acao = "Integrar direto" if any(cat == "Acesso indireto" for cat, _ in frics) else "Construir ferramenta"
            como_mel = "Substituir operação manual nesta ferramenta por acesso direto à fonte, processamento em lote ou conector dedicado."
        elif asis_acts and not tobe_acts:
            acao = "Substituir"
            como_mel = "Ferramenta usada no AS IS e removida/substituída no fluxo TO BE."
        elif tobe_acts and not asis_acts:
            acao = "Integrar direto"
            como_mel = "Nova ferramenta prevista para o TO BE."
        else:
            acao = "Manter"
            como_mel = "Mantida no TO BE; revisar se há oportunidade de automação direta ou integração."
        item = {
            "id": fid,
            "nome": raw_name,
            "categoria": "Descoberta do mapeamento",
            "acao": acao,
            "uso_hoje": "; ".join(f"{_t(a.get('id'))}: {_t(a.get('activity'))}" for a in asis_acts) or "Citada nos cargos/etapas sem detalhe de uso no AS IS.",
            "atrito": "; ".join(f"{cat}: {desc}" for cat, desc in frics) or "Sem sinal textual de atrito detectado automaticamente.",
            "como_melhorar": como_mel,
            "asis_ids": [_t(a.get("id")) for a in asis_acts if _t(a.get("id"))],
            "tobe_ids": [_t(a.get("id")) for a in tobe_acts if _t(a.get("id"))],
            "etapas_eliminadas": [],
            "capturas": _caps_for_tool(fid, nk, [], act_id_keys),
            "construir": None,
            "origem": src_ref,
            "autoral": False,
        }
        ferramentas.append(item)
        seen_tools[nk] = item

    # Críticas consolidadas (autorais + detectadas automaticamente sem duplicar)
    criticas = []
    covered_keys = set()
    for idx, ec in enumerate(c.ef_critiques, 1):
        eid = _t(ec.get("id")) or f"EC{idx}"
        act_ids = _ids(ec.get("activityIds"))
        tool_ids = _ids(ec.get("toolIds"))
        cat = _t(ec.get("category")) or "Eficiência do fluxo"
        for aid in act_ids:
            covered_keys.add((_k(cat), _k(aid)))
        criticas.append({
            "id": eid,
            "categoria": cat,
            "fase": _t(ec.get("phase")) or "ambos",
            "gravidade": _t(ec.get("severity")) or "Alta",
            "titulo": _t(ec.get("title")) or cat,
            "hoje": _t(ec.get("today")) or "Não informado.",
            "questionamento": _t(ec.get("question")) or "Por que manter esta etapa neste formato?",
            "proposto": _t(ec.get("proposed")) or "Avaliar eliminação, acesso direto à fonte ou ferramenta dedicada.",
            "atividades": act_ids,
            "ferramentas": tool_ids,
            "etapas_eliminadas": _ids(ec.get("eliminatesSteps")),
            "origem": _t(ec.get("source")) or f"efficiencyCritiques {eid}",
            "autoral": True,
        })

    auto_idx = 1

    def _add_auto_crit(cat, fase, sev, titulo, hoje, quest, prop, acts_ids, origem):
        nonlocal auto_idx
        cid = f"AUTO-{auto_idx}"
        auto_idx += 1
        criticas.append({
            "id": cid, "categoria": cat, "fase": fase, "gravidade": sev, "titulo": titulo,
            "hoje": hoje, "questionamento": quest, "proposto": prop,
            "atividades": acts_ids, "ferramentas": [], "etapas_eliminadas": [],
            "origem": origem, "autoral": False,
        })

    # Espelhamento estrutural do AS IS no TO BE
    asis_indirect = {(_k(a.get("id")), cat) for a, cat, _ in asis_frictions}
    espelho_acts = [a for a, cat, _ in tobe_unjustified_frictions if cat in ("Acesso indireto", "Ponte entre sistemas")]
    alerta_espelho = False
    espelho_msg = ""
    if espelho_acts:
        alerta_espelho = True
        ids_esp = [_t(a.get("id")) for a in espelho_acts if _t(a.get("id"))]
        espelho_msg = (f"O TO BE mantém sinais de acesso indireto ou ponte manual em {', '.join(ids_esp)} sem justificativa técnica "
                       "em efficiencyNote. Avalie ir direto à fonte, processar em lote ou construir um conector.")
        if not any(_k(x["categoria"]).startswith("espelhamento") for x in criticas):
            _add_auto_crit(
                "Espelhamento do AS IS", "tobe", "Crítica",
                "TO BE replica navegação/ponte manual do AS IS",
                f"Etapas {', '.join(ids_esp)} no TO BE ainda descrevem cliques, downloads, buscas manuais ou cópia entre sistemas.",
                "Estamos automatizando a coreografia humana gravada no AS IS em vez de ir direto à fonte do dado?",
                "Colapsar etapas de tela/download conectando direto à API/consulta filtrada, leitura em lote da pasta ou conector dedicado.",
                ids_esp, f"tobe {', '.join(ids_esp)}",
            )
    elif asis_n and tobe_n and tobe_n >= asis_n and auto_pct is not None and auto_pct < 50 and not c.ef_critiques:
        alerta_espelho = True
        espelho_msg = (f"O TO BE tem {tobe_n} etapas (contra {asis_n} no AS IS) e apenas {auto_pct}% com IA ou automação. "
                       "Confirme se o fluxo foi realmente redesenhado ou apenas documentado com pequenas variações.")

    # Críticas por atividade detectadas pelas heurísticas (AS IS e TO BE)
    for fase, lista in (("tobe", tobe_unjustified_frictions), ("asis", asis_frictions)):
        for a, cat, desc in lista:
            aid = _t(a.get("id"))
            if (_k(cat), _k(aid)) in covered_keys:
                continue
            covered_keys.add((_k(cat), _k(aid)))
            q, prop = _build_suggestion_for(cat, a)
            _add_auto_crit(
                cat, fase, "Alta" if fase == "tobe" else "Média",
                f"{cat} na etapa {aid}: {_t(a.get('activity'))}",
                f"{desc} Sistema citado: {_t(a.get('system')) or 'não informado'}.",
                q, prop, [aid] if aid else [], f"{fase} {aid}",
            )

    # Fragmentação de ferramentas -> oportunidade de construir ferramenta / centralizar
    if len(sys_list_a) >= 3 and sys_sw_a >= 2 and not any("construir" in _k(x["categoria"]) for x in criticas):
        _add_auto_crit(
            "Construir ferramenta", "ambos", "Média",
            f"Fluxo fragmentado em {len(sys_list_a)} ferramentas no AS IS ({sys_sw_a} trocas)",
            f"O processo atual alterna entre {', '.join(sys_list_a[:5])}{'...' if len(sys_list_a) > 5 else ''}.",
            "Faz sentido manter o operador pulando entre tantas telas ou um conector/mini-app próprio resolveria o fluxo de ponta a ponta?",
            "Avaliar construir ferramenta dedicada (script em lote, conector API, MCP ou painel único) integrando as pontas sem transferência manual.",
            [], "asis.activities[].system",
        )

    ferr_construir = sum(1 for f in ferramentas if f["acao"] == "Construir ferramenta")
    resumo = {
        "etapas": {"asis": asis_n, "tobe": tobe_n, "variacao": tobe_n - asis_n},
        "handoffs": {"asis": hand_a, "tobe": hand_b, "variacao": hand_b - hand_a},
        "trocas_sistema": {"asis": sys_sw_a, "tobe": sys_sw_b, "variacao": sys_sw_b - sys_sw_a},
        "ferramentas_distintas": {"asis": len(sys_list_a), "tobe": len(sys_list_b)},
        "autonomia_tobe_pct": auto_pct,
        "sinais_atrito": {"asis": len({a.get("id") for a, _, _ in asis_frictions}), "tobe": len({a.get("id") for a, _, _ in tobe_unjustified_frictions})},
        "alerta_espelhamento": alerta_espelho,
        "espelhamento_msg": espelho_msg,
        "ferramentas_construir": ferr_construir,
        "total_criticas": len(criticas),
        "total_ferramentas": len(ferramentas),
    }
    return {
        "resumo": resumo,
        "criticas": criticas,
        "ferramentas": ferramentas,
        "metodo": "Calculado a partir de efficiencyCritiques[], tools[], evidences[] e sinais operacionais das atividades AS IS × TO BE.",
    }


# ------------------------------------------------------------------ comparativo AS IS x TO BE, CPM e ROI
_STOP_WORDS = {"para", "com", "sem", "uma", "umas", "uns", "das", "dos", "pelo", "pela", "sobre", "entre", "apos", "antes", "depois", "como", "mais", "menos", "cada", "todo", "toda", "nao", "sim"}


def _tokens_cmp(a: dict) -> set[str]:
    txt = " ".join(_t(a.get(k)) for k in ("activity", "output", "input", "actor"))
    return {w for w in re.findall(r"[a-z0-9]+", _k(txt)) if len(w) >= 3 and w not in _STOP_WORDS}


def _jaccard(t1: set[str], t2: set[str]) -> float:
    if not t1 or not t2:
        return 0.0
    inter = len(t1 & t2)
    union = len(t1 | t2)
    return inter / union if union else 0.0


def comparativo_as_is_to_be(c: Ctx) -> dict:
    """Pareia etapas AS IS x TO BE por vínculos explícitos ou similaridade determinística."""
    eliminated_set: set[str] = set()
    crit_by_act: dict[str, list[str]] = {}
    for idx, ec in enumerate(c.ef_critiques, 1):
        eid = _t(ec.get("id")) or f"EC{idx}"
        for sid in _ids(ec.get("eliminatesSteps")):
            eliminated_set.add(_k(sid))
        for aid in _ids(ec.get("activityIds")) + _ids(ec.get("eliminatesSteps")):
            crit_by_act.setdefault(_k(aid), []).append(eid)

    impr_by_act: dict[str, list[str]] = {}
    for m in c.impr:
        mid = _t(m.get("id"))
        if not mid:
            continue
        for aid in _ids(m.get("activityId")) + _ids(m.get("activityIds")):
            impr_by_act.setdefault(_k(aid), []).append(mid)

    tobe_by_id = {_k(b.get("id")): b for b in c.tobe if b.get("id")}
    replaces_map: dict[str, list[dict]] = {}
    for b in c.tobe:
        for rid in _ids(b.get("replacesIds")):
            replaces_map.setdefault(_k(rid), []).append(b)

    asis_toks = {_k(a.get("id")): _tokens_cmp(a) for a in c.asis}
    tobe_toks = {_k(b.get("id")): _tokens_cmp(b) for b in c.tobe}

    paired_tobe_counts: dict[str, int] = {}
    raw_pairs: list[tuple[dict, dict | None, str, str]] = []
    for a in c.asis:
        aid_k = _k(a.get("id"))
        explicit_targets = replaces_map.get(aid_k) or []
        if explicit_targets:
            b = explicit_targets[0]
            bk = _k(b.get("id"))
            paired_tobe_counts[bk] = paired_tobe_counts.get(bk, 0) + 1
            raw_pairs.append((a, b, "Vínculo explícito (replacesIds)", "explicito"))
            continue
        if aid_k in eliminated_set:
            raw_pairs.append((a, None, "Marcada como eliminada em efficiencyCritiques", "eliminada"))
            continue
        same_id = tobe_by_id.get(aid_k)
        if same_id:
            bk = _k(same_id.get("id"))
            paired_tobe_counts[bk] = paired_tobe_counts.get(bk, 0) + 1
            raw_pairs.append((a, same_id, "Mesmo ID no AS IS e TO BE", "explicito"))
            continue
        best_b, best_score = None, 0.0
        ta = asis_toks.get(aid_k) or set()
        for b in c.tobe:
            bk = _k(b.get("id"))
            sc = _jaccard(ta, tobe_toks.get(bk) or set())
            if sc > best_score:
                best_score = sc
                best_b = b
        if best_b is not None and best_score >= 0.35:
            bk = _k(best_b.get("id"))
            paired_tobe_counts[bk] = paired_tobe_counts.get(bk, 0) + 1
            raw_pairs.append((a, best_b, f"Pareamento automático por conteúdo ({round(best_score * 100)}% · estimativa)", "auto"))
        else:
            raw_pairs.append((a, None, "Sem correspondente direto no TO BE (estimativa)", "eliminada_auto"))

    linhas = []
    used_tobe: set[str] = set()
    counts = {"Eliminada": 0, "Unificada": 0, "Automatizada": 0, "Transformada": 0, "Mantida": 0, "Nova": 0}

    for a, b, origem, kind in raw_pairs:
        aid = _t(a.get("id"))
        aid_k = _k(aid)
        if b is None:
            status = "Eliminada"
        else:
            bk = _k(b.get("id"))
            used_tobe.add(bk)
            auto_tobe = _k(b.get("automation"))
            auto_asis = _k(a.get("automation"))
            is_auto = auto_tobe in ("automatizada", "apoio de ia") and auto_asis not in ("automatizada", "apoio de ia")
            if paired_tobe_counts.get(bk, 0) > 1:
                status = "Unificada"
            elif is_auto:
                status = "Automatizada"
            elif (_k(a.get("actor")) != _k(b.get("actor")) or _k(a.get("system")) != _k(b.get("system"))
                  or _k(a.get("activity")) != _k(b.get("activity"))):
                status = "Transformada"
            else:
                status = "Mantida"
        counts[status] += 1
        bk_id = _t(b.get("id")) if b else ""
        crits = sorted(set(crit_by_act.get(aid_k, []) + (crit_by_act.get(_k(bk_id), []) if bk_id else [])))
        imprs = sorted(set(impr_by_act.get(aid_k, []) + (impr_by_act.get(_k(bk_id), []) if bk_id else [])))
        nota = _t(b.get("efficiencyNote")) if b else ""
        if not nota and status == "Eliminada" and crits:
            nota = f"Endereçada pelas críticas {', '.join(crits)}."
        linhas.append({
            "status": status,
            "asis_id": aid,
            "asis": {
                "id": aid, "actor": _t(a.get("actor")), "activity": _t(a.get("activity")),
                "system": _t(a.get("system")), "deadline": _t(a.get("deadline")), "automation": _t(a.get("automation")) or "Manual",
            },
            "tobe_id": bk_id,
            "tobe": {
                "id": bk_id, "actor": _t(b.get("actor")), "activity": _t(b.get("activity")),
                "system": _t(b.get("system")), "deadline": _t(b.get("deadline")), "automation": _t(b.get("automation")) or "Manual",
            } if b else None,
            "justificativa": nota,
            "criticas": crits,
            "melhorias": imprs,
            "origem": origem,
            "estimativa": kind in ("auto", "eliminada_auto"),
        })

    for b in c.tobe:
        bk = _k(b.get("id"))
        if bk in used_tobe:
            continue
        bid = _t(b.get("id"))
        counts["Nova"] += 1
        linhas.append({
            "status": "Nova",
            "asis_id": "",
            "asis": None,
            "tobe_id": bid,
            "tobe": {
                "id": bid, "actor": _t(b.get("actor")), "activity": _t(b.get("activity")),
                "system": _t(b.get("system")), "deadline": _t(b.get("deadline")), "automation": _t(b.get("automation")) or "Manual",
            },
            "justificativa": _t(b.get("efficiencyNote")) or "Nova etapa introduzida no redesenho TO BE.",
            "criticas": sorted(set(crit_by_act.get(bk, []))),
            "melhorias": sorted(set(impr_by_act.get(bk, []))),
            "origem": "Etapa exclusiva do TO BE",
            "estimativa": False,
        })

    return {
        "resumo": {
            "asis": len(c.asis), "tobe": len(c.tobe),
            "eliminadas": counts["Eliminada"], "unificadas": counts["Unificada"],
            "automatizadas": counts["Automatizada"], "transformadas": counts["Transformada"],
            "mantidas": counts["Mantida"], "novas": counts["Nova"],
        },
        "linhas": linhas,
        "metodo": "Pareia AS IS × TO BE por replacesIds / efficiencyCritiques.eliminatesSteps e, quando ausente, por similaridade textual (marcada como estimativa).",
    }


def _live_minutes_map(c: Ctx) -> dict[str, float]:
    sums: dict[str, list[float]] = {}
    for s in ((c.d.get("live") or {}).get("sessions") or []):
        for st in (s.get("steps") or []):
            aid = _k(st.get("activityId"))
            try:
                mins = float(st.get("minutes") or 0)
            except (TypeError, ValueError):
                mins = 0.0
            if aid and mins > 0:
                sums.setdefault(aid, []).append(mins)
    return {k: round(sum(v) / len(v), 2) for k, v in sums.items() if v}


def _parse_duration_min(act: dict, live_map: dict[str, float]) -> tuple[float, str, bool]:
    aid_k = _k(act.get("id"))
    if aid_k in live_map:
        return live_map[aid_k], f"Live ({live_map[aid_k]:.1f} min)", False
    est_raw = act.get("estimatedMinutes")
    if est_raw is not None and str(est_raw).strip() != "":
        try:
            v = float(str(est_raw).replace(",", "."))
            if v > 0:
                return v, "Mapeamento (estimatedMinutes)", False
        except ValueError:
            pass
    dl = _k(act.get("deadline"))
    m = re.search(r"(\d+(?:[.,]\d+)?)\s*(min(?:uto)?s?|h(?:ora)?s?|d(?:ia)?s?|sem(?:ana)?s?)\b", dl)
    if m:
        num = float(m.group(1).replace(",", "."))
        unit = m.group(2)
        if unit.startswith("min"):
            return max(1.0, num), f"Prazo ({act.get('deadline')})", True
        if unit.startswith("h"):
            return max(1.0, num * 60.0), f"Prazo ({act.get('deadline')})", True
        if unit.startswith("d"):
            return max(1.0, num * 480.0), f"Prazo ({act.get('deadline')}; 8h/dia)", True
        if unit.startswith("sem"):
            return max(1.0, num * 2400.0), f"Prazo ({act.get('deadline')}; 40h/sem)", True
    return 30.0, "Padrão 30 min (a confirmar)", True


def _fmt_minutes(total: float) -> str:
    if total < 60:
        return f"{round(total)} min"
    horas = total / 60.0
    if horas < 8:
        return f"{horas:.1f} h"
    dias = total / 480.0
    return f"{dias:.1f} dia(s) úteis ({horas:.1f} h)"


def _compute_cpm_phase(acts: list[dict], live_map: dict[str, float]) -> dict:
    if not acts:
        return {"valido": True, "total_min": 0.0, "total_fmt": "0 min", "critical_ids": [], "nos": [], "tem_estimativa": False, "aviso": ""}
    ids = [_t(a.get("id")) for a in acts if _t(a.get("id"))]
    by_id = {_t(a.get("id")): a for a in acts if _t(a.get("id"))}
    has_deps = any(any(d in by_id for d in _ids(a.get("dependsOn"))) for a in acts)
    deps: dict[str, list[str]] = {}
    if has_deps:
        for aid in ids:
            deps[aid] = [d for d in _ids(by_id[aid].get("dependsOn")) if d in by_id and d != aid]
    else:
        for idx, aid in enumerate(ids):
            deps[aid] = [ids[idx - 1]] if idx > 0 else []

    succ: dict[str, list[str]] = {aid: [] for aid in ids}
    indeg: dict[str, int] = {aid: 0 for aid in ids}
    for aid, ds in deps.items():
        for d in ds:
            succ[d].append(aid)
            indeg[aid] += 1

    queue = [aid for aid in ids if indeg[aid] == 0]
    order: list[str] = []
    while queue:
        cur = queue.pop(0)
        order.append(cur)
        for nx in succ[cur]:
            indeg[nx] -= 1
            if indeg[nx] == 0:
                queue.append(nx)
    if len(order) != len(ids):
        return {"valido": False, "total_min": 0.0, "total_fmt": "—", "critical_ids": [], "nos": [], "tem_estimativa": True,
                "aviso": "Ciclo detectado em dependsOn; corrija antes de calcular o caminho crítico."}

    durs: dict[str, tuple[float, str, bool]] = {aid: _parse_duration_min(by_id[aid], live_map) for aid in ids}
    es, ef = {}, {}
    for aid in order:
        es[aid] = max((ef[d] for d in deps[aid]), default=0.0)
        ef[aid] = es[aid] + durs[aid][0]
    total_min = round(max((ef[aid] for aid in order), default=0.0), 2)

    ls, lf = {}, {}
    for aid in reversed(order):
        lf[aid] = min((ls[nx] for nx in succ[aid]), default=total_min)
        ls[aid] = lf[aid] - durs[aid][0]

    nos = []
    critical_ids = []
    tem_est = False
    for aid in order:
        dur, fonte, est = durs[aid]
        tem_est = tem_est or est
        folga = round(max(0.0, ls[aid] - es[aid]), 2)
        crit = folga <= 0.01
        if crit:
            critical_ids.append(aid)
        nos.append({
            "id": aid, "atividade": _t(by_id[aid].get("activity")), "ator": _t(by_id[aid].get("actor")),
            "duracao_min": round(dur, 2), "fonte": fonte, "estimativa": est,
            "es": round(es[aid], 2), "ef": round(ef[aid], 2), "ls": round(ls[aid], 2), "lf": round(lf[aid], 2),
            "folga": folga, "critica": crit, "dependsOn": deps[aid],
        })
    return {
        "valido": True,
        "total_min": total_min,
        "total_fmt": _fmt_minutes(total_min),
        "soma_esforco_min": round(sum(d[0] for d in durs.values()), 2),
        "critical_ids": critical_ids,
        "nos": nos,
        "tem_estimativa": tem_est,
        "sem_dependencias_explicitas": not has_deps and len(ids) > 1,
        "aviso": ("Sem dependsOn explícito: tratado como fluxo sequencial." if not has_deps and len(ids) > 1 else ""),
    }


def caminho_critico(c: Ctx) -> dict:
    """Calcula o caminho crítico (CPM) para AS IS e TO BE."""
    live_map = _live_minutes_map(c)
    asis_cpm = _compute_cpm_phase(c.asis, live_map)
    tobe_cpm = _compute_cpm_phase(c.tobe, live_map)
    red_pct = None
    if asis_cpm.get("valido") and tobe_cpm.get("valido") and asis_cpm["total_min"] > 0:
        red_pct = round(100 * (asis_cpm["total_min"] - tobe_cpm["total_min"]) / asis_cpm["total_min"], 1)
    return {
        "asis": asis_cpm,
        "tobe": tobe_cpm,
        "reducao_lead_time_pct": red_pct,
        "metodo": "CPM topológico usando minutos medidos no Live, estimatedMinutes, parser de deadline (8h/dia útil) ou fallback 30 min (a confirmar).",
    }


def roi_premissas(c: Ctx, cpm: dict) -> dict:
    """Prepara premissas explícitas de capacidade, custo e ROI sem inventar dados reais."""
    econ = c.d.get("economics") if isinstance(c.d.get("economics"), dict) else {}
    preenchido = bool(econ and (econ.get("volumeMensal") or econ.get("custoHoraPadrao")))
    asis_min = cpm.get("asis", {}).get("soma_esforco_min") or 0.0
    tobe_min = cpm.get("tobe", {}).get("soma_esforco_min") or 0.0
    impr_cost = 0.0
    for m in c.impr:
        raw_c = _t(m.get("cost"))
        num = re.search(r"\d+(?:[.,]\d+)?", raw_c.replace(".", "").replace(",", ".")) if raw_c else None
        if num:
            try:
                impr_cost += float(num.group(0))
            except ValueError:
                pass
    try:
        vol = float(econ.get("volumeMensal")) if econ.get("volumeMensal") is not None else 100.0
    except (TypeError, ValueError):
        vol = 100.0
    try:
        ch = float(econ.get("custoHoraPadrao")) if econ.get("custoHoraPadrao") is not None else 80.0
    except (TypeError, ValueError):
        ch = 80.0
    try:
        inv = float(econ.get("investimentoImplantacao")) if econ.get("investimentoImplantacao") is not None else round(impr_cost, 2)
    except (TypeError, ValueError):
        inv = round(impr_cost, 2)
    try:
        cmf = float(econ.get("custoMensalFerramentas")) if econ.get("custoMensalFerramentas") is not None else 0.0
    except (TypeError, ValueError):
        cmf = 0.0
    por_cargo = econ.get("custoHoraPorCargo") if isinstance(econ.get("custoHoraPorCargo"), dict) else {}
    return {
        "preenchido": preenchido,
        "estimativa": not preenchido,
        "esforco_asis_min": round(asis_min, 2),
        "esforco_tobe_min": round(tobe_min, 2),
        "premissas": {
            "volumeMensal": vol,
            "custoHoraPadrao": ch,
            "custoHoraPorCargo": por_cargo,
            "investimentoImplantacao": inv,
            "custoMensalFerramentas": cmf,
        },
        "aviso": "Valores padrão marcados como estimativa. Informe volume mensal e custo/hora reais para validar ROI e payback.",
    }


CANAL_INSEGURO_RX = re.compile(r"(?i)\b(whatsapp|whats\b|e-?mail\b|gmail|outlook|planilha|excel|drive p[úu]blico|pendrive|papel|anota[çc][ãa]o)\b")
PROTECAO_CANAL_RX = re.compile(r"(?i)\b(criptograf\w*|acesso restrito|cofre|vault|mascar\w*|anonimiz\w*|lgpd|tls|ssl|2fa|mfa|autentica\w*)\b")


def lgpd_ropa(c: Ctx) -> dict:
    """Mapa simplificado de dados pessoais e ROPA por etapa AS IS e TO BE."""
    try:
        from sensiveis import detect_pii_categories
    except ImportError:
        def detect_pii_categories(_txt):
            return []

    linhas = []
    alertas = []
    for fase, acts in (("asis", c.asis), ("tobe", c.tobe)):
        for a in acts:
            aid = _t(a.get("id"))
            lg = a.get("lgpd") if isinstance(a.get("lgpd"), dict) else {}
            txt = " ".join(_t(a.get(k)) for k in ("activity", "input", "output", "system", "control") if _t(a.get(k)))
            if lg.get("dados"):
                txt += " " + _t(lg.get("dados"))
            cats = detect_pii_categories(txt)
            if not cats and not lg:
                continue
            cat_names = [x["categoria"] for x in cats] or [_t(lg.get("dados")) or "Informado em lgpd"]
            has_sens = any("Sensível" in cn or "Credenciais" in cn for cn in cat_names)
            sys_chan = _t(a.get("system")) or "não informado"
            ctrl_txt = _t(a.get("control")) + " " + _t(a.get("system"))
            canal_fragil = bool(CANAL_INSEGURO_RX.search(sys_chan + " " + _t(a.get("input")) + " " + _t(a.get("output")))) and not bool(PROTECAO_CANAL_RX.search(ctrl_txt))
            risco = "Alto" if (has_sens or canal_fragil) else ("Médio" if len(cat_names) >= 2 else "Baixo")
            alerta_msg = ""
            if canal_fragil:
                alerta_msg = f"Dados pessoais trafegam por canal informal/aberto ({sys_chan}) sem controle explícito de criptografia/acesso restrito."
                alertas.append(f"{'AS IS' if fase == 'asis' else 'TO BE'} {aid}: {alerta_msg}")
            linhas.append({
                "fase": fase,
                "id": aid,
                "atividade": _t(a.get("activity")),
                "ator": _t(a.get("actor")),
                "sistema": sys_chan,
                "categorias": cat_names,
                "sensivel": has_sens,
                "canal_inseguro": canal_fragil,
                "risco": risco,
                "base_legal": _t(lg.get("baseLegal")) or "Pendente de validação jurídica",
                "retencao": _t(lg.get("retencao")) or "A definir",
                "alerta": alerta_msg,
            })

    return {
        "resumo": {
            "total_etapas_pii": len(linhas),
            "asis_pii": sum(1 for x in linhas if x["fase"] == "asis"),
            "tobe_pii": sum(1 for x in linhas if x["fase"] == "tobe"),
            "com_dado_sensivel": sum(1 for x in linhas if x["sensivel"]),
            "alertas_canal": len(alertas),
        },
        "alertas": alertas,
        "linhas": linhas,
        "metodo": "Detecta categorias LGPD (Identificação, Contato, Financeiro, Corporativo, Art. 5º II e Credenciais) e canais sem proteção explícita.",
    }


# ------------------------------------------------------------------ montagem
def calcular(d: dict) -> dict:
    c = Ctx(d)
    cpm = caminho_critico(c)
    lgpd = lgpd_ropa(c)
    out = {"versao": 1, "aviso": AVISO, "w5h2": w5h2(c), "swot": swot(c), "sipoc": sipoc(c), "raci": raci(c),
           "gut": gut(c), "esforco_impacto": esforco_impacto(c), "seguranca": seguranca(c), "maturidade_ia": maturidade_ia(c),
           "eficiencia": eficiencia(c), "comparativo": comparativo_as_is_to_be(c), "cpm": cpm, "roi": roi_premissas(c, cpm), "lgpd": lgpd}
    pend = []
    for linha in out["w5h2"]:
        for campo in ("o_que", "por_que", "quem", "quando", "onde", "como", "quanto"):
            if linha[campo].get("pendente"):
                pend.append(f"5W2H {linha['id']} · {campo.replace('_', ' ')}: {linha[campo]['origem']}")
    pend += ["Segurança · " + p for p in out["seguranca"]["pendencias"]]
    if out["gut"]["tem_estimativa"]:
        pend.append("GUT: urgência ou tendência estimadas onde o mapeamento não informa (ver origem de cada nota).")
    if cpm.get("asis", {}).get("tem_estimativa") or cpm.get("tobe", {}).get("tem_estimativa"):
        pend.append("CPM: algumas durações usam prazo ou padrão 30 min (a confirmar via Live ou estimatedMinutes).")
    for al in lgpd.get("alertas", []):
        pend.append(f"LGPD · {al}")
    out["pendencias"] = pend
    return out


def _md_tab(cab, linhas):
    if not linhas:
        return "_Sem dados no mapeamento._\n"
    s = "| " + " | ".join(cab) + " |\n|" + "---|" * len(cab) + "\n"
    for l in linhas:
        s += "| " + " | ".join(str(x).replace("|", "/").replace("\n", " ") for x in l) + " |\n"
    return s


def markdown(a: dict, nome: str) -> str:
    seg, mat = a["seguranca"], a["maturidade_ia"]
    nt = lambda v: "sem dado" if v is None else f"{v}/100"
    out = [f"# Gestão, segurança e maturidade de IA — {nome}\n", f"> {a['aviso']}\n"]
    out.append("## Resumo\n")
    out.append(f"- **Segurança do processo:** AS IS {nt(seg['nota']['asis'])} ({seg['nivel']['asis']}) → TO BE {nt(seg['nota']['tobe'])} ({seg['nivel']['tobe']}); "
               f"{seg['nota']['medidos_asis']} e {seg['nota']['medidos_tobe']} de {seg['nota']['total']} critérios com dado.\n")
    out.append(f"- **Maturidade de IA:** AS IS {mat['media']['asis']} ({mat['nome']['asis']}) → TO BE {mat['media']['tobe']} ({mat['nome']['tobe']}), escala de 1 a 5.\n")
    out.append(f"- **Pendências de validação:** {len(a['pendencias'])}.\n")
    out.append("\n## Plano de ação 5W2H\n")
    out.append(_md_tab(["ID", "O quê", "Por quê", "Quem", "Quando", "Onde", "Como", "Quanto"],
                       [[l["id"]] + [l[k]["valor"] for k in ("o_que", "por_que", "quem", "quando", "onde", "como", "quanto")] for l in a["w5h2"]]))
    out.append("\n## Forças, fraquezas, oportunidades e ameaças\n")
    for k, t in (("forcas", "Forças"), ("fraquezas", "Fraquezas"), ("oportunidades", "Oportunidades"), ("ameacas", "Ameaças")):
        out.append(f"\n### {t}\n" + ("".join(f"- {i['texto']} _(origem: {i['origem']})_\n" for i in a["swot"][k]) or "_Nada registrado no mapeamento._\n"))
    for f, t in (("asis", "AS IS"), ("tobe", "TO BE")):
        out.append(f"\n## SIPOC — {t}\n")
        out.append(_md_tab(["ID", "Fornecedor", "Entrada", "Processo", "Saída", "Cliente"],
                           [[l["id"], l["fornecedor"], l["entrada"], l["processo"], l["saida"], l["cliente"]] for l in a["sipoc"][f]]))
    r = a["raci"]
    out.append(f"\n## Matriz RACI ({'TO BE' if r['fase'] == 'tobe' else 'AS IS'})\n\n{r['legenda']}\n\n")
    out.append(_md_tab(["ID", "Atividade", "R", "A", "C", "I"], [[l["id"], l["atividade"], l["R"], l["A"], l["C"], l["I"]] for l in r["linhas"]]))
    out.append("".join(f"\n- ⚠ {x}" for x in r["alertas"]) + "\n")
    out.append(f"\n## Prioridade das lacunas (GUT)\n\n{a['gut']['legenda']}\n\n")
    out.append(_md_tab(["ID", "Lacuna", "G", "U", "T", "Nota", "Estimativa?"],
                       [[l["id"], l["lacuna"], l["G"], l["U"], l["T"], l["nota"], "sim" if l["estimativa"] else "não"] for l in a["gut"]["linhas"]]))
    out.append(f"\n## Esforço × impacto\n\n{a['esforco_impacto']['legenda']}\n\n")
    out.append(_md_tab(["ID", "Melhoria", "Esforço", "Prioridade", "Quadrante"],
                       [[l["id"], l["titulo"], l["esforco"], l["prioridade"], l["quadrante"]] for l in a["esforco_impacto"]["linhas"]]))
    out.append(f"\n## Segurança do processo: atual × novo\n\n{seg['metodo']}\n\n")
    out.append(_md_tab(["Critério", "Referência", "AS IS", "TO BE", "Variação"],
                       [[f"{x['id']} {x['criterio']}", x["referencia"], nt(x["asis"]["nota"]), nt(x["tobe"]["nota"]),
                         "—" if x["variacao"] is None else f"{x['variacao']:+d}"] for x in seg["criterios"]]))
    for x in seg["criterios"]:
        out.append(f"\n### {x['id']} {x['criterio']}\n- **AS IS:** {x['asis']['porque']}" + (f"\n  - Sugestão: {x['asis']['sugestao']}" if x["asis"]["sugestao"] else "")
                   + f"\n- **TO BE:** {x['tobe']['porque']}" + (f"\n  - Sugestão: {x['tobe']['sugestao']}" if x["tobe"]["sugestao"] else "") + "\n")
    out.append("\n### Riscos de segurança\n")
    out.append(_md_tab(["Fase", "Risco", "Onde", "Probabilidade", "Tratamento", "Origem"],
                       [["AS IS" if x.get("fase") == "asis" else ("TO BE" if x.get("fase") == "tobe" else "—"), x.get("risco"), x.get("onde", ""),
                         x.get("probabilidade", ""), x.get("tratamento", ""), x.get("origem")] for x in seg["riscos"]]))
    out.append("\n### Checklist antes de colocar o processo novo para rodar\n\nA indicação vem do mapeamento; quem responde é o responsável pelo processo.\n\n")
    out.append(_md_tab(["#", "Pergunta", "Critério", "Indicação do mapeamento"], [[x["id"], x["pergunta"], x["criterio"], x["indicacao"]] for x in seg.get("checklist", [])]))
    out.append(f"\n## Maturidade de IA: atual × novo\n\n{mat['metodo']}\n\n")
    out.append(_md_tab(["Dimensão", "AS IS", "TO BE"],
                       [[f"{x['id']} {x['dimensao']}", f"{x['asis']['nivel']} {x['asis']['nome']}", f"{x['tobe']['nivel']} {x['tobe']['nome']}"] for x in mat["dimensoes"]]))
    for x in mat["dimensoes"]:
        out.append(f"\n### {x['id']} {x['dimensao']}\n_Por que importa: {x['importancia']}_\n\n"
                   f"- **AS IS — nível {x['asis']['nivel']} ({x['asis']['nome']}):** {x['asis']['porque']}\n"
                   + "".join(f"  - Dica: {d}\n" for d in x["asis"]["recomendacoes"])
                   + f"- **TO BE — nível {x['tobe']['nivel']} ({x['tobe']['nome']}):** {x['tobe']['porque']}\n"
                   + "".join(f"  - Recomendação: {d}\n" for d in x["tobe"]["recomendacoes"]))
    for f, t in (("asis", "AS IS"), ("tobe", "TO BE")):
        out.append(f"\n### IA etapa por etapa — {t}\n\n")
        out.append(_md_tab(["Etapa", "Atividade", "Cargo", "Uso de IA", "Situação", "Recomendação"],
                           [[x["id"], x["atividade"], x["cargo"], x["modo"], x["situacao"], x["recomendacao"]] for x in mat.get("etapas", {}).get(f, [])]))
    if mat["proximos_passos"]:
        out.append("\n### Próximos passos de maturidade\n" + "".join(f"- {p}\n" for p in mat["proximos_passos"]))
    ef = a.get("eficiencia") or {}
    ef_res = ef.get("resumo") or {}
    out.append(f"\n## Senso crítico de eficiência e mapa de ferramentas\n\n{ef.get('metodo', '')}\n\n")
    out.append(f"- **Etapas:** AS IS {ef_res.get('etapas', {}).get('asis', 0)} → TO BE {ef_res.get('etapas', {}).get('tobe', 0)} · "
               f"**Handoffs:** {ef_res.get('handoffs', {}).get('asis', 0)} → {ef_res.get('handoffs', {}).get('tobe', 0)} · "
               f"**Trocas de ferramenta:** {ef_res.get('trocas_sistema', {}).get('asis', 0)} → {ef_res.get('trocas_sistema', {}).get('tobe', 0)}\n")
    if ef_res.get("alerta_espelhamento"):
        out.append(f"- **Alerta de espelhamento:** {ef_res.get('espelhamento_msg', '')}\n")
    out.append("\n### Críticas do fluxo\n")
    out.append(_md_tab(["ID", "Categoria", "Fase", "Gravidade", "Crítica", "Hoje", "Caminho mais eficiente", "Origem"],
                       [[x["id"], x["categoria"], x["fase"], x["gravidade"], x["titulo"], x["hoje"], x["proposto"], x["origem"]] for x in ef.get("criticas", [])]))
    out.append("\n### Ferramentas: Hoje × Mais eficiente\n")
    out.append(_md_tab(["ID", "Ferramenta", "Ação", "Como é usada hoje", "Atrito", "Como pode ser mais eficiente", "Capturas"],
                       [[f["id"], f["nome"], f["acao"], f["uso_hoje"], f["atrito"], f["como_melhorar"], len(f.get("capturas") or [])] for f in ef.get("ferramentas", [])]))
    cmp_ = a.get("comparativo") or {}
    cmp_res = cmp_.get("resumo") or {}
    out.append(f"\n## Comparativo AS IS × TO BE\n\n{cmp_.get('metodo', '')}\n\n"
               f"- Eliminadas: {cmp_res.get('eliminadas', 0)} · Unificadas: {cmp_res.get('unificadas', 0)} · "
               f"Automatizadas: {cmp_res.get('automatizadas', 0)} · Transformadas: {cmp_res.get('transformadas', 0)} · Novas: {cmp_res.get('novas', 0)}\n\n")
    out.append(_md_tab(["Status", "AS IS", "TO BE", "Justificativa", "Origem"],
                       [[x["status"], f"{x['asis_id']} {x['asis']['activity']}" if x["asis"] else "—",
                         f"{x['tobe_id']} {x['tobe']['activity']}" if x["tobe"] else "—", x["justificativa"], x["origem"]] for x in cmp_.get("linhas", [])]))
    cpm = a.get("cpm") or {}
    out.append(f"\n## Caminho Crítico (CPM)\n\n{cpm.get('metodo', '')}\n\n"
               f"- AS IS: {cpm.get('asis', {}).get('total_fmt', '—')} (críticas: {', '.join(cpm.get('asis', {}).get('critical_ids', [])) or '—'}) · "
               f"TO BE: {cpm.get('tobe', {}).get('total_fmt', '—')} (críticas: {', '.join(cpm.get('tobe', {}).get('critical_ids', [])) or '—'})\n")
    lg = a.get("lgpd") or {}
    out.append(f"\n## Mapa de Dados Pessoais / LGPD (ROPA)\n\n{lg.get('metodo', '')}\n\n")
    out.append(_md_tab(["Fase", "ID", "Atividade", "Sistema", "Categorias", "Risco", "Base Legal", "Retenção"],
                       [["AS IS" if x["fase"] == "asis" else "TO BE", x["id"], x["atividade"], x["sistema"], ", ".join(x["categorias"]),
                         x["risco"], x["base_legal"], x["retencao"]] for x in lg.get("linhas", [])]))
    out.append("\n## Pendências de validação\n" + ("".join(f"- {p}\n" for p in a["pendencias"]) or "_Nenhuma._\n"))
    return "".join(out)


def _self_test() -> int:
    d = {"process": {"name": "Teste", "success": {"guardrail": "Nada sai sem aprovação", "baseline": "2 dias"}},
         "asis": {"activities": [
             {"id": "A1", "actor": "Ana", "activity": "Recebe pedido do cliente por e-mail", "input": "e-mail", "output": "pedido", "control": "Nenhum", "source": "vídeo 01:00"},
             {"id": "A2", "actor": "Ana", "activity": "Responde ao cliente", "input": "pedido", "output": "resposta", "system": "Gmail", "control": "Ana confere", "dependsOn": "A1", "external": "sim"}]},
         "tobe": {"activities": [
             {"id": "B1", "actor": "Agente", "activity": "Classifica pedido do cliente", "input": "e-mail", "output": "pedido", "system": "CRM", "control": "Revisão humana com acesso por perfil", "automation": "Apoio de IA", "external": "não", "source": "x"},
             {"id": "B2", "actor": "Ana", "activity": "Aprova e envia resposta", "input": "pedido", "output": "resposta", "system": "Gmail", "control": "Aprovação", "dependsOn": "B1", "external": "sim", "automation": "Manual", "source": "x"}]},
         "roles": [{"name": "Ana", "reviewer": "Bia", "mission": "m", "acceptanceCriteria": "c", "asisStatus": "Mantido"},
                   {"name": "Agente", "kind": "agente", "reviewer": "Ana", "mission": "m", "acceptanceCriteria": "c", "asisStatus": "Novo"}],
         "playbook": {"rules": [{"rule": "Dados de clientes seguem a LGPD e o acesso é restrito"}], "gates": [{"gate": "B2", "approver": "Ana", "blocking": True}]},
         "gaps": [{"id": "L1", "description": "Sem conferência", "severity": "Alta", "type": "Controle ausente", "activityId": "A2", "rootCause": "pressa"}],
         "improvements": [{"id": "M1", "title": "Criar revisão", "action": "Revisor confere", "owner": "Bia", "term": "Curto", "gapId": "L1", "priority": "Alta", "effort": "Baixo", "indicator": "erros"}],
         "pip": {"risks": [{"risk": "r", "mitigation": "m", "level": "Alta"}], "kpis": [{"name": "k", "baseline": "1", "target": "2"}]}}
    a = calcular(d)
    assert a["w5h2"][0]["quanto"]["pendente"] and a["w5h2"][0]["onde"]["valor"].startswith("A2"), a["w5h2"][0]
    assert a["w5h2"][0]["quando"]["pendente"], "prazo só com termo deve pedir data"
    s = {x["id"]: x for x in a["seguranca"]["criterios"]}
    assert s["S2"]["asis"]["nota"] == 0 and s["S2"]["tobe"]["nota"] == 100, s["S2"]
    assert s["S3"]["asis"]["nota"] == 50 and s["S10"]["asis"]["nota"] == 0
    assert s["S5"]["asis"]["nota"] == 0 and s["S5"]["tobe"]["nota"] >= 60, s["S5"]
    assert s["S11"]["asis"]["nota"] == 0 and s["S11"]["tobe"]["nota"] == 100, s["S11"]
    assert s["S12"]["asis"]["nota"] is None and s["S13"]["tobe"]["nota"] == 100, (s["S12"], s["S13"])
    assert "R" in a["raci"]["grade"][0]["celulas"]["Agente"] and "A" in a["raci"]["grade"][1]["celulas"]["Ana"], a["raci"]["grade"]
    assert a["seguranca"]["nota"]["tobe"] > a["seguranca"]["nota"]["asis"]
    m = {x["id"]: x for x in a["maturidade_ia"]["dimensoes"]}
    assert m["M3"]["tobe"]["nivel"] > m["M3"]["asis"]["nivel"] and m["M4"]["tobe"]["nivel"] >= 3, m
    assert m["M1"]["asis"]["recomendacoes"] != m["M1"]["tobe"]["recomendacoes"], "TO BE não repete as dicas do AS IS"
    assert all((x["tobe"]["nivel"] or 0) <= 4 for x in a["maturidade_ia"]["dimensoes"]), "sem Live, TO BE não chega a 5"
    assert a["gut"]["linhas"][0]["nota"] == 4 * 5 * 3 and a["gut"]["tem_estimativa"]
    assert a["esforco_impacto"]["linhas"][0]["quadrante"] == "Ganho rápido"
    assert a["raci"]["linhas"][1]["A"] == "Ana" and a["raci"]["linhas"][1]["A_origem"] == "playbook.gates"
    vazio = calcular({})
    assert vazio["seguranca"]["nota"]["asis"] is None and vazio["maturidade_ia"]["media"]["asis"] is None
    assert "Pendente" not in json.dumps(calcular({"asis": {"activities": []}})["w5h2"])
    md = markdown(a, "Teste")
    ck = a["seguranca"]["checklist"]
    assert len(ck) == 15 and ck[2]["criterio"] == "S2" and ck[2]["indicacao"] == "O mapeamento indica que sim", ck[2]
    et = {x["id"]: x for x in a["maturidade_ia"]["etapas"]["tobe"]}
    assert et["B1"]["situacao"] == "Pronta" and et["B1"]["modo"] == "IA com apoio humano", et["B1"]
    assert et["B2"]["situacao"] == "Manual", et["B2"]
    sem_rev = calcular({**d, "roles": []})["maturidade_ia"]["etapas"]["tobe"]
    assert sem_rev[0]["situacao"] == "Risco", sem_rev[0]
    assert "5W2H" in md and "Maturidade de IA" in md and "Checklist" in md and "etapa por etapa" in md and "Senso crítico de eficiência" in md

    # Teste do motor de eficiência e mapa visual de ferramentas
    d_ef = {
        "asis": {"activities": [
            {"id": "A1", "actor": "Op", "activity": "Entrar no painel e clicar no link do relatório para filtrar manualmente", "system": "Painel BI", "dependsOn": ""},
            {"id": "A2", "actor": "Op", "activity": "Acessar pasta no OneDrive, baixar o zip e usar Ctrl+L para achar documento", "system": "OneDrive", "dependsOn": "A1"},
        ]},
        "tobe": {"activities": [
            {"id": "B1", "actor": "Bot", "activity": "Entrar no painel e filtrar relatório manualmente", "system": "Painel BI", "automation": "Automatizada", "dependsOn": ""},
            {"id": "B2", "actor": "Bot", "activity": "Ler toda a pasta e cruzar os arquivos em lote", "system": "Pipeline em lote", "automation": "Automatizada", "dependsOn": "B1"},
        ]},
        "evidences": [{"id": "E1", "title": "Gravação", "captures": [
            {"id": "C1", "time": "00:45", "title": "Filtro manual no painel", "file": "cap1.jpg", "refs": ["A1"]},
            {"id": "C2", "time": "01:30", "title": "Busca Ctrl+L no OneDrive", "tool": "OneDrive", "file": "cap2.jpg", "refs": ["A2"]},
        ]}],
        "tools": [
            {"id": "F1", "name": "Painel BI", "category": "Painel/BI", "action": "Integrar direto", "currentUsage": "Filtro manual", "proposedApproach": "API direta do relatório já filtrado", "captureRefs": ["C1"]},
        ],
    }
    aef = calcular(d_ef)["eficiencia"]
    assert aef["resumo"]["alerta_espelhamento"] is True, aef["resumo"]
    assert any(x["categoria"] == "Espelhamento do AS IS" for x in aef["criticas"]), aef["criticas"]
    ferr_map = {f["nome"]: f for f in aef["ferramentas"]}
    assert "Painel BI" in ferr_map and len(ferr_map["Painel BI"]["capturas"]) == 1, ferr_map
    assert "OneDrive" in ferr_map and len(ferr_map["OneDrive"]["capturas"]) == 1, ferr_map
    assert "eficiencia" in vazio and vazio["eficiencia"]["resumo"]["total_criticas"] == 0
    assert a["comparativo"]["resumo"]["asis"] == 2 and a["comparativo"]["resumo"]["tobe"] == 2, a["comparativo"]
    assert a["cpm"]["asis"]["valido"] and a["cpm"]["tobe"]["total_min"] > 0, a["cpm"]
    assert a["roi"]["estimativa"] is True and a["roi"]["premissas"]["volumeMensal"] == 100.0, a["roi"]
    assert a["lgpd"]["resumo"]["total_etapas_pii"] >= 2 and a["lgpd"]["resumo"]["alertas_canal"] >= 1, a["lgpd"]
    print("OK: self-test analises_gestao")
    return 0


def main(argv) -> int:
    if argv and argv[0] == "--self-test":
        return _self_test()
    if not argv:
        print(__doc__)
        return 1
    mostrar = "--mostrar-sensiveis" in argv
    argv = [a for a in argv if not a.startswith("--")]
    data_path = Path(argv[0])
    d = json.loads(data_path.read_text(encoding="utf-8"))
    try:  # o .md e o .json saem com o mesmo mascaramento do Excel, do Word e do painel
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from sensiveis import mask_process
        d, _ = mask_process(d, data_path.parent, enabled=not mostrar)
    except ImportError:
        pass
    out = Path(argv[1]) if len(argv) > 1 else data_path.parent / "documentos"
    out.mkdir(parents=True, exist_ok=True)
    a = calcular(d)
    (out / "analises.json").write_text(json.dumps(a, ensure_ascii=False, indent=1), encoding="utf-8")
    nome = _t((d.get("process") or {}).get("name")) or "Processo"
    (out / "analises.md").write_text(markdown(a, nome), encoding="utf-8")
    s, m = a["seguranca"]["nota"], a["maturidade_ia"]["media"]
    print(f"OK: análises em {out} · segurança {s['asis']}→{s['tobe']} · maturidade de IA {m['asis']}→{m['tobe']} · "
          f"{len(a['pendencias'])} pendência(s) de validação")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
