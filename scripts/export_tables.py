#!/usr/bin/env python3
"""Tabelas do mapeamento em listas de linhas, usadas por build_xlsx.py e build_docx.py.

Cada função devolve [cabeçalho, linha, linha, ...]. Nada é inventado: campo vazio fica vazio.
"""
import json

ACT_COLS = [("id", "ID"), ("actor", "Cargo"), ("activity", "Atividade"), ("input", "Entrada"), ("output", "Saída"), ("system", "Sistema"), ("deadline", "Prazo"), ("control", "Controle"), ("dependsOn", "Depende de"), ("when", "Só se"), ("automation", "Automação"), ("external", "Sai para fora?"), ("source", "Fonte")]
ROLE_COLS = [("id", "ID"), ("name", "Cargo"), ("kind", "Tipo"), ("mission", "Missão"), ("area", "Área"), ("reportsTo", "Responde a"), ("receives", "Recebe"), ("does", "Faz"), ("delivers", "Entrega"), ("reviewer", "Quem confere"), ("approves", "Aprova"), ("activities", "Atividades"), ("tools", "Ferramentas"), ("acceptanceCriteria", "Critério de aceite"), ("asisStatus", "Status AS IS"), ("tobeStatus", "Status TO BE"), ("statusNote", "O que muda")]
GAP_COLS = [("id", "ID"), ("type", "Tipo"), ("description", "Descrição"), ("severity", "Gravidade"), ("rootCause", "Causa raiz"), ("activityId", "Atividade"), ("source", "Fonte"), ("liveRef", "Origem Live")]
IMPR_COLS = [("id", "ID"), ("priority", "Criticidade"), ("title", "Melhoria"), ("problem", "Problema"), ("evidence", "Evidência"), ("impact", "Impacto"), ("rootCause", "Causa raiz"), ("action", "Ação"), ("owner", "Responsável"), ("term", "Prazo"), ("effort", "Esforço"), ("indicator", "Indicador"), ("status", "Status"), ("liveRef", "Origem Live")]
TASK_COLS = [("fase", "Fase"), ("id", "ID"), ("task", "Atividade"), ("owner", "Responsável"), ("due", "Prazo"), ("dependsOn", "Depende de"), ("status", "Status"), ("rootCause", "Causa raiz"), ("liveRef", "Origem Live")]
GATE_COLS = [("id", "ID"), ("gate", "Atividade"), ("approver", "Quem aprova"), ("rule", "Regra"), ("blocking", "Bloqueia?")]
RULE_COLS = [("id", "ID"), ("rule", "Regra")]
DECISION_COLS = [("date", "Data"), ("who", "Quem decidiu"), ("decision", "Decisão")]
RISK_COLS = [("risk", "Risco"), ("level", "Nível"), ("mitigation", "Mitigação")]
KPI_COLS = [("name", "Indicador"), ("baseline", "Hoje"), ("target", "Meta")]
COMM_COLS = [("audience", "Público"), ("action", "Ação"), ("when", "Quando")]
LIVE_GAP_COLS = [("id", "ID"), ("sessionId", "Sessão"), ("activityId", "Atividade"), ("type", "Tipo"), ("severity", "Criticidade"), ("description", "O que aconteceu"), ("whys", "5 Porquês"), ("rootCause", "Causa raiz"), ("action", "Ação"), ("owner", "Responsável"), ("due", "Prazo"), ("indicator", "Indicador"), ("evidence", "Evidência")]


def cell(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "sim" if v else "não"
    if isinstance(v, (list, tuple)):
        return "; ".join(cell(x) for x in v)
    if isinstance(v, dict):
        return json.dumps(v, ensure_ascii=False)
    return str(v)


def table(items, cols):
    return [[h for _, h in cols]] + [[cell(i.get(k)) for k, _ in cols] for i in items or []]


def pip_tasks(data):
    return [dict(t, fase=ph.get("name")) for ph in ((data.get("pip") or {}).get("phases") or []) for t in ph.get("tasks") or []]


def live_steps(data):
    rows = [["Sessão", "Atividade", "Estado", "Minutos", "Percepções"]]
    for s in (data.get("live") or {}).get("sessions") or []:
        for st in s.get("steps") or []:
            rows.append([cell(s.get("id")), cell(st.get("activityId")), cell(st.get("state")), str(round(st.get("minutes") or 0, 1)), cell(st.get("note"))])
    return rows


SUCCESS_FIELDS = (
    ("pain", "Dor principal (motivo do mapeamento)"),
    ("baseline", "Situação hoje (linha de base)"),
    ("target", "Meta de sucesso (30–90 dias)"),
    ("kpi", "Indicador-chave (KPI)"),
    ("guardrail", "O que não pode quebrar"),
)


def summary(data):
    p, pb = data.get("process") or {}, data.get("playbook") or {}
    rows = [["Campo", "Valor"], ["Processo", cell(p.get("name"))], ["Responsável", cell(p.get("owner"))], ["Objetivo", cell(p.get("objective"))], ["Escopo", cell(p.get("scope"))], ["Áreas", cell(p.get("areas"))], ["Fontes", cell(p.get("sources"))]]
    sc = p.get("success") if isinstance(p.get("success"), dict) else {}
    for key, label in SUCCESS_FIELDS:
        if sc.get(key):
            rows.append([label, cell(sc.get(key))])
    rows += [["Versão do playbook", cell(pb.get("version") or "1.0")], ["Atualizado em", cell(pb.get("updated"))]]
    return rows


def _fase(f):
    return "AS IS" if f == "asis" else ("TO BE" if f == "tobe" else "—")


def _nt(v):
    return "sem dado" if v is None else str(v)


def analise_tabelas(data):
    """Análises de gestão, segurança e maturidade de IA (analises_gestao.py) como tabelas, na ordem de leitura.
    `data` já deve vir mascarado. Devolve [(título, linhas)] e o aviso de veracidade."""
    from analises_gestao import calcular
    a = calcular(data)
    seg, mat = a["seguranca"], a["maturidade_ia"]
    ws = [["ID", "Melhoria", "O quê", "Por quê", "Quem", "Quando", "Onde", "Como", "Quanto"]]
    for l in a["w5h2"]:
        ws.append([l["id"], l["titulo"]] + [l[k]["valor"] for k in ("o_que", "por_que", "quem", "quando", "onde", "como", "quanto")])
    sw = [["Quadrante", "Item", "Origem"]]
    for k, t in (("forcas", "Força"), ("fraquezas", "Fraqueza"), ("oportunidades", "Oportunidade"), ("ameacas", "Ameaça")):
        sw += [[t, i["texto"], i["origem"]] for i in a["swot"][k]]
    sip = lambda f: [["ID", "Fornecedor", "Entrada", "Processo", "Saída", "Cliente"]] + [[l["id"], l["fornecedor"], l["entrada"], l["processo"], l["saida"], l["cliente"]] for l in a["sipoc"][f]]
    rc = [["ID", "Atividade", "R (executa)", "A (aprova)", "C (consultado)", "I (informado)"]] + [[l["id"], l["atividade"], l["R"], l["A"], l["C"], l["I"]] for l in a["raci"]["linhas"]]
    gt = [["ID", "Lacuna", "G", "U", "T", "Nota", "Estimativa?", "Origem"]] + [[l["id"], l["lacuna"], l["G"], l["U"], l["T"], l["nota"], "sim" if l["estimativa"] else "não", l["origem"]] for l in a["gut"]["linhas"]]
    ei = [["ID", "Melhoria", "Esforço", "Prioridade", "Quadrante"]] + [[l["id"], l["titulo"], l["esforco"], l["prioridade"], l["quadrante"]] for l in a["esforco_impacto"]["linhas"]]
    sg = [["Critério", "Referência", "AS IS", "Por quê (AS IS)", "TO BE", "Por quê (TO BE)", "Sugestão"]]
    for x in seg["criterios"]:
        sg.append([f"{x['id']} {x['criterio']}", x["referencia"], _nt(x["asis"]["nota"]), x["asis"]["porque"], _nt(x["tobe"]["nota"]), x["tobe"]["porque"],
                   x["tobe"]["sugestao"] or x["asis"]["sugestao"]])
    sg.append(["Média", "", _nt(seg["nota"]["asis"]), seg["nivel"]["asis"], _nt(seg["nota"]["tobe"]), seg["nivel"]["tobe"], seg["metodo"]])
    rs = [["Fase", "Risco", "Onde", "Probabilidade", "Tratamento", "Origem"]] + [[_fase(x.get("fase")), cell(x.get("risco")), cell(x.get("onde")), cell(x.get("probabilidade")), cell(x.get("tratamento")), cell(x.get("origem"))] for x in seg["riscos"]]
    ck = [["#", "Pergunta", "Critério", "Indicação do mapeamento", "Resposta do responsável"]] + [[x["id"], x["pergunta"], x["criterio"], x["indicacao"], ""] for x in seg.get("checklist", [])]
    mt = [["Dimensão", "Por que importa", "AS IS", "Por quê (AS IS)", "Dicas (AS IS)", "TO BE", "Por quê (TO BE)", "Recomendações (TO BE)"]]
    for x in mat["dimensoes"]:
        mt.append([f"{x['id']} {x['dimensao']}", x["importancia"], f"{_nt(x['asis']['nivel'])} {x['asis']['nome']}", x["asis"]["porque"], "; ".join(x["asis"]["recomendacoes"]),
                   f"{_nt(x['tobe']['nivel'])} {x['tobe']['nome']}", x["tobe"]["porque"], "; ".join(x["tobe"]["recomendacoes"])])
    mt.append(["Média (1 a 5)", "", f"{_nt(mat['media']['asis'])} {mat['nome']['asis']}", "", "", f"{_nt(mat['media']['tobe'])} {mat['nome']['tobe']}", mat["metodo"], ""])
    et = [["Fase", "Etapa", "Atividade", "Cargo", "Uso de IA", "Situação", "O que falta", "Recomendação"]]
    for f in ("asis", "tobe"):
        et += [[_fase(f), x["id"], x["atividade"], x["cargo"], x["modo"], x["situacao"], "; ".join(x["falta"]), x["recomendacao"]] for x in mat.get("etapas", {}).get(f, [])]
    pd = [["Pendência de validação"]] + [[x] for x in a["pendencias"]]
    ef = a.get("eficiencia") or {}
    ef_c = [["ID", "Categoria", "Fase", "Gravidade", "Crítica", "Como está hoje", "Provocação crítica", "Caminho mais eficiente", "Etapas", "Origem"]]
    for x in ef.get("criticas", []):
        ef_c.append([x["id"], x["categoria"], x["fase"], x["gravidade"], x["titulo"], x["hoje"], x["questionamento"], x["proposto"], ", ".join(x.get("atividades") or []), x["origem"]])
    ef_f = [["ID", "Ferramenta", "Categoria", "Ação recomendada", "Como é usada hoje", "Atritos", "Como pode ser mais eficiente", "Ferramenta a construir", "Etapas AS IS", "Etapas TO BE", "Capturas vinculadas"]]
    for f in ef.get("ferramentas", []):
        bs = f.get("construir")
        bs_txt = f"{bs.get('tipo', '')}: {bs.get('entradas', '')} → {bs.get('saidas', '')}" if isinstance(bs, dict) else ""
        ef_f.append([f["id"], f["nome"], f["categoria"], f["acao"], f["uso_hoje"], f["atrito"], f["como_melhorar"], bs_txt,
                     ", ".join(f.get("asis_ids") or []), ", ".join(f.get("tobe_ids") or []), str(len(f.get("capturas") or []))])
    cmp_rows = [["Status", "ID AS IS", "Atividade AS IS", "ID TO BE", "Atividade TO BE", "Justificativa", "Origem"]]
    for l in (a.get("comparativo") or {}).get("linhas", []):
        cmp_rows.append([l["status"], l["asis_id"] or "—", (l["asis"] or {}).get("activity", "—"),
                         l["tobe_id"] or "—", (l["tobe"] or {}).get("activity", "—"), l["justificativa"], l["origem"]])
    cpm_rows = [["Fase", "ID", "Atividade", "Ator", "Duração (min)", "Folga (min)", "Crítica?", "Fonte"]]
    for fk, ft in (("asis", "AS IS"), ("tobe", "TO BE")):
        for n in ((a.get("cpm") or {}).get(fk) or {}).get("nos", []):
            cpm_rows.append([ft, n["id"], n["atividade"], n["ator"], str(n["duracao_min"]), str(n["folga"]), "sim" if n["critica"] else "não", n["fonte"]])
    lgpd_rows = [["Fase", "ID", "Atividade", "Ator", "Sistema/Canal", "Categorias LGPD", "Risco", "Base Legal", "Retenção", "Alerta"]]
    for x in (a.get("lgpd") or {}).get("linhas", []):
        lgpd_rows.append([_fase(x["fase"]), x["id"], x["atividade"], x["ator"], x["sistema"], ", ".join(x["categorias"]), x["risco"], x["base_legal"], x["retencao"], x["alerta"]])
    tabs = [("5W2H", ws), ("SWOT", sw), ("SIPOC AS IS", sip("asis")), ("SIPOC TO BE", sip("tobe")), ("RACI", rc), ("GUT", gt), ("Esforço x Impacto", ei),
            ("Senso crítico de eficiência", ef_c), ("Ferramentas Hoje x Eficiente", ef_f),
            ("Comparativo AS IS x TO BE", cmp_rows), ("Caminho critico (CPM)", cpm_rows),
            ("Segurança AS IS x TO BE", sg), ("Riscos de segurança", rs), ("Checklist de segurança", ck), ("LGPD e ROPA", lgpd_rows), ("Maturidade de IA", mt),
            ("IA por etapa", et), ("Pendências de validação", pd)]
    return [(n, r) for n, r in tabs if len(r) > 1], a["aviso"]


def sheets(data):
    """Todas as abas do Excel, na ordem de leitura. Aba sem dado não entra."""
    pb = data.get("playbook") or {}
    pip = data.get("pip") or {}
    out = [("Resumo", summary(data)), ("AS IS", table((data.get("asis") or {}).get("activities"), ACT_COLS)), ("TO BE", table((data.get("tobe") or {}).get("activities"), ACT_COLS)),
           ("Cargos", table(data.get("roles"), ROLE_COLS)), ("Lacunas", table(data.get("gaps"), GAP_COLS)), ("Melhorias", table(data.get("improvements"), IMPR_COLS)),
           ("Plano de Ação", table(pip_tasks(data), TASK_COLS)), ("Riscos", table(pip.get("risks"), RISK_COLS)), ("Indicadores", table(pip.get("kpis"), KPI_COLS)),
           ("Comunicação", table(pip.get("communication"), COMM_COLS)), ("Portões", table(pb.get("gates"), GATE_COLS)), ("Regras", table(pb.get("rules"), RULE_COLS)),
           ("Decisões", table(pb.get("decisions"), DECISION_COLS)), ("Live gaps", table((data.get("live") or {}).get("gaps"), LIVE_GAP_COLS)), ("Live etapas", live_steps(data))]
    out = [(n, r) for n, r in out if n == "Resumo" or len(r) > 1]
    try:
        extra, aviso = analise_tabelas(data)
    except Exception as e:  # análise nunca derruba o Excel
        extra, aviso = [], f"Análises não geradas: {e}"
    if extra:
        out[0] = (out[0][0], out[0][1] + [["Aviso das análises", aviso]])
    return out + extra
