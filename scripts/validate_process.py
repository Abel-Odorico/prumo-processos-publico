#!/usr/bin/env python3
"""Valida cargos, dependências, revisão e portões humanos de um process-data.json.

Uso: python3 validate_process.py process-data.json [--strict]

Saída 0 se não houver erro. Com --strict, aviso também conta como erro.
Mostra as etapas do fluxo: o que está na mesma etapa roda junto.
"""
import json
import re
import sys
from pathlib import Path

KINDS = ("humano", "agente", "híbrido")
ROLE_STATUS = ("mantido", "alterado", "novo", "extinto", "passa a ser ia ou híbrido")
JOINS_TWO = re.compile(r"\s(?:e|\+|&)\s|[,;/]", re.I)
TRUE_WORDS = ("sim", "true", "yes", "s")


def ids_of(value):
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [p.strip() for p in re.split(r"[,;]", str(value or "")) if p.strip()]


def words(text):
    return {w for w in re.findall(r"\w+", str(text or "").lower()) if len(w) >= 4}


def truthy(value):
    return value is True or str(value).strip().lower() in TRUE_WORDS


def is_external(activity):
    return truthy(activity.get("external"))


def stages(activities):
    """Agrupa as atividades por etapa pela ordem de dependência; None se houver ciclo."""
    ids = [a["id"] for a in activities if a.get("id")]
    deps = {a["id"]: [d for d in ids_of(a.get("dependsOn")) if d in ids] for a in activities if a.get("id")}
    level, pending = {}, set(ids)
    while pending:
        ready = [i for i in ids if i in pending and all(d in level for d in deps[i])]
        if not ready:
            return None
        for i in ready:
            level[i] = 1 + max((level[d] for d in deps[i]), default=-1)
            pending.discard(i)
    return [[i for i in ids if level[i] == n] for n in range(max(level.values(), default=-1) + 1)]


def ancestors(activity_id, deps):
    seen, stack = set(), list(deps.get(activity_id, []))
    while stack:
        d = stack.pop()
        if d not in seen:
            seen.add(d)
            stack.extend(deps.get(d, []))
    return seen


def check_activities(name, acts, role_names, errors, warnings):
    ids = [a.get("id") for a in acts]
    for dup in {i for i in ids if i and ids.count(i) > 1}:
        errors.append(f"{name}: ID de atividade repetido ({dup}).")
    known = set(ids)
    deps = {a.get("id"): ids_of(a.get("dependsOn")) for a in acts}
    for a in acts:
        label = f"{name} {a.get('id')}"
        for d in deps[a.get("id")]:
            if d not in known:
                errors.append(f"{label}: depende de {d}, que não existe.")
        if not str(a.get("input") or "").strip() or not str(a.get("output") or "").strip():
            warnings.append(f"{label}: falta entrada ou saída.")
        if role_names and a.get("actor") not in role_names:
            errors.append(f"{label}: o ator '{a.get('actor')}' não é um cargo em roles.")
    if len(acts) > 1 and not any(deps.values()):
        warnings.append(f"{name}: nenhuma dependência registrada (dependsOn); tudo pareceria rodar junto.")
        return
    if stages(acts) is None:
        errors.append(f"{name}: há ciclo nas dependências. Laços de retrabalho ficam só no Mermaid.")
        return
    for b in acts:
        need = words(b.get("input"))
        for a in acts:
            out = words(a.get("output"))
            if a is b or len(out) < 2 or not out <= need:
                continue
            if a.get("id") not in ancestors(b.get("id"), deps):
                warnings.append(f"{name} {b.get('id')}: usa a saída de {a.get('id')} sem seta (dependsOn).")


def check_roles(roles, approvers, errors, warnings):
    names = [r.get("name") for r in roles]
    for dup in {n for n in names if n and names.count(n) > 1}:
        errors.append(f"roles: cargo repetido ({dup}).")
    lower = {str(n).lower() for n in names}
    for r in roles:
        label = f"Cargo '{r.get('name')}'"
        for field in ("name", "receives", "does", "delivers"):
            if not str(r.get(field) or "").strip():
                errors.append(f"{label}: falta o campo {field}.")
        if r.get("kind") not in KINDS:
            errors.append(f"{label}: kind deve ser um de {', '.join(KINDS)}.")
        if not str(r.get("mission") or "").strip():
            warnings.append(f"{label}: sem missão.")
        reports = str(r.get("reportsTo") or "").strip()
        if not reports:
            warnings.append(f"{label}: sem «responde a» (use «a confirmar» se não souber; não invente hierarquia).")
        elif reports.lower() == str(r.get("name")).lower():
            errors.append(f"{label}: responde a si mesmo.")
        elif reports.lower() != "a confirmar" and reports.lower() not in lower:
            warnings.append(f"{label}: responde a '{reports}', que não é um cargo em roles (aparece como caixa externa no organograma).")
        for field in ("asisStatus", "tobeStatus"):
            value = str(r.get(field) or "").strip()
            if not value:
                warnings.append(f"{label}: sem {field} (Mantido, Alterado, Novo, Extinto ou Passa a ser IA ou híbrido).")
            elif value.lower() not in ROLE_STATUS:
                errors.append(f"{label}: {field} '{value}' inválido.")
        if not r.get("singleDelivery"):
            if JOINS_TWO.search(str(r.get("delivers") or "")):
                errors.append(f"{label}: entrega mais de uma coisa ({r.get('delivers')}). Divida em dois cargos.")
            tail = re.split(r"\bentrega\b", str(r.get("oneSentence") or ""), maxsplit=1, flags=re.I)
            if len(tail) == 2 and JOINS_TWO.search(tail[1]):
                errors.append(f"{label}: a frase única entrega mais de uma coisa. Divida em dois cargos.")
        reviewer = str(r.get("reviewer") or "").strip()
        if not reviewer:
            if r.get("name") not in approvers:
                warnings.append(f"{label}: sem revisor (quem faz não confere).")
            continue
        if reviewer.lower() == str(r.get("name")).lower():
            errors.append(f"{label}: o revisor é o próprio cargo.")
        elif reviewer.lower() not in lower:
            errors.append(f"{label}: o revisor '{reviewer}' não é um cargo em roles.")
        if not str(r.get("acceptanceCriteria") or "").strip():
            warnings.append(f"{label}: revisor sem critérios de aceite.")


def check_playbook(data, roles, acts, errors, warnings):
    pb = data.get("playbook") or {}
    gates = pb.get("gates") or []
    kinds = {r.get("name"): r.get("kind") for r in roles}
    gated = set()
    for g in gates:
        label = f"Portão {g.get('id') or g.get('gate')}"
        gated.add(g.get("gate"))
        if g.get("gate") not in {a.get("id") for a in acts}:
            errors.append(f"{label}: a atividade '{g.get('gate')}' não existe.")
        if kinds.get(g.get("approver")) != "humano":
            errors.append(f"{label}: o aprovador '{g.get('approver')}' precisa ser um cargo humano.")
        if not str(g.get("rule") or "").strip():
            errors.append(f"{label}: falta a regra.")
        if not truthy(g.get("blocking")):
            warnings.append(f"{label}: não é bloqueante (blocking: true).")
    for a in acts:
        if is_external(a) and a.get("id") not in gated:
            errors.append(f"{a.get('id')} sai para fora e não tem portão de aprovação humana em playbook.gates.")
    if roles and not pb:
        warnings.append("playbook ausente.")


def validate(data):
    errors, warnings = [], []
    success = (data.get("process") or {}).get("success")
    if success is not None and not isinstance(success, dict):
        errors.append("process.success deve ser um objeto com os critérios de sucesso do mapeamento.")
    roles = data.get("roles") or []
    role_names = {r.get("name") for r in roles}
    for key, name in (("asis", "AS IS"), ("tobe", "TO BE")):
        check_activities(name, (data.get(key) or {}).get("activities") or [], role_names, errors, warnings)
    approvers = {g.get("approver") for g in (data.get("playbook") or {}).get("gates") or []}
    if roles:
        check_roles(roles, approvers, errors, warnings)
    else:
        warnings.append("roles ausente: cargos não validados.")
    future = (data.get("tobe") or {}).get("activities") or (data.get("asis") or {}).get("activities") or []
    check_playbook(data, roles, future, errors, warnings)
    check_analises(data, errors, warnings)
    check_eficiencia(data, errors, warnings)
    return errors, warnings


_MIRROR_RX = re.compile(
    r"(?i)\b(ctrl\s*\+\s*[flcv]|control\s*[fl]|baixar\s+(o\s+)?zip|clicar\s+no\s+link|"
    r"filtrar\s+manual\w*|copiar\s+e\s+colar|abrir\s+arquivo\s+por\s+arquivo)\b"
)


def check_eficiencia(data, errors, warnings):
    """Valida blocos opcionais tools/efficiencyCritiques e avisa quando o TO BE replica cliques manuais sem justificativa."""
    tools = data.get("tools")
    if tools is not None:
        if not isinstance(tools, list):
            errors.append("tools deve ser uma lista de objetos.")
        else:
            for idx, t in enumerate(tools, 1):
                if not isinstance(t, dict) or not str(t.get("name") or "").strip():
                    errors.append(f"tools[{idx}]: precisa ser um objeto com o campo name.")
    crits = data.get("efficiencyCritiques")
    if crits is not None:
        if not isinstance(crits, list):
            errors.append("efficiencyCritiques deve ser uma lista de objetos.")
        else:
            for idx, c in enumerate(crits, 1):
                if not isinstance(c, dict) or not (str(c.get("title") or "").strip() or str(c.get("today") or "").strip()):
                    errors.append(f"efficiencyCritiques[{idx}]: precisa ter title ou today.")
    for a in (data.get("tobe") or {}).get("activities") or []:
        auto = str(a.get("automation") or "").strip().lower()
        if not auto or auto == "manual":
            continue
        if str(a.get("efficiencyNote") or a.get("constraint") or "").strip():
            continue
        txt = " ".join(str(a.get(k) or "") for k in ("activity", "input", "output", "system"))
        if _MIRROR_RX.search(txt):
            warnings.append(
                f"TO BE {a.get('id')}: descreve acesso indireto/manual ({a.get('activity')}) mesmo em etapa «{a.get('automation')}». "
                "Considere ir direto à fonte/lote ou justifique em efficiencyNote."
            )


def check_analises(data, errors, warnings):
    """Campos opcionais das análises de gestão (v4.5.0): só formato, o conteúdo vem com evidência."""
    for g in data.get("gaps") or []:
        for k in ("urgencia", "tendencia"):
            v = g.get(k)
            if v in (None, ""):
                continue
            try:
                ok = 1 <= int(float(str(v).replace(",", "."))) <= 5
            except (TypeError, ValueError):
                ok = False
            if not ok:
                warnings.append(f"Lacuna {g.get('id')}: {k} deve ser um número de 1 a 5 (valor atual ignorado na GUT).")
    sw = data.get("swot")
    if sw is not None and not isinstance(sw, dict):
        errors.append("swot deve ser um objeto com as listas forcas, fraquezas, oportunidades e ameacas.")
    seg = data.get("seguranca")
    if seg is not None and not (isinstance(seg, dict) and isinstance(seg.get("riscos", []), list)):
        errors.append("seguranca deve ser um objeto com a lista riscos.")
    for m in data.get("improvements") or []:
        if m.get("w5h2") is not None and not isinstance(m.get("w5h2"), dict):
            errors.append(f"Melhoria {m.get('id')}: w5h2 deve ser um objeto (o_que, por_que, quem, quando, onde, como, quanto).")


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        print(__doc__)
        return 1
    data = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    errors, warnings = validate(data)
    for key, name in (("asis", "AS IS"), ("tobe", "TO BE")):
        acts = (data.get(key) or {}).get("activities") or []
        waves = stages(acts) if acts else []
        if waves:
            when = {a["id"]: str(a.get("when") or "").strip() for a in acts}
            join = lambda w: (" ou " if len(w) > 1 and all(when[i] for i in w) else ", ").join(w)
            print(f"Etapas do {name}: " + " | ".join(f"{n + 1}: {join(w)}" for n, w in enumerate(waves)))
    for e in errors:
        print("ERRO:", e)
    for w in warnings:
        print("AVISO:", w)
    failed = bool(errors) or ("--strict" in argv and bool(warnings))
    print(f"{'FALHOU' if failed else 'OK'}: {len(errors)} erro(s), {len(warnings)} aviso(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
