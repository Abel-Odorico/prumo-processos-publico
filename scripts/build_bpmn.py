#!/usr/bin/env python3
"""Gera diagramas BPMN 2.0 (.bpmn) determinísticos a partir de process-data.json.

Saídas em <out_dir>/fluxos/:
  - as-is.bpmn (quando asis.activities existir)
  - to-be.bpmn (quando tobe.activities existir)

Recursos:
  - Raias (bpmn:lane) horizontais por cargo (actor).
  - Colunas topológicas por dependsOn (com fallback sequencial se não houver dependsOn ou houver ciclo).
  - Portões de aprovação humana (playbook.gates) inseridos no TO BE como bpmn:userTask na raia do aprovador.
  - Gateways paralelos (bpmn:parallelGateway) para bifurcações/junções sem 'when' e exclusivos
    (bpmn:exclusiveGateway) quando há ramificações condicionais ('when').
  - Oculta dados sensíveis via sensiveis.py (use --mostrar-sensiveis para desligar).

Uso:
  python3 build_bpmn.py <process-data.json> <out_dir> [--mostrar-sensiveis]
  python3 build_bpmn.py --self-test
"""
from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from sensiveis import mask_process  # noqa: E402

LANE_X = 100
LANE_Y0 = 60
LANE_H = 136
COL_X0 = 190
COL_DX = 190
TASK_W = 132
TASK_H = 72
GW_SIZE = 44
EVT_SIZE = 36


def _ids_of(value) -> list[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [p.strip() for p in re.split(r"[,;]", str(value or "")) if p.strip()]


def _safe_id(raw: str, prefix: str = "N") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", str(raw or "").strip())
    if not cleaned or not (cleaned[0].isalpha() or cleaned[0] == "_"):
        cleaned = f"{prefix}_{cleaned}"
    return cleaned


def _compute_columns(acts: list[dict]) -> tuple[dict[str, int], dict[str, list[str]]]:
    """Calcula coluna topológica e predecessores válidos; faz fallback sequencial se preciso."""
    ids = [str(a.get("id") or f"S{i+1}") for i, a in enumerate(acts)]
    id_set = set(ids)
    deps: dict[str, list[str]] = {}
    has_any_dep = False
    for i, a in enumerate(acts):
        aid = ids[i]
        dlist = [d for d in _ids_of(a.get("dependsOn")) if d in id_set and d != aid]
        if dlist:
            has_any_dep = True
        deps[aid] = dlist

    if not has_any_dep and len(ids) > 1:
        cols = {aid: i for i, aid in enumerate(ids)}
        seq_deps = {ids[0]: []}
        for i in range(1, len(ids)):
            seq_deps[ids[i]] = [ids[i - 1]]
        return cols, seq_deps

    level: dict[str, int] = {}
    pending = list(ids)
    while pending:
        ready = [aid for aid in pending if all(d in level for d in deps[aid])]
        if not ready:
            # Ciclo detectado: fallback sequencial determinístico
            cols = {aid: i for i, aid in enumerate(ids)}
            seq_deps = {ids[0]: []}
            for i in range(1, len(ids)):
                seq_deps[ids[i]] = [ids[i - 1]]
            return cols, seq_deps
        for aid in ready:
            level[aid] = 1 + max((level[d] for d in deps[aid]), default=-1)
            pending.remove(aid)
    return level, deps


def _task_tag(act: dict, role_kinds: dict[str, str], is_gate: bool = False) -> str:
    if is_gate:
        return "bpmn:userTask"
    auto = str(act.get("automation") or "").strip().lower()
    if "automatizada" in auto:
        return "bpmn:serviceTask"
    actor_kind = str(role_kinds.get(act.get("actor") or "", "")).strip().lower()
    if actor_kind == "humano" and auto in ("", "manual"):
        return "bpmn:userTask"
    return "bpmn:task"


def build_phase_bpmn(data: dict, phase: str) -> str | None:
    phase_obj = data.get(phase) or {}
    acts = [a for a in (phase_obj.get("activities") or []) if isinstance(a, dict) and a.get("activity")]
    if not acts:
        return None

    proc_name = str((data.get("process") or {}).get("name") or "Processo")
    phase_title = "AS IS" if phase == "asis" else "TO BE"
    roles = data.get("roles") or []
    role_kinds = {str(r.get("name") or ""): str(r.get("kind") or "") for r in roles if r.get("name")}
    gates = (data.get("playbook") or {}).get("gates") or []

    # Normalizar IDs das atividades
    norm_acts = []
    for i, a in enumerate(acts):
        copy_a = dict(a)
        copy_a["id"] = str(a.get("id") or f"{'A' if phase == 'asis' else 'B'}{i+1}")
        copy_a["actor"] = str(a.get("actor") or "Sem cargo").strip() or "Sem cargo"
        norm_acts.append(copy_a)

    act_ids = {a["id"] for a in norm_acts}
    base_cols, base_deps = _compute_columns(norm_acts)

    # Construir lista expandida de nós (atividades + portões humanos no TO BE)
    nodes: dict[str, dict] = {}
    act_entry_node: dict[str, str] = {}
    act_exit_node: dict[str, str] = {}

    gates_by_act: dict[str, list[dict]] = {}
    if phase == "tobe":
        for g in gates:
            gid_target = str(g.get("gate") or "").strip()
            if gid_target in act_ids:
                gates_by_act.setdefault(gid_target, []).append(g)

    for a in norm_acts:
        aid = a["id"]
        nid = _safe_id(f"Task_{aid}")
        nodes[nid] = {
            "id": nid,
            "tag": _task_tag(a, role_kinds, is_gate=False),
            "name": f"{aid}: {a.get('activity', '')}",
            "actor": a["actor"],
            "raw_col": base_cols.get(aid, 0),
            "when": str(a.get("when") or "").strip(),
            "w": TASK_W,
            "h": TASK_H,
        }
        act_exit_node[aid] = nid
        act_entry_node[aid] = nid

        if aid in gates_by_act:
            prev_chain = None
            first_gate = None
            for gi, g in enumerate(gates_by_act[aid]):
                g_label = str(g.get("id") or f"G{gi+1}")
                approver = str(g.get("approver") or a["actor"]).strip() or a["actor"]
                rule = str(g.get("rule") or "Aprovação humana").strip()
                gnid = _safe_id(f"Gate_{g_label}_{aid}")
                nodes[gnid] = {
                    "id": gnid,
                    "tag": "bpmn:userTask",
                    "name": f"Portão {g_label}: {rule}",
                    "actor": approver,
                    "raw_col": base_cols.get(aid, 0) - 0.5 + gi * 0.1,
                    "when": str(a.get("when") or "").strip() if gi == 0 else "",
                    "w": TASK_W,
                    "h": TASK_H,
                    "gate_next": None,
                }
                if first_gate is None:
                    first_gate = gnid
                if prev_chain is not None:
                    nodes[prev_chain]["gate_next"] = gnid
                prev_chain = gnid
            if prev_chain is not None:
                nodes[prev_chain]["gate_next"] = nid
                act_entry_node[aid] = first_gate

    # Definir arestas lógicas iniciais entre nós de atividades/portões
    raw_edges: list[tuple[str, str, str]] = []  # (src_nid, dst_nid, label)
    for a in norm_acts:
        aid = a["id"]
        dst_entry = act_entry_node[aid]
        deps = base_deps.get(aid) or []
        for d in deps:
            if d in act_exit_node:
                raw_edges.append((act_exit_node[d], dst_entry, ""))
        # Encadear portão -> portão -> atividade
        cur = dst_entry
        while cur != act_exit_node[aid]:
            nxt = nodes[cur].get("gate_next")
            if not nxt:
                break
            raw_edges.append((cur, nxt, ""))
            cur = nxt

    has_incoming = {dst for _, dst, _ in raw_edges}
    has_outgoing = {src for src, _, _ in raw_edges}
    roots = [act_entry_node[a["id"]] for a in norm_acts if act_entry_node[a["id"]] not in has_incoming]
    sinks = [act_exit_node[a["id"]] for a in norm_acts if act_exit_node[a["id"]] not in has_outgoing]
    if not roots:
        roots = [act_entry_node[norm_acts[0]["id"]]]
    if not sinks:
        sinks = [act_exit_node[norm_acts[-1]["id"]]]

    first_actor = norm_acts[0]["actor"]
    last_actor = norm_acts[-1]["actor"]
    start_id = "Start_1"
    end_id = "End_1"
    nodes[start_id] = {"id": start_id, "tag": "bpmn:startEvent", "name": "Início", "actor": first_actor, "raw_col": -2.0, "when": "", "w": EVT_SIZE, "h": EVT_SIZE}
    nodes[end_id] = {"id": end_id, "tag": "bpmn:endEvent", "name": "Fim", "actor": last_actor, "raw_col": 9999.0, "when": "", "w": EVT_SIZE, "h": EVT_SIZE}

    for r in roots:
        raw_edges.append((start_id, r, ""))
    for s in sinks:
        raw_edges.append((s, end_id, ""))

    # Inserir gateways em nós com múltiplos destinos ou múltiplas origens
    out_map: dict[str, list[tuple[str, str]]] = {}
    in_map: dict[str, list[tuple[str, str]]] = {}
    for src, dst, lbl in raw_edges:
        out_map.setdefault(src, []).append((dst, lbl))
        in_map.setdefault(dst, []).append((src, lbl))

    final_edges: list[tuple[str, str, str]] = list(raw_edges)
    gw_counter = 0

    # Split gateways
    for src, outs in list(out_map.items()):
        if len(outs) > 1 and nodes[src]["tag"] not in ("bpmn:parallelGateway", "bpmn:exclusiveGateway"):
            gw_counter += 1
            has_when = any(nodes[dst].get("when") for dst, _ in outs)
            gw_id = f"Split_{gw_counter}"
            nodes[gw_id] = {
                "id": gw_id,
                "tag": "bpmn:exclusiveGateway" if has_when else "bpmn:parallelGateway",
                "name": "Decisão" if has_when else "Em paralelo",
                "actor": nodes[src]["actor"],
                "raw_col": nodes[src]["raw_col"] + 0.35,
                "when": "",
                "w": GW_SIZE,
                "h": GW_SIZE,
            }
            final_edges = [e for e in final_edges if not (e[0] == src and any(e[1] == d for d, _ in outs))]
            final_edges.append((src, gw_id, ""))
            for dst, lbl in outs:
                cond = nodes[dst].get("when") or lbl
                final_edges.append((gw_id, dst, cond))

    # Recalcular entradas após splits e inserir Join gateways (exceto direto no EndEvent se já só 1)
    in_map = {}
    for src, dst, lbl in final_edges:
        in_map.setdefault(dst, []).append((src, lbl))

    for dst, ins in list(in_map.items()):
        if len(ins) > 1 and nodes[dst]["tag"] not in ("bpmn:parallelGateway", "bpmn:exclusiveGateway"):
            gw_counter += 1
            gw_id = f"Join_{gw_counter}"
            nodes[gw_id] = {
                "id": gw_id,
                "tag": "bpmn:parallelGateway",
                "name": "Convergência",
                "actor": nodes[dst]["actor"],
                "raw_col": (nodes[dst]["raw_col"] - 0.35) if dst != end_id else (max((nodes[s]["raw_col"] for s, _ in ins), default=1) + 0.5),
                "when": "",
                "w": GW_SIZE,
                "h": GW_SIZE,
            }
            final_edges = [e for e in final_edges if not (e[1] == dst and any(e[0] == s for s, _ in ins))]
            for src, lbl in ins:
                final_edges.append((src, gw_id, lbl))
            final_edges.append((gw_id, dst, ""))

    # Ordenação topológica final dos nós para colunas inteiras sem sobreposição
    adj: dict[str, list[str]] = {nid: [] for nid in nodes}
    indeg: dict[str, int] = {nid: 0 for nid in nodes}
    for src, dst, _ in final_edges:
        adj[src].append(dst)
        indeg[dst] += 1

    col_idx: dict[str, int] = {start_id: 0}
    queue = sorted([nid for nid, deg in indeg.items() if deg == 0], key=lambda x: nodes[x]["raw_col"])
    topo_order: list[str] = []
    while queue:
        u = queue.pop(0)
        topo_order.append(u)
        for v in adj[u]:
            col_idx[v] = max(col_idx.get(v, 0), col_idx.get(u, 0) + 1)
            indeg[v] -= 1
            if indeg[v] == 0:
                queue.append(v)
                queue.sort(key=lambda x: nodes[x]["raw_col"])
    for i, nid in enumerate(nodes):
        if nid not in col_idx:
            col_idx[nid] = i

    # Construir raias preservando ordem de aparição dos atores
    lane_actors: list[str] = []
    for n in nodes.values():
        if n["actor"] not in lane_actors:
            lane_actors.append(n["actor"])

    lane_index = {actor: idx for idx, actor in enumerate(lane_actors)}
    max_col = max(col_idx.values(), default=1)
    lane_width = max(760, (max_col + 1) * COL_DX + 160)

    # Evitar sobreposição de dois nós na mesma raia e mesma coluna
    slot_used: dict[tuple[int, int], int] = {}
    node_pos: dict[str, tuple[int, int, int, int]] = {}
    for nid in topo_order + [k for k in nodes if k not in topo_order]:
        n = nodes[nid]
        li = lane_index[n["actor"]]
        c = col_idx[nid]
        stack = slot_used.get((li, c), 0)
        slot_used[(li, c)] = stack + 1
        cx = COL_X0 + c * COL_DX + stack * 24
        cy = LANE_Y0 + li * LANE_H + (LANE_H - n["h"]) // 2
        node_pos[nid] = (cx, cy, n["w"], n["h"])

    # Montar fluxos (sequenceFlow) e listas incoming/outgoing
    flows: list[dict] = []
    incoming_map: dict[str, list[str]] = {nid: [] for nid in nodes}
    outgoing_map: dict[str, list[str]] = {nid: [] for nid in nodes}
    for idx, (src, dst, lbl) in enumerate(final_edges, 1):
        fid = f"Flow_{idx}"
        flows.append({"id": fid, "sourceRef": src, "targetRef": dst, "name": lbl})
        outgoing_map[src].append(fid)
        incoming_map[dst].append(fid)

    # Serializar XML
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"',
        '                  xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"',
        '                  xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"',
        '                  xmlns:di="http://www.omg.org/spec/DD/20100524/DI"',
        f'                  id="Definitions_{phase}" targetNamespace="http://prumo.adl/bpmn">',
        f'  <bpmn:process id="Process_{phase}" name="{escape(proc_name + " (" + phase_title + ")")}" isExecutable="false">',
        '    <bpmn:laneSet id="LaneSet_1">',
    ]
    for idx, actor in enumerate(lane_actors, 1):
        lid = f"Lane_{idx}"
        lines.append(f'      <bpmn:lane id="{lid}" name="{escape(actor)}">')
        for nid, n in nodes.items():
            if n["actor"] == actor:
                lines.append(f'        <bpmn:flowNodeRef>{escape(nid)}</bpmn:flowNodeRef>')
        lines.append('      </bpmn:lane>')
    lines.append('    </bpmn:laneSet>')

    for nid, n in nodes.items():
        inc = "".join(f"<bpmn:incoming>{fid}</bpmn:incoming>" for fid in incoming_map[nid])
        out = "".join(f"<bpmn:outgoing>{fid}</bpmn:outgoing>" for fid in outgoing_map[nid])
        lines.append(f'    <{n["tag"]} id="{escape(nid)}" name="{escape(n["name"])}">{inc}{out}</{n["tag"]}>')

    for fl in flows:
        name_attr = f' name="{escape(fl["name"])}"' if fl["name"] else ""
        lines.append(
            f'    <bpmn:sequenceFlow id="{fl["id"]}" sourceRef="{escape(fl["sourceRef"])}" '
            f'targetRef="{escape(fl["targetRef"])}"{name_attr} />'
        )

    lines.append('  </bpmn:process>')
    lines.append(f'  <bpmndi:BPMNDiagram id="Diagram_{phase}">')
    lines.append(f'    <bpmndi:BPMNPlane id="Plane_{phase}" bpmnElement="Process_{phase}">')

    for idx, _ in enumerate(lane_actors, 1):
        ly = LANE_Y0 + (idx - 1) * LANE_H
        lines.append(
            f'      <bpmndi:BPMNShape id="Lane_{idx}_di" bpmnElement="Lane_{idx}" isHorizontal="true">'
            f'<dc:Bounds x="{LANE_X}" y="{ly}" width="{lane_width}" height="{LANE_H}" /></bpmndi:BPMNShape>'
        )

    for nid in nodes:
        x, y, w, h = node_pos[nid]
        lines.append(
            f'      <bpmndi:BPMNShape id="{escape(nid)}_di" bpmnElement="{escape(nid)}">'
            f'<dc:Bounds x="{x}" y="{y}" width="{w}" height="{h}" /></bpmndi:BPMNShape>'
        )

    for fl in flows:
        sx, sy, sw, sh = node_pos[fl["sourceRef"]]
        tx, ty, tw, th = node_pos[fl["targetRef"]]
        x1, y1 = sx + sw, sy + sh // 2
        x2, y2 = tx, ty + th // 2
        if y1 == y2 and x2 >= x1:
            wps = [(x1, y1), (x2, y2)]
        elif x2 >= x1:
            xm = (x1 + x2) // 2
            wps = [(x1, y1), (xm, y1), (xm, y2), (x2, y2)]
        else:
            ym = min(sy, ty) - 24
            wps = [(x1, y1), (x1 + 20, y1), (x1 + 20, ym), (x2 - 20, ym), (x2 - 20, y2), (x2, y2)]
        wp_xml = "".join(f'<di:waypoint x="{wx}" y="{wy}" />' for wx, wy in wps)
        lines.append(f'      <bpmndi:BPMNEdge id="{fl["id"]}_di" bpmnElement="{fl["id"]}">{wp_xml}</bpmndi:BPMNEdge>')

    lines.append('    </bpmndi:BPMNPlane>')
    lines.append('  </bpmndi:BPMNDiagram>')
    lines.append('</bpmn:definitions>')
    return "\n".join(lines) + "\n"


def generate(data: dict, out_dir: Path) -> list[Path]:
    fluxos_dir = out_dir / "fluxos"
    fluxos_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for phase, fname in (("asis", "as-is.bpmn"), ("tobe", "to-be.bpmn")):
        xml_txt = build_phase_bpmn(data, phase)
        if xml_txt:
            target = fluxos_dir / fname
            target.write_text(xml_txt, encoding="utf-8")
            written.append(target)
    return written


def self_test() -> int:
    sample = {
        "process": {"name": "Processo Teste BPMN"},
        "roles": [
            {"id": "R1", "name": "Analista", "kind": "humano"},
            {"id": "R2", "name": "Revisor", "kind": "humano"},
            {"id": "R3", "name": "Motor IA", "kind": "agente"},
        ],
        "asis": {
            "activities": [
                {"id": "A1", "actor": "Analista", "activity": "Receber pedido", "dependsOn": ""},
                {"id": "A2", "actor": "Revisor", "activity": "Conferir dados", "dependsOn": "A1"},
            ]
        },
        "tobe": {
            "activities": [
                {"id": "B1", "actor": "Motor IA", "activity": "Triar pedido", "dependsOn": "", "automation": "Automatizada"},
                {"id": "B2", "actor": "Analista", "activity": "Tratar exceção", "dependsOn": "B1", "when": "com pendência"},
                {"id": "B3", "actor": "Motor IA", "activity": "Gerar minuta", "dependsOn": "B1", "when": "sem pendência", "automation": "Automatizada"},
                {"id": "B4", "actor": "Analista", "activity": "Enviar ao cliente", "dependsOn": "B2, B3", "external": "sim"},
            ]
        },
        "playbook": {
            "gates": [{"id": "P-G1", "gate": "B4", "approver": "Revisor", "rule": "Aprovar envio final", "blocking": "sim"}]
        },
    }
    for phase in ("asis", "tobe"):
        xml_str = build_phase_bpmn(sample, phase)
        assert xml_str, f"{phase} vazio"
        root = ET.fromstring(xml_str)
        assert root.tag.endswith("definitions")
    tobe_xml = build_phase_bpmn(sample, "tobe") or ""
    assert "bpmn:exclusiveGateway" in tobe_xml
    assert "bpmn:parallelGateway" in tobe_xml
    assert "bpmn:serviceTask" in tobe_xml
    assert "Portão P-G1" in tobe_xml
    print("OK: self-test build_bpmn")
    return 0


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return self_test()
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) != 2:
        print(__doc__)
        return 1
    data_path, out_dir = Path(args[0]), Path(args[1])
    raw = json.loads(data_path.read_text(encoding="utf-8"))
    masked, resumo = mask_process(raw, data_path.parent, enabled="--mostrar-sensiveis" not in argv)
    written = generate(masked, out_dir)
    if not written:
        print("AVISO: nenhuma atividade AS IS ou TO BE encontrada para gerar BPMN.")
        return 0
    print(f"OK: {', '.join(str(p) for p in written)} (ocultado: {resumo})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
