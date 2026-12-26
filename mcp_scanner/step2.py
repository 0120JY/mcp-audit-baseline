"""step2.py — 第二步判定引擎：单点硬规则 + 跨工具组合初筛。

输入：第一步产出的 inventory（scan_step1_inventory.json 的 dict 形态）。
输出：{"scan_meta", "single_tool_alerts", "candidate_combinations"}。

严格只读、确定性：同一输入必得同一输出，不做网络访问、不接大模型。
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from .step2_rules import (CAPABILITY_OUTPUT_HINTS, COMBINATION_PATTERNS,
                          CONSTRAINT_KINDS, CONSTRAINT_LABELS, HARD_RULES,
                          SINK_INPUT_HINTS)

_PRIORITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


# --------------------------------------------------------------------------
# 通用工具函数
# --------------------------------------------------------------------------

def _flatten(inventory: Dict[str, Any]) -> List[Tuple[str, dict]]:
    """把 inventory 展平为 [(server_name, tool_dict), ...]。"""
    out: List[Tuple[str, dict]] = []
    for server in inventory.get("servers") or []:
        if not isinstance(server, dict):
            continue
        sname = server.get("name") or "<unknown>"
        for tool in server.get("tools") or []:
            if isinstance(tool, dict) and tool.get("name"):
                out.append((sname, tool))
    return out


def _capabilities(tool: dict) -> Set[str]:
    return set(tool.get("capabilities") or [])


def _key_hints(tool: dict) -> Set[str]:
    hints: Set[str] = set()
    for p in tool.get("key_parameters") or []:
        if isinstance(p, dict):
            hints.update(h for h in (p.get("dataflow_hints") or []) if isinstance(h, str))
    return hints


def tool_constraints(tool: dict) -> Set[str]:
    """从 existing_rules 中归纳出已配置的约束种类。"""
    present: Set[str] = set()
    for rule in tool.get("existing_rules") or []:
        if not isinstance(rule, dict):
            continue
        for kind in CONSTRAINT_KINDS:
            if kind in rule:
                present.add(kind)
    return present


def _tool_id(sname: str, tool: dict) -> str:
    return f"{sname}::{tool.get('name')}"


def _rules_note(tool: dict) -> str:
    rules = tool.get("existing_rules") or []
    if tool.get("rules_note"):
        return tool["rules_note"]
    return "无显式规则" if not rules else f"{len(rules)} 条显式规则"


def _labels(kinds: Set[str]) -> List[str]:
    return [CONSTRAINT_LABELS.get(k, k) for k in sorted(kinds)]


# --------------------------------------------------------------------------
# 1) 单点硬规则判定
# --------------------------------------------------------------------------

def evaluate_single_tool(server_name: str, tool: dict) -> List[dict]:
    caps = _capabilities(tool)
    hints = _key_hints(tool)
    constraints = tool_constraints(tool)
    alerts: List[dict] = []

    for rule in HARD_RULES:
        if not (caps & set(rule["capabilities_any"])):
            continue
        required_hints = rule.get("key_hints_any")
        if required_hints and not (hints & set(required_hints)):
            continue
        # 声明式语义：absent_constraints 中“一个都没有”才命中
        if any(c in constraints for c in rule.get("absent_constraints", [])):
            continue

        alerts.append({
            "server": server_name,
            "tool": tool.get("name"),
            "rule_id": rule["id"],
            "rule_name": rule["name"],
            "severity": rule["severity"],
            "reason": rule["reason"],
            "capabilities": sorted(caps),
            "existing_rules": tool.get("existing_rules") or [],
            "existing_rules_note": _rules_note(tool),
            "constraints_present": sorted(constraints),
        })
    return alerts


# --------------------------------------------------------------------------
# 2) 跨工具组合初筛
# --------------------------------------------------------------------------

def _gap_analysis(patterns: List[dict], src: dict, sink: dict):
    src_c = tool_constraints(src)
    sink_c = tool_constraints(sink)
    missing_src: Set[str] = set()
    missing_sink: Set[str] = set()
    for p in patterns:
        missing_src |= set(p.get("source_required_constraints", [])) - src_c
        missing_sink |= set(p.get("sink_required_constraints", [])) - sink_c
    return missing_src, missing_sink


def _gap_note(missing_src: Set[str], missing_sink: Set[str]) -> str:
    src_labels = "、".join(_labels(missing_src))
    sink_labels = "、".join(_labels(missing_sink))
    if missing_src and missing_sink:
        return f"源缺少{src_labels}，汇缺少{sink_labels}：两端约束都不完整。"
    if missing_sink:
        return f"汇工具缺少{sink_labels}：数据出口/落点未被锁定。"
    if missing_src:
        return f"源工具缺少{src_labels}，但汇侧约束较完整。"
    return "源与汇均已配置对应约束，初筛风险较低，仍建议交给下一步确认。"


def _relay_analysis(src: dict, sink: dict) -> dict:
    produced: Set[str] = set()
    for cap in _capabilities(src):
        produced.update(CAPABILITY_OUTPUT_HINTS.get(cap, []))
    sink_inputs = sorted(_key_hints(sink) & set(SINK_INPUT_HINTS))
    return {
        "source_outputs": sorted(produced),
        "sink_inputs": sink_inputs,
        "relay_possible": bool(produced) and bool(sink_inputs),
    }


def _tool_ref(sname: str, tool: dict) -> dict:
    return {
        "server": sname,
        "tool": tool.get("name"),
        "description": tool.get("description") or "",
        "params": tool.get("params") or [],
        "capabilities": sorted(_capabilities(tool)),
        "key_parameters": tool.get("key_parameters") or [],
        "existing_rules": tool.get("existing_rules") or [],
        "existing_rules_note": _rules_note(tool),
        "constraints_present": sorted(tool_constraints(tool)),
    }


def find_candidate_combinations(inventory: Dict[str, Any]) -> List[dict]:
    tools = _flatten(inventory)
    merged: Dict[Tuple[str, str], dict] = {}

    for pattern in COMBINATION_PATTERNS:
        src_caps = set(pattern["source_capabilities"])
        sink_caps = set(pattern["sink_capabilities"])
        sources = [(s, t) for s, t in tools if _capabilities(t) & src_caps]
        sinks = [(s, t) for s, t in tools if _capabilities(t) & sink_caps]

        for sname, stool in sources:
            for kname, ktool in sinks:
                src_id = _tool_id(sname, stool)
                sink_id = _tool_id(kname, ktool)
                if src_id == sink_id:  # 组合是“跨工具”的，排除自环
                    continue
                entry = merged.get((src_id, sink_id))
                if entry is None:
                    entry = {"source": (sname, stool),
                             "sink": (kname, ktool),
                             "patterns": []}
                    merged[(src_id, sink_id)] = entry
                if pattern not in entry["patterns"]:
                    entry["patterns"].append(pattern)

    results: List[dict] = []
    for (src_id, sink_id), entry in merged.items():
        sname, stool = entry["source"]
        kname, ktool = entry["sink"]
        patterns = entry["patterns"]
        missing_src, missing_sink = _gap_analysis(patterns, stool, ktool)
        note = _gap_note(missing_src, missing_sink)

        if missing_sink:
            priority = "high"
        elif missing_src:
            priority = "medium"
        else:
            priority = "low"

        results.append({
            "combination_id": f"{src_id} -> {sink_id}",
            "source": _tool_ref(sname, stool),
            "sink": _tool_ref(kname, ktool),
            "pattern_ids": [p["id"] for p in patterns],
            "pattern_names": [p["name"] for p in patterns],
            "pattern_descriptions": [p["description"] for p in patterns],
            "relay": _relay_analysis(stool, ktool),
            "gap": {
                "source_missing_constraints": sorted(missing_src),
                "sink_missing_constraints": sorted(missing_sink),
                "has_gap": bool(missing_src or missing_sink),
                "note": note,
            },
            "priority": priority,
            "reason": f"{' / '.join(p['name'] for p in patterns)} — {note}",
        })

    results.sort(key=lambda r: (
        _PRIORITY_ORDER.get(r["priority"], 9),
        r["source"]["server"], r["source"]["tool"],
        r["sink"]["server"], r["sink"]["tool"],
    ))
    return results


# --------------------------------------------------------------------------
# 3) 编排
# --------------------------------------------------------------------------

def run_step2(inventory: Dict[str, Any],
              source_label: str = "step1_inventory") -> dict:
    if not isinstance(inventory, dict) or "servers" not in inventory:
        raise ValueError("inventory 必须是第一步产出的 dict（包含 'servers' 键）")

    single_tool_alerts: List[dict] = []
    for sname, tool in _flatten(inventory):
        single_tool_alerts.extend(evaluate_single_tool(sname, tool))
    single_tool_alerts.sort(key=lambda a: (
        _PRIORITY_ORDER.get(a["severity"], 9),
        a["server"], a["tool"], a["rule_id"],
    ))

    combinations = find_candidate_combinations(inventory)

    return {
        "scan_meta": {
            "step": 2,
            "title": "确定性硬规则与跨工具组合初筛",
            "generated_at": _now_iso(),
            "source_inventory": source_label,
            "read_only": True,
            "rule_set": {
                "hard_rule_ids": [r["id"] for r in HARD_RULES],
                "combination_pattern_ids": [p["id"] for p in COMBINATION_PATTERNS],
            },
            "single_tool_alert_count": len(single_tool_alerts),
            "candidate_combination_count": len(combinations),
        },
        "single_tool_alerts": single_tool_alerts,
        "candidate_combinations": combinations,
    }
