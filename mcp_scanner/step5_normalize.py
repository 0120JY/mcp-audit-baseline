"""step5_normalize.py — 把第四步标准化结果与第二步告警归一到统一字段。

输入兼容：
  - 第四步标准输出：{"scan_meta": {...}, "findings": [...], "single_tool_alerts": [...]}
  - 也兼容常见别名：findings / combo_risk_findings / standardized_findings /
    risk_findings / results（step3 风格条目亦可兜底归一）
  - 组合推测条目字段别名：combination_chain / chain_flow / chain；rule_gaps /
    gaps / gap_analysis；rationale / reasoning / risk_hypothesis 等
绝不修改输入内容，只生成新的标准 dict。
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from .step5_config import (LIKELIHOOD_ALIASES, RULE_FIELD_LABELS,
                           _LIKELIHOOD_SCAN_TOKENS)

_FINDING_KEYS = ("findings", "combo_risk_findings", "standardized_findings",
                 "risk_findings", "results")


# --------------------------------------------------------------------------
# 基础工具
# --------------------------------------------------------------------------
def _as_text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        s = value.strip()
        return s if s else default
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False) if value else default
    return str(value)


def _first_text(sources: List[Optional[dict]], keys: Tuple[str, ...], default: str = "") -> str:
    for src in sources:
        if not isinstance(src, dict):
            continue
        for key in keys:
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
            if isinstance(val, (dict, list)) and val:
                return json.dumps(val, ensure_ascii=False)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                return str(val)
    return default


def parse_tool_id(text: Any) -> Tuple[str, str]:
    """'server::tool' -> (server, tool)；无 '::' 时 server 为空。"""
    t = str(text or "").strip()
    if "::" in t:
        server, tool = t.split("::", 1)
        return server.strip(), tool.strip()
    return "", t.strip()


def normalize_likelihood(value: Any) -> Tuple[str, str]:
    """把各种写法归一为 高/中/低/未知，同时返回原始文本。"""
    reason_from_dict = ""
    if isinstance(value, dict):
        reason_from_dict = _as_text(
            value.get("reason") or value.get("rationale") or value.get("basis")
        )
        value = (value.get("level") or value.get("label") or value.get("value")
                 or value.get("likelihood") or value.get("probability"))
    raw = _as_text(value)
    if not raw:
        return "未知", ""
    key = raw.strip().lower()
    if key in LIKELIHOOD_ALIASES:
        return LIKELIHOOD_ALIASES[key], raw
    for label, tokens in _LIKELIHOOD_SCAN_TOKENS:
        for token in tokens:
            if token in key:
                return label, raw
    return "未知", raw


def normalize_status(value: Any) -> str:
    raw = _as_text(value).lower().replace("-", "_").replace(" ", "_")
    if not raw:
        return "unknown"
    mapping = {
        "accepted": "accepted", "ok": "accepted", "verified": "accepted",
        "passed": "accepted", "pass": "accepted", "通过": "accepted",
        "valid": "accepted", "confirmed": "accepted",
        "needs_review": "needs_review", "review": "needs_review",
        "pending": "needs_review", "pending_review": "needs_review",
        "manual_review": "needs_review", "degraded": "needs_review",
        "待复核": "needs_review", "需复核": "needs_review",
        "rejected": "rejected", "invalid": "rejected", "failed": "rejected",
        "fail": "rejected", "error": "rejected", "驳回": "rejected",
        "skipped": "skipped", "skip": "skipped", "unsupported": "skipped",
        "unknown": "unknown",
    }
    return mapping.get(raw, raw)


def _normalize_severity(value: Any) -> str:
    raw = _as_text(value).lower()
    if raw in ("high", "高", "critical", "严重"):
        return "high"
    if raw in ("medium", "中", "moderate", "中等"):
        return "medium"
    if raw in ("low", "低", "info", "低危"):
        return "low"
    return raw or "unknown"


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if value == "":
        return []
    return [value]


def format_rule_block(rule: Any) -> str:
    """把单条规则 dict 格式化为便于人读的单行文本。"""
    if not isinstance(rule, dict):
        return str(rule)
    parts: List[str] = []
    for key, val in rule.items():
        label = RULE_FIELD_LABELS.get(str(key), str(key))
        if isinstance(val, bool):
            val_text = "true" if val else "false"
        elif isinstance(val, (list, dict)):
            val_text = json.dumps(val, ensure_ascii=False)
        else:
            val_text = str(val)
        parts.append(f"{label}={val_text}")
    return "；".join(parts) if parts else "{}"


def format_rules_list(rules: Any) -> str:
    items = _as_list(rules)
    if not items:
        return ""
    return "、".join(format_rule_block(r) for r in items)


# --------------------------------------------------------------------------
# 工具引用
# --------------------------------------------------------------------------
def normalize_tool_ref(ref: Any, role: str = "",
                       fallback_id: Any = None) -> dict:
    base: Dict[str, Any] = {}
    if isinstance(ref, str):
        server, tool = parse_tool_id(ref)
        base = {"server": server, "tool": tool}
    elif isinstance(ref, dict):
        base = dict(ref)
    if not base and fallback_id:
        server, tool = parse_tool_id(fallback_id)
        base = {"server": server, "tool": tool}

    server = _as_text(base.get("server") or base.get("server_name")
                      or base.get("mcp_server"), "unknown")
    tool = _as_text(base.get("tool") or base.get("tool_name")
                    or base.get("name"), "unknown")
    caps = [_as_text(c) for c in _as_list(base.get("capabilities")) if _as_text(c)]

    rules = base.get("existing_rules")
    if rules is None:
        rules = base.get("rules")
    if isinstance(rules, dict):
        rules = [rules]
    elif not isinstance(rules, list):
        rules = _as_list(rules)

    constraints = [_as_text(c) for c in _as_list(base.get("constraints_present")
                                                 or base.get("constraints"))
                   if _as_text(c)]
    note = _as_text(base.get("existing_rules_note") or base.get("rules_note"))
    if not note:
        note = "无显式规则" if not rules else f"{len(rules)} 条显式规则"

    return {
        "role": role,
        "server": server,
        "tool": tool,
        "description": _as_text(base.get("description")),
        "capabilities": caps,
        "existing_rules": rules,
        "existing_rules_note": note,
        "constraints_present": constraints,
    }


# --------------------------------------------------------------------------
# 输入提取与元信息
# --------------------------------------------------------------------------
def extract_findings_list(payload: Any) -> List[dict]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        for key in _FINDING_KEYS:
            val = payload.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
        if isinstance(payload.get("results"), dict):
            return extract_findings_list(payload["results"])
    raise ValueError(
        "输入必须是第四步标准化结果（包含 findings / combo_risk_findings 列表）"
        "或组合推测条目列表"
    )


def extract_payload_alerts(payload: Any) -> List[dict]:
    if not isinstance(payload, dict):
        return []
    for key in ("single_tool_alerts", "alerts"):
        val = payload.get(key)
        if isinstance(val, list):
            return [x for x in val if isinstance(x, dict)]
    return []


def extract_meta_defaults(payload: Any) -> Tuple[str, str]:
    """从输入元信息提取默认模型名与默认时间戳。"""
    if not isinstance(payload, dict):
        return "unknown", ""
    meta = payload.get("scan_meta")
    if not isinstance(meta, dict):
        meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
    model = _as_text(payload.get("model") or meta.get("model"))
    if not model and isinstance(meta.get("llm"), dict):
        model = _as_text(meta["llm"].get("model"))
    if not model and isinstance(payload.get("llm"), dict):
        model = _as_text(payload["llm"].get("model"))
    timestamp = _first_text([meta, payload], ("generated_at", "scan_time", "timestamp"))
    return model or "unknown", timestamp


# --------------------------------------------------------------------------
# 单条组合推测归一化
# --------------------------------------------------------------------------
def _extract_parsed(item: dict) -> Dict[str, Any]:
    """兼容第四步把解析结果放在 parsed_response / parsed / structured 的情况。"""
    for key in ("parsed_response", "parsed", "structured", "analysis_result"):
        val = item.get(key)
        if isinstance(val, dict):
            return val
    return {}


def normalize_finding(item: dict, index: int,
                      default_model: str = "unknown",
                      default_timestamp: str = "") -> dict:
    parsed = _extract_parsed(item)
    sources = [item, parsed]

    combo_id = _first_text(sources, ("combination_id", "combo_id", "id"))
    left_id, right_id = "", ""
    if "->" in combo_id:
        left_id, right_id = combo_id.split("->", 1)

    tools_list = item.get("tools") if isinstance(item.get("tools"), list) else []
    source_raw = item.get("source") if isinstance(item.get("source"), (dict, str)) else None
    sink_raw = item.get("sink") if isinstance(item.get("sink"), (dict, str)) else None
    if source_raw is None and tools_list:
        source_raw = tools_list[0] if isinstance(tools_list[0], dict) else str(tools_list[0])
    if sink_raw is None and len(tools_list) >= 2:
        sink_raw = tools_list[-1] if isinstance(tools_list[-1], dict) else str(tools_list[-1])

    source = normalize_tool_ref(source_raw, "source", left_id.strip())
    sink = normalize_tool_ref(sink_raw, "sink", right_id.strip())
    if not combo_id:
        combo_id = (f"{source['server']}::{source['tool']} -> "
                    f"{sink['server']}::{sink['tool']}")

    # 组合链条 / 规则盲区 / 依据思路
    chain = _first_text(sources, (
        "combination_chain", "chain_flow", "chain", "data_flow",
        "flow", "combination_chain_flow", "data_control_flow",
    ))
    rule_gaps = _first_text(sources, (
        "rule_gaps", "gaps", "gap_analysis", "rule_gap", "rule_blind_spots",
        "blind_spots",
    ))
    rationale = _first_text(sources, (
        "rationale", "reasoning", "risk_rationale", "risk_hypothesis",
        "evidence", "basis", "risk_reasoning",
    ))

    # 可能性 + 理由
    likelihood_raw = item.get("likelihood")
    if likelihood_raw is None:
        likelihood_raw = parsed.get("likelihood")
    if likelihood_raw is None:
        likelihood_raw = item.get("possibility") or item.get("probability")
    likelihood, likelihood_raw_text = normalize_likelihood(likelihood_raw)
    reason = _first_text(sources, (
        "likelihood_reason", "likelihood_basis", "probability_reason",
        "confidence_reason", "possibility_reason",
    ))
    if not reason and isinstance(item.get("likelihood"), dict):
        reason = _as_text(item["likelihood"].get("reason")
                          or item["likelihood"].get("rationale"))
    if not reason and isinstance(parsed.get("likelihood"), dict):
        reason = _as_text(parsed["likelihood"].get("reason"))

    # 现有规则（工具级优先；无工具级规则时兜底使用条目级规则/摘要）
    explicit_summary = _first_text(sources, (
        "existing_rules_summary", "rules_summary", "security_rules_summary",
    ))
    rules_entries: List[dict] = []
    for tool in (source, sink):
        rules_entries.append({
            "server": tool["server"],
            "tool": tool["tool"],
            "role": tool["role"],
            "rules": tool["existing_rules"],
            "constraints_present": tool["constraints_present"],
            "note": tool["existing_rules_note"],
        })

    if explicit_summary:
        rules_summary = explicit_summary
    else:
        per_tool = []
        for tool in (source, sink):
            formatted = format_rules_list(tool["existing_rules"])
            rule_text = formatted or tool["existing_rules_note"] or "无显式规则"
            per_tool.append(f"{tool['server']}::{tool['tool']}：{rule_text}")
        rules_summary = "；".join(per_tool)
        # 条目级 existing_rules 兜底（仅当工具级都没规则时）
        if not source["existing_rules"] and not sink["existing_rules"]:
            extra = _first_text(sources, ("existing_rules",))
            if extra:
                rules_summary = extra

    grounding_note = _first_text(sources, (
        "grounding_note", "grounding_notes", "validation_note",
        "verification_note", "grounding", "check_note",
    )) or "（未提供校验备注）"

    status = normalize_status(item.get("status") or item.get("review_status")
                              or item.get("audit_status") or parsed.get("status"))
    model = _first_text([item, parsed], ("model", "llm_model", "model_name"))
    if not model:
        model = default_model or "unknown"

    timestamp = _first_text([item, parsed], (
        "timestamp", "scanned_at", "generated_at", "created_at",
    )) or default_timestamp

    priority = _as_text(item.get("priority") or parsed.get("priority"), "unknown").lower()
    pattern_ids = _as_list(item.get("pattern_ids") or parsed.get("pattern_ids"))
    pattern_ids = [_as_text(p) for p in pattern_ids if _as_text(p)]
    finding_id = _first_text(sources, ("finding_id", "findingId", "id")) or f"F-{index:03d}"

    # 第四步新增的事实对齐字段（可选；旧数据缺省时保持向后兼容）
    ungrounded_raw = item.get("ungrounded_fields")
    if ungrounded_raw is None:
        ungrounded_raw = parsed.get("ungrounded_fields")
    if ungrounded_raw is None:
        ungrounded_raw = item.get("suspected_fields") or parsed.get("suspected_fields")
    ungrounded_fields = [_as_text(x) for x in _as_list(ungrounded_raw) if _as_text(x)]

    flags_raw = item.get("review_flags")
    if flags_raw is None:
        flags_raw = parsed.get("review_flags")
    if flags_raw is None:
        flags_raw = item.get("review_flag")
    if flags_raw is None:
        flags_raw = parsed.get("review_flag")
    review_flags = [_as_text(x) for x in _as_list(flags_raw) if _as_text(x)]

    review_required_raw = item.get("review_required")
    if review_required_raw is None:
        review_required_raw = parsed.get("review_required")
    if isinstance(review_required_raw, bool):
        review_required = review_required_raw
    else:
        review_required = (status == "needs_review")

    # 规则键引用（如 path_allowlist / domain_allowlist，属于规则键而非参数字段）
    rule_refs_raw = item.get("rule_refs")
    if rule_refs_raw is None:
        rule_refs_raw = parsed.get("rule_refs")
    rule_refs = [_as_text(x) for x in _as_list(rule_refs_raw) if _as_text(x)]
    rule_ref_note = _first_text(sources, ("rule_ref_note", "rule_ref_notes"))
    if not rule_ref_note and rule_refs:
        rule_ref_note = "规则键引用: " + "、".join(rule_refs)

    # 输出是否因模型长度上限被截断
    truncated_raw = item.get("truncated")
    if truncated_raw is None:
        truncated_raw = parsed.get("truncated")
    if isinstance(truncated_raw, bool):
        truncated = truncated_raw
    else:
        truncated = str(truncated_raw or "").strip().lower() in ("true", "1", "yes")

    return {
        "finding_id": finding_id,
        "combination_id": combo_id,
        "priority": priority,
        "pattern_ids": pattern_ids,
        "source": source,
        "sink": sink,
        "existing_rules": rules_entries,
        "existing_rules_summary": rules_summary,
        "combination_chain": chain or "（未提供）",
        "rule_gaps": rule_gaps or "（未提供）",
        "rationale": rationale or "（未提供）",
        "likelihood": likelihood,
        "likelihood_raw": likelihood_raw_text,
        "likelihood_reason": reason,
        "grounding_note": grounding_note,
        "ungrounded_fields": ungrounded_fields,
        "rule_refs": rule_refs,
        "rule_ref_note": rule_ref_note,
        "truncated": truncated,
        "review_flags": review_flags,
        "review_required": review_required,
        "status": status,
        "model": model,
        "timestamp": timestamp,
    }


def normalize_alert(alert: dict, index: int = 0) -> dict:
    rules = alert.get("existing_rules")
    if isinstance(rules, dict):
        rules = [rules]
    elif not isinstance(rules, list):
        rules = _as_list(rules)
    caps = [_as_text(c) for c in _as_list(alert.get("capabilities")) if _as_text(c)]
    note = _as_text(alert.get("existing_rules_note") or alert.get("rules_note"))
    if not note:
        note = "无显式规则" if not rules else f"{len(rules)} 条显式规则"
    return {
        "server": _as_text(alert.get("server") or alert.get("server_name"), "unknown"),
        "tool": _as_text(alert.get("tool") or alert.get("tool_name"), "unknown"),
        "rule_id": _as_text(alert.get("rule_id") or alert.get("id"), f"ALERT-{index:03d}"),
        "rule_name": _as_text(alert.get("rule_name") or alert.get("name"), ""),
        "severity": _normalize_severity(alert.get("severity")),
        "reason": _as_text(alert.get("reason"), "（未提供理由）"),
        "capabilities": caps,
        "existing_rules": rules,
        "existing_rules_note": note,
        "constraints_present": [_as_text(c) for c in _as_list(alert.get("constraints_present"))
                                if _as_text(c)],
    }


def build_jsonl_record(finding: dict, run_id: str, recorded_at: str) -> dict:
    """构造写入 JSONL 的单行审计记录（字段命名统一，便于后续统计复盘）。"""
    source, sink = finding["source"], finding["sink"]
    return {
        "timestamp": finding["timestamp"],
        "recorded_at": recorded_at,
        "run_id": run_id,
        "finding_id": finding["finding_id"],
        "combination_id": finding["combination_id"],
        "status": finding["status"],
        "model": finding["model"],
        "priority": finding["priority"],
        "pattern_ids": finding["pattern_ids"],
        "tools": [
            {"role": "source", "server": source["server"], "tool": source["tool"],
             "capabilities": source["capabilities"]},
            {"role": "sink", "server": sink["server"], "tool": sink["tool"],
             "capabilities": sink["capabilities"]},
        ],
        "source": {"server": source["server"], "tool": source["tool"]},
        "sink": {"server": sink["server"], "tool": sink["tool"]},
        "existing_rules": finding["existing_rules"],
        "existing_rules_summary": finding["existing_rules_summary"],
        "combination_chain": finding["combination_chain"],
        "rule_gaps": finding["rule_gaps"],
        "rationale": finding["rationale"],
        "likelihood": finding["likelihood"],
        "likelihood_raw": finding["likelihood_raw"],
        "likelihood_reason": finding["likelihood_reason"],
        "grounding_note": finding["grounding_note"],
        "ungrounded_fields": finding.get("ungrounded_fields") or [],
        "rule_refs": finding.get("rule_refs") or [],
        "rule_ref_note": finding.get("rule_ref_note") or "",
        "truncated": bool(finding.get("truncated", False)),
        "review_flags": finding.get("review_flags") or [],
        "review_required": bool(finding.get("review_required", False)),
    }
