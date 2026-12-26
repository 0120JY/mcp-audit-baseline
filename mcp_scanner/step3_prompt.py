"""step3_prompt.py — 结构化 Prompt 构造器（面向 2B 小模型的精炼喂料）。

只为每条 candidate_combination 生成：system_prompt + user_prompt + messages。
喂料原则：
  - 只保留当前组合的源/汇两个工具、关键字段、能力标签、现有规则、初筛衔接点；
  - 显式注入“允许引用的名称白名单”（来自输入画像的真实参数字段名与规则键名），
    禁止 2B 模型补全/臆造 data_payload、filesystem_path 等字段名；
  - 锁定数据流角色：源工具产出“内容/返回值”，path/url/command 等是下游参数；
  - 压缩“规则缝隙”口径：只聚焦 MCP 跨工具边界，不写加密/TLS/完整性校验等套话；
  - 描述/规则/模式文本做长度裁剪，避免无关大段文本挤占小模型上下文；
  - 明确锁定模型职责：只推测组合风险，不评价单点工具、不修改规则。
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from .step2_rules import CONSTRAINT_LABELS
from .step3_config import (MAX_RULE_ITEMS, PRIORITY_LABELS, OllamaConfig,
                           USER_PROMPT_TEMPLATE, build_system_prompt)


def _truncate(text: Any, limit: int) -> str:
    s = " ".join(str(text or "").split())
    if limit <= 0 or len(s) <= limit:
        return s
    return s[: max(0, limit - 1)] + "…"


def _labels(keys: List[str]) -> str:
    return "、".join(CONSTRAINT_LABELS.get(k, k) for k in keys) if keys else "无"


def _format_patterns(combo: dict, config: OllamaConfig) -> str:
    ids = combo.get("pattern_ids") or []
    names = combo.get("pattern_names") or []
    descs = combo.get("pattern_descriptions") or []
    parts: List[str] = []
    count = max(len(ids), len(names), len(descs))
    for i in range(count):
        pid = ids[i] if i < len(ids) else ""
        name = names[i] if i < len(names) else ""
        desc = descs[i] if i < len(descs) else ""
        head = " ".join(x for x in (str(pid), str(name)) if x).strip()
        if not head and not desc:
            continue
        piece = head
        if desc:
            piece = f"{head} — {_truncate(desc, config.max_pattern_chars)}" if head else _truncate(desc, config.max_pattern_chars)
        parts.append(piece)
    return "；".join(parts) if parts else "（未提供）"


def _format_rules(ref: dict, config: OllamaConfig) -> str:
    rules = ref.get("existing_rules") or []
    if not rules:
        return ref.get("existing_rules_note") or "无显式规则"
    parts: List[str] = []
    for rule in rules[:MAX_RULE_ITEMS]:
        if isinstance(rule, dict):
            parts.append(json.dumps(rule, ensure_ascii=False, separators=(",", ":")))
        else:
            parts.append(str(rule))
    text = "；".join(parts)
    if len(rules) > MAX_RULE_ITEMS:
        text += f"；…等共 {len(rules)} 条"
    return _truncate(text, config.max_rules_chars)


def _format_constraints(ref: dict) -> str:
    present = ref.get("constraints_present")
    if not isinstance(present, list):
        present = []
    if not present:
        return "无（未识别到白名单/只读/确认/长度上限等约束）"
    return "、".join(CONSTRAINT_LABELS.get(k, str(k)) for k in present)


def _param_names(ref: dict) -> List[str]:
    """真实参数字段名：来自第一步 inputSchema 规整出的 params（辅以 key_parameters 兜底）。"""
    names: List[str] = []
    for p in ref.get("params") or []:
        if isinstance(p, dict) and p.get("name"):
            n = str(p["name"])
            if n not in names:
                names.append(n)
    for kp in ref.get("key_parameters") or []:
        if isinstance(kp, dict) and kp.get("name"):
            n = str(kp["name"])
            if n not in names:
                names.append(n)
    return names


def _rule_keys(ref: dict) -> List[str]:
    """现有规则 dict 的真实键名（如 path_allowlist / read_only）。"""
    keys: List[str] = []
    for rule in ref.get("existing_rules") or []:
        if isinstance(rule, dict):
            for k in rule.keys():
                ks = str(k)
                if ks not in keys:
                    keys.append(ks)
    return keys


def _format_whitelist_block(combo: dict) -> str:
    """显式列出本组合允许引用的全部名称，抑制 2B 模型补全/臆造字段名。"""
    source = combo.get("source") if isinstance(combo.get("source"), dict) else {}
    sink = combo.get("sink") if isinstance(combo.get("sink"), dict) else {}
    src_srv = str(source.get("server") or "<unknown>")
    src_tool = str(source.get("tool") or source.get("name") or "<unknown>")
    snk_srv = str(sink.get("server") or "<unknown>")
    snk_tool = str(sink.get("tool") or sink.get("name") or "<unknown>")

    def _join(items: List[str], empty: str) -> str:
        return "、".join(items) if items else empty

    label_keys: List[str] = []
    for ref in (source, sink):
        for k in ref.get("constraints_present") or []:
            lab = CONSTRAINT_LABELS.get(k, str(k))
            if lab not in label_keys:
                label_keys.append(lab)

    server_names = [src_srv] if src_srv == snk_srv else [src_srv, snk_srv]
    lines = [
        "[允许引用的名称白名单（只能引用以下名称；禁止新增/补全字段名）]",
        f"- Server 名: {_join(server_names, '<unknown>')}",
        f"- 工具名: {src_tool}、{snk_tool}",
        f"- 源工具 {src_tool} 真实参数字段: "
        f"{_join(_param_names(source), '无（inputSchema 未提供参数）')}",
        f"- 汇工具 {snk_tool} 真实参数字段: "
        f"{_join(_param_names(sink), '无（inputSchema 未提供参数）')}",
        f"- 源工具 {src_tool} 现有规则键: {_join(_rule_keys(source), '无显式规则')}",
        f"- 汇工具 {snk_tool} 现有规则键: {_join(_rule_keys(sink), '无显式规则')}",
        f"- 已识别约束标签: {_join(label_keys, '无')}",
        "- 未列出的名称一律不得作为字段名引用；输入未给出具体输出/输入字段名时，"
        "写“上游输出内容/下游入参”。",
    ]
    return "\n".join(lines)


def _format_key_params(ref: dict, config: OllamaConfig) -> List[str]:
    key_params = [p for p in (ref.get("key_parameters") or []) if isinstance(p, dict)]
    detail_map: Dict[str, dict] = {}
    for p in ref.get("params") or []:
        if isinstance(p, dict) and p.get("name"):
            detail_map[p["name"]] = p

    if not key_params and not detail_map:
        return ["  - （未标注关键输入字段）"]
    if not key_params:
        # 兜底：第二步未给 key_parameters 时，最多列 6 个参数，减少噪音
        key_params = [{"name": n, "dataflow_hints": []} for n in list(detail_map)[:6]]

    lines: List[str] = []
    for kp in key_params:
        name = str(kp.get("name") or "<unnamed>")
        hints = [str(h) for h in (kp.get("dataflow_hints") or []) if h]
        detail = detail_map.get(name) or {}
        meta: List[str] = []
        if detail.get("type"):
            meta.append(str(detail["type"]))
        if detail:
            meta.append("必填" if detail.get("required") else "可选")
        line = f"  - {name}"
        if meta:
            line += f"（{'，'.join(meta)}）"
        if hints:
            # 明确标注：这些是抽象数据流类型标签，不是真实字段名，避免模型直接引用
            line += f" 数据流类型标签(抽象，非字段名): {', '.join(hints)}"
        desc = detail.get("description")
        if desc:
            line += f" — {_truncate(desc, config.max_param_desc_chars)}"
        lines.append(line)
    return lines


def _format_tool_block(ref: dict, role: str, config: OllamaConfig) -> str:
    server = ref.get("server") or "<unknown>"
    tool = ref.get("tool") or ref.get("name") or "<unknown>"
    caps = [str(c) for c in (ref.get("capabilities") or [])]

    desc = str(ref.get("description") or "").strip()
    if desc:
        desc_line = _truncate(desc, config.max_description_chars)
    else:
        desc_line = "（未提供描述；请仅依据工具名、能力标签与字段推断，不要臆造）"

    lines = [
        f"[{role}]",
        f"Server: {server}",
        f"工具名: {tool}",
        f"功能摘要: {desc_line}",
        f"能力标签: {', '.join(caps) if caps else '无'}",
        "关键输入字段（真实字段名）:",
    ]
    lines.extend(_format_key_params(ref, config))
    lines.append(f"现有安全规则: {_format_rules(ref, config)}")
    lines.append(f"已识别约束: {_format_constraints(ref)}")
    return "\n".join(lines)


def _format_relay_block(combo: dict) -> str:
    relay = combo.get("relay") if isinstance(combo.get("relay"), dict) else {}
    outs = [str(x) for x in (relay.get("source_outputs") or [])]
    ins = [str(x) for x in (relay.get("sink_inputs") or [])]
    lines = [
        "[数据/控制接力提示（初筛）]",
        f"源工具可能产出的内容类型（抽象标签，不是字段名）: "
        f"{', '.join(outs) if outs else '未识别'}",
        f"汇工具可接收的数据类型（抽象标签，不是字段名）: "
        f"{', '.join(ins) if ins else '未识别'}",
    ]
    possible = relay.get("relay_possible")
    if isinstance(possible, bool):
        lines.append(f"初筛判断存在接力可能: {'是' if possible else '否'}")
    lines.append(
        "注意：以上只是抽象数据流类型标签（如 local_data / data_payload / filesystem_path），"
        "禁止当作参数字段名引用；字段名只能使用上方【允许引用的名称白名单】中的真实参数名。"
    )
    return "\n".join(lines)


def _format_gap_block(combo: dict, config: OllamaConfig) -> str:
    gap = combo.get("gap") if isinstance(combo.get("gap"), dict) else {}
    sm = [str(x) for x in (gap.get("source_missing_constraints") or [])]
    km = [str(x) for x in (gap.get("sink_missing_constraints") or [])]
    lines = [
        "[衔接缺口（初筛）]",
        f"源工具缺少的约束: {_labels(sm)}",
        f"汇工具缺少的约束: {_labels(km)}",
    ]
    note = gap.get("note")
    if note:
        lines.append(f"初筛说明: {_truncate(note, config.max_reason_chars)}")
    return "\n".join(lines)


def build_combination_prompt(combo: dict,
                             config: OllamaConfig | None = None) -> dict:
    """为单条 candidate_combination 构造 system/user prompt。"""
    if not isinstance(combo, dict):
        raise ValueError("combination must be a dict")
    config = config or OllamaConfig()
    source = combo.get("source")
    sink = combo.get("sink")
    if not isinstance(source, dict) or not isinstance(sink, dict):
        raise ValueError("combination 缺少 source/sink 工具信息")

    combo_id = combo.get("combination_id") or (
        f"{source.get('server')}::{source.get('tool')} -> "
        f"{sink.get('server')}::{sink.get('tool')}"
    )
    priority = str(combo.get("priority") or "unknown")
    priority_text = f"{priority}（{PRIORITY_LABELS[priority]}）" if priority in PRIORITY_LABELS else priority
    reason = _truncate(combo.get("reason") or "（未提供）", config.max_reason_chars)

    system_prompt = build_system_prompt()
    user_prompt = USER_PROMPT_TEMPLATE.format(
        combination_id=combo_id,
        priority=priority_text,
        patterns=_format_patterns(combo, config),
        reason=reason,
        whitelist_block=_format_whitelist_block(combo),
        source_block=_format_tool_block(source, "源工具 Source", config),
        relay_block=_format_relay_block(combo),
        sink_block=_format_tool_block(sink, "汇工具 Sink", config),
        gap_block=_format_gap_block(combo, config),
    )

    return {
        "combination_id": combo_id,
        "system_prompt": system_prompt,
        "user_prompt": user_prompt,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "char_count": len(system_prompt) + len(user_prompt),
    }


def build_all_prompts(combinations: List[dict],
                      config: OllamaConfig | None = None) -> List[dict]:
    return [build_combination_prompt(c, config) for c in combinations]
