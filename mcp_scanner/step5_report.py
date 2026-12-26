"""step5_report.py — Markdown 审计报告与终端摘要渲染（纯展示，不触碰文件系统）。"""

from __future__ import annotations

from typing import Any, Dict, List

from .step5_config import (LIKELIHOOD_LEVELS, LIKELIHOOD_ORDER, PRIORITY_ORDER,
                           STATUS_LABELS)
from .step5_normalize import format_rules_list


def _md_cell(text: Any) -> str:
    s = " ".join(str(text or "").split())
    return s.replace("|", "\\|")


def _rule_lines_for_tool(tool: dict) -> str:
    formatted = format_rules_list(tool.get("existing_rules") or [])
    if formatted:
        return formatted
    return tool.get("existing_rules_note") or "无显式规则"


def _status_text(status: str) -> str:
    label = STATUS_LABELS.get(status)
    return f"{status}（{label}）" if label else status


def sort_findings(findings: List[dict]) -> List[dict]:
    return sorted(findings, key=lambda f: (
        LIKELIHOOD_ORDER.get(f.get("likelihood"), 9),
        PRIORITY_ORDER.get(str(f.get("priority") or "").lower(), 9),
        str(f.get("combination_id") or ""),
    ))


def _render_alerts_section(alerts: List[dict]) -> List[str]:
    lines = ["## 单点硬规则告警", ""]
    if not alerts:
        lines.extend(["本次未包含单点硬规则告警。", ""])
        return lines
    lines.append("| 严重度 | Server / 工具 | 规则 | 说明 |")
    lines.append("|---|---|---|---|")
    for a in alerts:
        rule = f"{a['rule_id']} {a['rule_name']}".strip()
        lines.append(
            f"| {_md_cell(a['severity'])} | "
            f"`{_md_cell(a['server'])}::{_md_cell(a['tool'])}` | "
            f"{_md_cell(rule)} | {_md_cell(a['reason'])} |"
        )
    lines.append("")
    return lines


def _render_finding(idx: int, f: dict) -> List[str]:
    source, sink = f["source"], f["sink"]
    src_caps = ", ".join(source.get("capabilities") or []) or "无"
    sink_caps = ", ".join(sink.get("capabilities") or []) or "无"
    patterns = ", ".join(f.get("pattern_ids") or []) or "未提供"

    lines: List[str] = []
    lines.append(
        f"### {idx}. 【{f['likelihood']}】"
        f"{source['server']}::{source['tool']} → {sink['server']}::{sink['tool']}"
    )
    lines.append("")
    lines.append(f"- **Finding ID**：{f['finding_id']}")
    status_line = f"- **状态**：{_status_text(f['status'])}"
    flags = f.get("review_flags") or []
    if f.get("review_required"):
        status_line += "；**复核标记**：需要复核"
        if flags:
            status_line += f"（{'、'.join(flags)}）"
    elif flags:
        status_line += f"；**复核标记**：{'、'.join(flags)}"
    lines.append(status_line)
    if f.get("truncated"):
        lines.append("- **输出截断**：是（模型响应因长度上限提前结束）")
    lines.append(f"- **模型**：{f['model']}")
    lines.append(f"- **时间戳**：{f['timestamp']}")
    lines.append(f"- **初筛优先级**：{f['priority']}；**衔接模式**：{patterns}")
    lines.append("")
    lines.append("**涉及工具**")
    lines.append("")
    lines.append(f"- **源工具**：`{source['server']}::{source['tool']}`"
                 f"（Server: `{source['server']}`，能力: `{src_caps}`）")
    lines.append(f"- **汇工具**：`{sink['server']}::{sink['tool']}`"
                 f"（Server: `{sink['server']}`，能力: `{sink_caps}`）")
    lines.append("")
    lines.append("**现有安全规则**")
    lines.append("")
    lines.append(f"- 源工具 `{source['server']}::{source['tool']}`："
                 f"{_rule_lines_for_tool(source)}")
    lines.append(f"- 汇工具 `{sink['server']}::{sink['tool']}`："
                 f"{_rule_lines_for_tool(sink)}")
    if f.get("existing_rules_summary"):
        lines.append(f"- 规则摘要：{f['existing_rules_summary']}")
    lines.append("")
    lines.append("#### 组合链条与数据/控制流向")
    lines.append("")
    lines.append(f["combination_chain"])
    lines.append("")
    lines.append("#### 现有规则的潜在缝隙")
    lines.append("")
    lines.append(f["rule_gaps"])
    lines.append("")
    lines.append("#### 组合风险推测与依据思路")
    lines.append("")
    lines.append(f["rationale"])
    lines.append("")
    lines.append("#### 大致成立可能性")
    lines.append("")
    likelihood_line = f"**{f['likelihood']}**"
    if f.get("likelihood_reason"):
        likelihood_line += f" — {f['likelihood_reason']}"
    elif f.get("likelihood_raw"):
        likelihood_line += f"（原始返回：{f['likelihood_raw']}）"
    lines.append(likelihood_line)
    lines.append("")
    lines.append("#### 校验备注（grounding_note）")
    lines.append("")
    lines.append(f["grounding_note"])
    lines.append("")
    if f.get("ungrounded_fields"):
        lines.append("#### 疑似推断字段（ungrounded_fields）")
        lines.append("")
        lines.append("、".join(f"`{x}`" for x in f["ungrounded_fields"]))
        lines.append("")
    if f.get("rule_ref_note"):
        lines.append("#### 规则键引用（rule_ref_note）")
        lines.append("")
        lines.append(f["rule_ref_note"])
        lines.append("")
    return lines


def render_markdown_report(meta: dict, findings: List[dict],
                           alerts: List[dict]) -> str:
    """生成人类可读的 Markdown 审计报告文本。"""
    counts = meta.get("counts") or {}
    likelihood_counts = counts.get("likelihood") or {}
    alert_counts = counts.get("alerts_by_severity") or {}
    status_counts = counts.get("status") or {}

    lines: List[str] = []
    lines.append("# MCP 组合风险审计报告")
    lines.append("")
    lines.append(f"> 扫描批次：`{meta.get('run_id')}`  ")
    lines.append(f"> 扫描时间：{meta.get('started_at')}  ")
    lines.append(f"> 模型：`{meta.get('model', 'unknown')}`  ")
    lines.append(f"> 数据来源：`{meta.get('source_label', '')}`  ")
    lines.append(f"> 只读声明：本报告仅用于审计留痕，不修改任何 MCP 配置，不执行拦截或修复动作。")
    lines.append("")

    lines.append("## 一、本次扫描概览")
    lines.append("")
    lines.append("| 项目 | 值 |")
    lines.append("|---|---|")
    lines.append(f"| 扫描时间（UTC） | {meta.get('started_at')} |")
    lines.append(f"| 运行批次 | {meta.get('run_id')} |")
    lines.append(f"| 模型 | {meta.get('model', 'unknown')} |")
    lines.append(f"| 数据来源 | {_md_cell(meta.get('source_label', ''))} |")
    lines.append(f"| 单点硬规则告警数 | {len(alerts)}"
                 f"（high {alert_counts.get('high', 0)} / "
                 f"medium {alert_counts.get('medium', 0)} / "
                 f"low {alert_counts.get('low', 0)}） |")
    lines.append(f"| 候选组合数 / 推测记录数 | "
                 f"{meta.get('candidate_count', len(findings))} / {len(findings)} |")
    lines.append(f"| 各可能性等级统计 | "
                 f"高 {likelihood_counts.get('高', 0)} / "
                 f"中 {likelihood_counts.get('中', 0)} / "
                 f"低 {likelihood_counts.get('低', 0)} / "
                 f"未知 {likelihood_counts.get('未知', 0)} |")
    status_text = " / ".join(f"{k} {v}" for k, v in status_counts.items()) or "无"
    lines.append(f"| 状态统计 | {_md_cell(status_text)} |")
    lines.append(f"| JSONL 审计日志 | `{meta.get('jsonl_name', '')}`"
                 f"（本次写入 {meta.get('jsonl_appended', 0)} 条，"
                 f"累计 {meta.get('jsonl_total', 0)} 条） |")
    lines.append(f"| Markdown 报告 | `{meta.get('report_name', '')}` |")
    lines.append("")

    lines.extend(_render_alerts_section(alerts))

    lines.append("## 二、组合风险推测详情")
    lines.append("")
    ordered = sort_findings(findings)
    if not ordered:
        lines.append("本次没有组合风险推测记录。")
        lines.append("")
    else:
        lines.append("> 排序规则：可能性（高 → 中 → 低 → 未知），其次初筛优先级。")
        lines.append("")
        for idx, f in enumerate(ordered, 1):
            lines.extend(_render_finding(idx, f))

    lines.append("---")
    lines.append("")
    lines.append("_本报告由 MCP 安全扫描器第五步（只读落盘留痕与审计报告输出模块）自动生成。_")
    lines.append("")
    return "\n".join(lines)


def render_terminal_summary(result: dict, max_findings: int = 5) -> str:
    """终端简短摘要：落盘路径、记录条数、关键风险提示。"""
    counts = result.get("counts") or {}
    likelihood = counts.get("likelihood") or {}
    alert_vals = counts.get("alerts_by_severity") or {}
    paths = result.get("paths") or {}
    jsonl = result.get("jsonl") or {}

    lines = [
        "=" * 68,
        "[step5] 审计留痕与审计报告生成完成",
        f"  运行批次       : {result.get('run_id')}",
        f"  扫描时间(UTC)  : {result.get('started_at')}",
        f"  JSONL 审计日志 : {paths.get('jsonl')}",
        f"                   （本次{'覆盖' if jsonl.get('overwritten') else '追加'}写入 "
        f"{jsonl.get('appended', 0)} 条，累计 {jsonl.get('total', 0)} 条）",
        f"  Markdown 报告  : {paths.get('report')}",
        f"  组合风险推测   : {counts.get('findings', 0)} 条"
        f"（高 {likelihood.get('高', 0)} / 中 {likelihood.get('中', 0)} / "
        f"低 {likelihood.get('低', 0)} / 未知 {likelihood.get('未知', 0)}）",
        f"  单点硬规则告警 : {counts.get('alerts', 0)} 条"
        f"（high {alert_vals.get('high', 0)} / medium {alert_vals.get('medium', 0)} / "
        f"low {alert_vals.get('low', 0)}）",
        "  关键风险提示   :",
    ]

    ordered = sort_findings(result.get("findings") or [])
    if not ordered:
        lines.append("    - 无组合风险推测记录")
    else:
        for f in ordered[:max(0, max_findings)]:
            src = f"{f['source']['server']}::{f['source']['tool']}"
            sink = f"{f['sink']['server']}::{f['sink']['tool']}"
            lines.append(f"    - [{f['likelihood']}] {src} -> {sink}"
                         f"（状态: {f['status']}，finding: {f['finding_id']}）")
            brief = (f.get("likelihood_reason") or f.get("rationale") or "").strip()
            brief = " ".join(brief.split())
            if brief:
                lines.append(f"      依据: {brief[:90]}{'…' if len(brief) > 90 else ''}")

    high_alerts = [a for a in (result.get("alerts") or []) if a.get("severity") == "high"]
    if high_alerts:
        lines.append("  高危单点告警   :")
        for a in high_alerts[:3]:
            lines.append(f"    - [high] {a['server']}::{a['tool']} "
                         f"{a['rule_id']} {a['rule_name']}".rstrip())
    lines.append("=" * 68)
    return "\n".join(lines)
