"""step5_config.py — 第五步配置：只读落盘/报告参数与字段映射（声明式）。

本模块只做“审计留痕与只读报告生成”，不修改任何 MCP 配置或前几步原始文件。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict

DEFAULT_REPORT_DIR = "audit_logs"
DEFAULT_JSONL_NAME = "combo_risk_findings.jsonl"
DEFAULT_REPORT_NAME_TEMPLATE = "combo_risk_report_{run_id}.md"

# 可能性等级归一化目标与排序
LIKELIHOOD_LEVELS = ["高", "中", "低", "未知"]
LIKELIHOOD_ORDER: Dict[str, int] = {label: i for i, label in enumerate(LIKELIHOOD_LEVELS)}

# 原始模型/第四步文本 -> 高/中/低/未知
LIKELIHOOD_ALIASES: Dict[str, str] = {
    "高": "高", "偏高": "高", "很高": "高", "高可能性": "高", "较高": "高",
    "中": "中", "中等": "中", "一般": "中", "一般可能性": "中", "中等可能性": "中", "中等偏高": "中",
    "低": "低", "偏低": "低", "很低": "低", "低可能性": "低", "较低": "低",
    "未知": "未知", "不确定": "未知", "unknown": "未知",
}
# 子串匹配用（按顺序：先高再中后低，降低误判）
_LIKELIHOOD_SCAN_TOKENS = [
    ("高", ["高", "high"]),
    ("中", ["中", "一般", "medium", "moderate", "mid"]),
    ("低", ["低", "low"]),
]

PRIORITY_ORDER: Dict[str, int] = {"high": 0, "medium": 1, "low": 2}

STATUS_LABELS: Dict[str, str] = {
    "accepted": "已通过校验",
    "needs_review": "待人工复核",
    "rejected": "校验未通过/已驳回",
    "skipped": "已跳过",
    "unknown": "未知",
}

# 现有约束字段 -> 报告展示用中文标签
RULE_FIELD_LABELS: Dict[str, str] = {
    "path_allowlist": "路径白名单",
    "domain_allowlist": "目标域白名单",
    "read_only": "只读标记",
    "requires_confirmation": "人工确认",
    "max_length": "长度上限",
    "allowed_tools": "允许工具",
    "deny_tools": "禁止工具",
    "blocked_tools": "阻止工具",
    "raw": "其他原始规则",
}

ALLOWED_LIKELIHOOD = set(LIKELIHOOD_LEVELS)


@dataclass
class AuditConfig:
    """第五步落盘与报告生成配置。"""

    report_dir: str = DEFAULT_REPORT_DIR
    jsonl_name: str = DEFAULT_JSONL_NAME
    # None -> 使用 report_name_template 生成带时间戳的文件名
    report_name: str | None = None
    report_name_template: str = DEFAULT_REPORT_NAME_TEMPLATE
    # True: 追加写入 JSONL（默认）；False: 仅在 overwrite=True 时截断重写
    append_jsonl: bool = True
    # 显式覆盖参数：仅影响 JSONL（截断历史留痕）。默认 False 绝不覆盖历史。
    overwrite: bool = False
    # 终端摘要里最多列出的关键组合数
    max_summary_findings: int = 5
