"""step3_mock.py — 第三步演示数据（基于第二步 candidate_combinations 真实结构）。

直接复用第二步的内置 Mock 管线生成初筛结果，再挑选 3 条有代表性的候选组合：
  1) read_any_file -> post_webhook    : 高优先级，普通读取 + 无约束外发（本地数据外带）
  2) fetch_page -> run_shell          : 高优先级，外部输入 -> 命令执行
  3) read_notes -> write_report       : 低优先级，两端约束较完整（用于观察模型不过度夸大）
"""

from __future__ import annotations

from typing import List

from .step2 import run_step2
from .step2_mock import build_step2_mock_inventory

STEP3_MOCK_COMBINATION_IDS: List[str] = [
    "misc-server::read_any_file -> net-server::post_webhook",
    "net-server::fetch_page -> ops-server::run_shell",
    "fs-server::read_notes -> fs-server::write_report",
]


def build_step3_mock_step2() -> dict:
    """构造一份与 scan_step2_candidates.json 同构的 Mock（含 3 条候选组合）。"""
    full = run_step2(build_step2_mock_inventory(), source_label="step3_mock")
    by_id = {c["combination_id"]: c for c in full.get("candidate_combinations", [])}
    picked = [by_id[cid] for cid in STEP3_MOCK_COMBINATION_IDS if cid in by_id]
    if not picked:
        picked = full.get("candidate_combinations", [])[:3]
    meta = dict(full.get("scan_meta") or {})
    meta["source_inventory"] = "step3_mock"
    meta["candidate_combination_count"] = len(picked)
    return {
        "scan_meta": meta,
        "single_tool_alerts": full.get("single_tool_alerts", []),
        "candidate_combinations": picked,
    }
