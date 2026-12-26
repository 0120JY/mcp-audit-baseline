"""step5.py — 第五步编排：只读落盘留痕（JSONL 追加）+ Markdown 审计报告。

只读安全边界：
  - 只读取传入的第四步结果 / 第二步告警（dict 或 CLI 只读 JSON）；
  - 只向配置的审计目录写入本模块生成的两类文件：
      1) combo_risk_findings.jsonl（默认追加，不覆盖历史；除非显式 overwrite=True）
      2) combo_risk_report_<run_id>.md（每次运行新文件，避免覆盖历史报告）
  - 输出文件名强制为纯文件名并通过 resolve 校验不得越出审计目录；
  - 若输出路径与受保护的输入文件路径重合，直接拒绝执行；
  - 不修改任何 MCP 配置，不执行拦截/修复动作。
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .step5_config import LIKELIHOOD_LEVELS, AuditConfig
from .step5_normalize import (build_jsonl_record, extract_findings_list,
                              extract_meta_defaults, extract_payload_alerts,
                              normalize_alert, normalize_finding)
from .step5_report import render_markdown_report


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _safe_run_id(run_id: Optional[str], started: datetime) -> str:
    raw = str(run_id or "").strip() or started.strftime("%Y%m%d_%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", raw).strip("._")
    return safe or started.strftime("%Y%m%d_%H%M%S")


def _validate_filename(name: Any, what: str = "输出文件名") -> str:
    s = str(name or "").strip()
    if not s or s in (".", ".."):
        raise ValueError(f"{what}不能为空或为 . / ..")
    if any(ch in s for ch in ("/", "\\", ":", "\0")):
        raise ValueError(f"{what}必须是纯文件名，不能包含路径分隔符或冒号：{name!r}")
    if Path(s).name != s:
        raise ValueError(f"{what}必须是纯文件名：{name!r}")
    return s


def _safe_target(base_dir: Path, filename: str) -> Path:
    target = (base_dir / filename).resolve()
    if target.parent != base_dir:
        raise ValueError(f"输出目标越出审计目录：{filename!r}")
    return target


def _unique_report_path(base_dir: Path, filename: str) -> Path:
    """默认时间戳命名；若同批次名已存在则自动追加 _2/_3，避免覆盖历史报告。"""
    candidate = base_dir / filename
    if not candidate.exists():
        return candidate.resolve()
    stem, suffix = Path(filename).stem, Path(filename).suffix
    for i in range(2, 1000):
        alt = base_dir / f"{stem}_{i}{suffix}"
        if not alt.exists():
            return alt.resolve()
    raise RuntimeError(f"无法为报告生成不冲突的文件名：{filename}")


def _count_existing_lines(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open("r", encoding="utf-8", errors="replace") as f:
        return sum(1 for line in f if line.strip())


def _append_jsonl(path: Path, records: List[dict], overwrite: bool) -> dict:
    existing = 0 if overwrite else _count_existing_lines(path)
    mode = "w" if overwrite else "a"
    with path.open(mode, encoding="utf-8", newline="\n") as f:
        for rec in records:
            f.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
    return {
        "appended": len(records),
        "total": len(records) if overwrite else existing + len(records),
        "overwritten": bool(overwrite),
    }


def _compute_counts(findings: List[dict], alerts: List[dict]) -> dict:
    likelihood = {label: 0 for label in LIKELIHOOD_LEVELS}
    status: Dict[str, int] = {}
    for f in findings:
        lk = f.get("likelihood") or "未知"
        likelihood[lk] = likelihood.get(lk, 0) + 1
        st = f.get("status") or "unknown"
        status[st] = status.get(st, 0) + 1

    severity: Dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    for a in alerts:
        s = a.get("severity") or "unknown"
        severity[s] = severity.get(s, 0) + 1

    return {
        "findings": len(findings),
        "alerts": len(alerts),
        "likelihood": likelihood,
        "status": status,
        "alerts_by_severity": severity,
    }


def _extract_candidate_count(payload: Any, default: int) -> int:
    if isinstance(payload, dict):
        meta = payload.get("scan_meta")
        if not isinstance(meta, dict):
            meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
        for key in ("candidate_combination_count", "candidate_count"):
            val = meta.get(key)
            if isinstance(val, int) and val >= 0:
                return val
        val = payload.get("candidate_combination_count")
        if isinstance(val, int) and val >= 0:
            return val
    return default


def run_step5(payload: Any,
              single_tool_alerts: Optional[List[dict]] = None,
              config: Optional[AuditConfig] = None,
              run_id: Optional[str] = None,
              source_label: str = "step4_findings",
              protected_paths: Optional[List[Any]] = None) -> dict:
    """归一化第四步结果并只读落盘 JSONL + Markdown，返回汇总信息。"""
    config = config or AuditConfig()
    started = datetime.now(timezone.utc)
    started_iso = started.isoformat(timespec="milliseconds")
    run_id_safe = _safe_run_id(run_id, started)

    # 1) 归一化（只读，不修改传入对象）
    default_model, meta_ts = extract_meta_defaults(payload)
    raw_findings = extract_findings_list(payload)
    findings = [
        normalize_finding(item, i, default_model=default_model,
                          default_timestamp=meta_ts or started_iso)
        for i, item in enumerate(raw_findings, 1)
    ]
    raw_alerts = (single_tool_alerts if single_tool_alerts is not None
                  else extract_payload_alerts(payload))
    if not isinstance(raw_alerts, list):
        raw_alerts = []
    alerts = [normalize_alert(a, i) for i, a in enumerate(raw_alerts, 1)
              if isinstance(a, dict)]

    # 2) 计算并校验输出路径（在创建目录/写文件之前全部校验）
    base_dir = Path(config.report_dir).expanduser().resolve()
    if base_dir.exists() and not base_dir.is_dir():
        raise ValueError(f"输出路径已存在但不是目录：{base_dir}")

    jsonl_name = _validate_filename(config.jsonl_name, "JSONL 文件名")
    if config.report_name:
        report_name = _validate_filename(config.report_name, "报告文件名")
    else:
        template = config.report_name_template
        report_name = _validate_filename(
            template.format(run_id=run_id_safe), "报告文件名"
        )

    jsonl_path = _safe_target(base_dir, jsonl_name)
    if config.report_name:
        report_path = _safe_target(base_dir, report_name)
    else:
        report_path = _unique_report_path(base_dir, report_name)

    protected = {Path(p).expanduser().resolve()
                 for p in (protected_paths or []) if p}
    for target in (jsonl_path, report_path):
        if target in protected:
            raise ValueError(f"输出文件与受保护的输入文件路径重合，拒绝写入：{target}")

    if not config.append_jsonl and not config.overwrite and jsonl_path.exists():
        raise ValueError(
            "append_jsonl=False 时必须显式 overwrite=True，避免无意覆盖已有审计留痕"
        )

    # 3) 写盘：仅创建审计目录与两类自身输出文件
    base_dir.mkdir(parents=True, exist_ok=True)

    records = [build_jsonl_record(f, run_id_safe, started_iso) for f in findings]
    jsonl_info = _append_jsonl(jsonl_path, records, overwrite=config.overwrite)

    counts = _compute_counts(findings, alerts)
    model_for_report = default_model
    if (not model_for_report or model_for_report == "unknown") and findings:
        model_for_report = findings[0].get("model") or "unknown"
    candidate_count = _extract_candidate_count(payload, len(findings))

    report_meta = {
        "run_id": run_id_safe,
        "started_at": started_iso,
        "finished_at": _now_iso(),
        "source_label": source_label,
        "model": model_for_report or "unknown",
        "candidate_count": candidate_count,
        "counts": counts,
        "jsonl_name": jsonl_path.name,
        "jsonl_appended": jsonl_info["appended"],
        "jsonl_total": jsonl_info["total"],
        "report_name": report_path.name,
    }
    markdown = render_markdown_report(report_meta, findings, alerts)
    report_path.write_text(markdown, encoding="utf-8", newline="\n")

    finished_iso = _now_iso()
    return {
        "run_id": run_id_safe,
        "started_at": started_iso,
        "finished_at": finished_iso,
        "source_label": source_label,
        "model": model_for_report or "unknown",
        "paths": {
            "report_dir": str(base_dir),
            "jsonl": str(jsonl_path),
            "report": str(report_path),
        },
        "jsonl": jsonl_info,
        "report": {
            "path": str(report_path),
            "name": report_path.name,
            "bytes": report_path.stat().st_size,
        },
        "counts": counts,
        "findings": findings,
        "alerts": alerts,
        "candidate_count": candidate_count,
    }
