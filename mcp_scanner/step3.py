"""step3.py — 第三步编排：构造 Prompt -> 调用本地小模型 -> 整理中间结果。

严格只读：不修改任何 MCP 配置/清单文件，不执行拦截或命令；
只做“结构化喂料 + 调用本地 Ollama 获取推测文本”，输出结构化 JSON 供第四、五步解析落盘。
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .step3_config import OllamaConfig
from .step3_ollama import call_model, check_ollama
from .step3_prompt import build_combination_prompt


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _extract_combinations(candidates: Any) -> List[dict]:
    if isinstance(candidates, dict):
        combos = candidates.get("candidate_combinations")
    elif isinstance(candidates, list):
        combos = candidates
    else:
        combos = None
    if not isinstance(combos, list):
        raise ValueError(
            "candidates 必须是第二步输出（包含 'candidate_combinations' 列表）或候选组合列表"
        )
    return [c for c in combos if isinstance(c, dict)]


def _combo_id(combo: dict) -> str:
    if combo.get("combination_id"):
        return str(combo["combination_id"])
    src = combo.get("source") if isinstance(combo.get("source"), dict) else {}
    sink = combo.get("sink") if isinstance(combo.get("sink"), dict) else {}
    return (f"{src.get('server')}::{src.get('tool')} -> "
            f"{sink.get('server')}::{sink.get('tool')}")


def _compact_tool_ref(ref: Any) -> dict:
    if not isinstance(ref, dict):
        return {}
    return {
        "server": ref.get("server"),
        "tool": ref.get("tool") or ref.get("name"),
        "description": ref.get("description") or "",
        "capabilities": ref.get("capabilities") or [],
        "key_parameters": ref.get("key_parameters") or [],
        "existing_rules": ref.get("existing_rules") or [],
        "existing_rules_note": ref.get("existing_rules_note") or ref.get("rules_note") or "",
        "constraints_present": ref.get("constraints_present") or [],
    }


def _skip_reason(preflight: dict, config: OllamaConfig) -> Optional[dict]:
    if preflight.get("reachable") and preflight.get("ok"):
        return None
    err = preflight.get("error") or {}
    if not preflight.get("reachable"):
        detail = str(err.get("message") or "无法连接").rstrip("。. ")
        return {
            "type": "server_unreachable",
            "message": (f"Ollama 服务不可达（{config.base_url}）：{detail}。"
                        "请先启动 Ollama 服务、检查 --base-url，或使用 --dry-run 仅查看 Prompt。"),
        }
    return {
        "type": "model_not_found",
        "message": (f"{err.get('message') or ('模型 ' + config.model + ' 不可用')}。"
                    f"请先执行 `ollama pull {config.model}`，或用 --model 指定已拉取模型。"),
    }


def run_step3(candidates: Any,
              config: Optional[OllamaConfig] = None,
              dry_run: bool = False,
              include_prompt: bool = True,
              max_combos: Optional[int] = None,
              source_label: str = "step2_candidates") -> dict:
    """对每条候选组合构造 Prompt 并（非 dry-run 时）调用本地 Ollama。"""
    config = config or OllamaConfig()
    combos = _extract_combinations(candidates)
    if max_combos is not None and max_combos >= 0:
        combos = combos[:max_combos]

    started_all = time.perf_counter()
    preflight: Optional[dict] = None
    skip_error: Optional[dict] = None
    if not dry_run:
        preflight = check_ollama(config)
        skip_error = _skip_reason(preflight, config)

    results: List[dict] = []
    for combo in combos:
        combo_id = _combo_id(combo)
        entry: Dict[str, Any] = {
            "combination_id": combo_id,
            "priority": combo.get("priority"),
            "pattern_ids": combo.get("pattern_ids") or [],
            "source": _compact_tool_ref(combo.get("source")),
            "sink": _compact_tool_ref(combo.get("sink")),
            "prompt": None,
            "call": {
                "status": "pending",
                "endpoint": config.resolved_endpoint(),
                "model": config.model,
                "elapsed_ms": 0.0,
                "attempts": [],
            },
            "raw_response": None,
            "raw_payload": None,
            "thinking": None,
            "truncated": False,
            "done_reason": None,
            "eval_count": None,
            "parsed_response": None,  # 预留给第四/五步解析
            "error": None,
        }

        # 1) 构造 Prompt（单条异常不中断整批）
        try:
            built = build_combination_prompt(combo, config)
            if include_prompt:
                entry["prompt"] = {
                    "system_prompt": built["system_prompt"],
                    "user_prompt": built["user_prompt"],
                    "char_count": built["char_count"],
                }
        except Exception as e:  # noqa: BLE001 — 单条组合失败需兜底
            entry["call"]["status"] = "error"
            entry["error"] = {"type": "prompt_error", "message": str(e)}
            results.append(entry)
            continue

        # 2) dry-run：不访问网络，只保留拼好的 Prompt
        if dry_run:
            entry["call"]["status"] = "dry_run"
            results.append(entry)
            continue

        # 3) 预检失败：明确提示，不逐条重复失败
        if skip_error is not None:
            entry["call"]["status"] = "skipped"
            entry["error"] = dict(skip_error)
            results.append(entry)
            continue

        # 4) 调用本地模型（call_model 内部已捕获全部异常）
        res = call_model(built["system_prompt"], built["user_prompt"], config)
        entry["call"] = {
            "status": res.get("status", "error"),
            "endpoint": res.get("endpoint"),
            "model": res.get("model"),
            "elapsed_ms": res.get("elapsed_ms", 0.0),
            "attempts": res.get("attempts") or [],
            "truncated": bool(res.get("truncated", False)),
            "done_reason": res.get("done_reason"),
            "eval_count": res.get("eval_count"),
        }
        entry["truncated"] = bool(res.get("truncated", False))
        entry["done_reason"] = res.get("done_reason")
        entry["eval_count"] = res.get("eval_count")
        if res.get("status") == "ok":
            entry["raw_response"] = res.get("text")
            entry["raw_payload"] = res.get("raw")
            entry["thinking"] = res.get("thinking")
        else:
            entry["error"] = res.get("error") or {
                "type": "unknown_error", "message": "模型调用失败"
            }
        results.append(entry)

    ok_count = sum(1 for r in results if r["call"]["status"] == "ok")
    dry_count = sum(1 for r in results if r["call"]["status"] == "dry_run")
    skipped_count = sum(1 for r in results if r["call"]["status"] == "skipped")
    error_count = sum(1 for r in results if r["call"]["status"] == "error")
    truncated_count = sum(1 for r in results if r.get("truncated"))

    return {
        "scan_meta": {
            "step": 3,
            "title": "组合风险结构化 Prompt 构造与本地小模型调用",
            "generated_at": _now_iso(),
            "source_candidates": source_label,
            "read_only": True,
            "dry_run": dry_run,
            "llm": {
                "provider": "ollama",
                "base_url": config.base_url,
                "model": config.model,
                "endpoint": config.resolved_endpoint(),
                "temperature": config.temperature,
                "num_predict": config.num_predict,
                "num_ctx": config.num_ctx,
                "think": config.think,
                "timeout_s": config.timeout,
            },
            "preflight": preflight,
            "combination_count": len(results),
            "ok_count": ok_count,
            "dry_run_count": dry_count,
            "skipped_count": skipped_count,
            "error_count": error_count,
            "truncated": truncated_count > 0,
            "truncated_count": truncated_count,
            "elapsed_ms": round((time.perf_counter() - started_all) * 1000, 1),
        },
        "results": results,
    }


def save_step3_results(result: dict, path) -> Path:
    """把第三步中间结果落盘为 UTF-8 JSON（只写输出文件）。"""
    p = Path(path)
    p.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return p
