"""__main__.py — CLI 入口（第一步 + 第二步 + 第三步 + 第五步）。

第一步（扫描钩子与工具画像提取）：
  python -m mcp_scanner --demo                          # 内置 Mock 演示并落盘
  python -m mcp_scanner --config mcp.json               # 只读解析真实配置
  python -m mcp_scanner --config mcp.json --tools tools.json --rules rules.json

第二步（确定性硬规则 + 跨工具组合初筛）：
  python -m mcp_scanner --step2-demo                    # 内置 Mock 演示并落盘
  python -m mcp_scanner --inventory scan_step1_inventory.json

第三步（组合风险结构化 Prompt 构造 + 本地 Ollama 小模型调用）：
  python -m mcp_scanner --step3-demo --dry-run          # 离线打印拼好的 Prompt
  python -m mcp_scanner --step3-demo                    # Mock 候选组合调用 qwen3.5:2b
  python -m mcp_scanner --step3-candidates scan_step2_candidates.json

第五步（只读落盘留痕 + 审计报告输出）：
  python -m mcp_scanner --step5-demo                    # Mock 数据生成示例 JSONL + MD 报告
  python -m mcp_scanner --step5-input step4_findings.json --step2 scan_step2_candidates.json
  python -m mcp_scanner --step5-input step4_findings.json --report-dir audit_logs --overwrite

严格只读：任何模式下都不会修改输入的配置 / tools / rules / inventory / candidates / findings 文件。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from mcp_scanner import (AuditConfig, OllamaConfig, build_inventory,
                             build_inventory_from_config, build_step2_mock_inventory,
                             build_step3_mock_step2, build_step5_mock_input,
                             load_tools_map, parse_config, render_terminal_summary,
                             run_step2, run_step3, run_step5, save_inventory,
                             save_step3_results)
    from mcp_scanner.mock_data import (MOCK_CONFIG, MOCK_EXISTING_RULES,
                                       MOCK_TOOLS_BY_SERVER)
    from mcp_scanner.step3_config import (DEFAULT_BASE_URL, DEFAULT_MODEL,
                                          DEFAULT_NUM_PREDICT, DEFAULT_TEMPERATURE,
                                          DEFAULT_TIMEOUT_S)
    from mcp_scanner.step5_config import DEFAULT_REPORT_DIR
else:
    from . import (AuditConfig, OllamaConfig, build_inventory,
                   build_inventory_from_config, build_step2_mock_inventory,
                   build_step3_mock_step2, build_step5_mock_input,
                   load_tools_map, parse_config, render_terminal_summary,
                   run_step2, run_step3, run_step5, save_inventory,
                   save_step3_results)
    from .mock_data import (MOCK_CONFIG, MOCK_EXISTING_RULES,
                            MOCK_TOOLS_BY_SERVER)
    from .step3_config import (DEFAULT_BASE_URL, DEFAULT_MODEL,
                               DEFAULT_NUM_PREDICT, DEFAULT_TEMPERATURE,
                               DEFAULT_TIMEOUT_S)
    from .step5_config import DEFAULT_REPORT_DIR

STEP1_OUT = "scan_step1_inventory.json"
STEP2_OUT = "scan_step2_candidates.json"
STEP3_OUT = "scan_step3_model_results.json"
STEP3_DRY_OUT = "scan_step3_prompts_dryrun.json"


def _load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def _print_dry_run_prompts(result: dict) -> None:
    results = result.get("results") or []
    total = len(results)
    for idx, item in enumerate(results, 1):
        print("=" * 72)
        print(f"[{idx}/{total}] {item.get('combination_id')}  "
              f"(priority={item.get('priority')})")
        print("-" * 72)
        prompt = item.get("prompt") or {}
        print("### System Prompt")
        print(prompt.get("system_prompt", ""))
        print()
        print("### User Prompt")
        print(prompt.get("user_prompt", ""))
        if item.get("error"):
            print(f"\n[error] {item['error']}")
        print()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="mcp_scanner",
        description="MCP 安全扫描器（第一步：画像提取；第二步：初筛；第三步：组合风险 Prompt 与本地小模型调用）",
    )
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--demo", action="store_true",
                   help="[step1] 使用内置 Mock 数据演示提取效果")
    g.add_argument("--config", metavar="PATH",
                   help="[step1] MCP 配置文件（mcp.json / claude_desktop_config.json）")
    g.add_argument("--step2-demo", action="store_true",
                   help="[step2] 使用内置 Mock 演示硬规则与组合初筛")
    g.add_argument("--inventory", metavar="PATH",
                   help="[step2] 第一步输出的 scan_step1_inventory.json")
    g.add_argument("--step3-demo", action="store_true",
                   help="[step3] 使用内置 Mock 候选组合（3 条）构造 Prompt / 调用本地模型")
    g.add_argument("--step3-candidates", metavar="PATH",
                   help="[step3] 第二步输出的 scan_step2_candidates.json")
    g.add_argument("--step5-demo", action="store_true",
                   help="[step5] 使用内置 Mock 数据生成示例 JSONL 审计日志与 Markdown 报告")
    g.add_argument("--step5-input", metavar="PATH",
                   help="[step5] 第四步输出的标准化组合风险推测清单 JSON")
    ap.add_argument("--tools", metavar="PATH",
                    help="[step1] tools/list 响应 JSON（server 名 -> 工具数组）")
    ap.add_argument("--rules", metavar="PATH",
                    help="[step1] 现有安全规则 JSON（可选）")
    ap.add_argument("--out", default=None,
                    help=(f"输出文件路径（step1 默认 {STEP1_OUT}，step2 默认 {STEP2_OUT}，"
                          f"step3 默认 {STEP3_OUT} / dry-run 默认 {STEP3_DRY_OUT}）"))
    ap.add_argument("--no-save", action="store_true", help="只打印不落盘")

    # ---- 第三步参数 ----
    s3 = ap.add_argument_group("第三步（本地 Ollama 调用）")
    s3.add_argument("--dry-run", action="store_true",
                    help="[step3] 不调用模型，只构造并打印结构化 Prompt")
    s3.add_argument("--model", default=DEFAULT_MODEL,
                    help=f"[step3] Ollama 模型名（默认 {DEFAULT_MODEL}）")
    s3.add_argument("--base-url", default=DEFAULT_BASE_URL,
                    help=f"[step3] Ollama 服务地址（默认 {DEFAULT_BASE_URL}）")
    s3.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S,
                    help=f"[step3] 单次请求超时秒数（默认 {DEFAULT_TIMEOUT_S:g}）")
    s3.add_argument("--temperature", type=float, default=DEFAULT_TEMPERATURE,
                    help=f"[step3] 采样温度（默认 {DEFAULT_TEMPERATURE:g}，建议 0.2~0.4）")
    s3.add_argument("--num-predict", type=int, default=DEFAULT_NUM_PREDICT,
                    help=f"[step3] 最大生成 token 数（默认 {DEFAULT_NUM_PREDICT}）")
    s3.add_argument("--endpoint", default="chat",
                    choices=["chat", "generate", "auto"],
                    help="[step3] Ollama 接口：chat=/api/chat，generate=/api/generate，auto=前者失败回退后者")
    s3.add_argument("--enable-thinking", action="store_true",
                    help="[step3] 发送 think=true（默认发送 think=false 加速响应）")
    s3.add_argument("--max-combos", type=int, default=None,
                    help="[step3] 只处理前 N 条候选组合（调试用）")

    # ---- 第五步参数 ----
    s5 = ap.add_argument_group("第五步（只读落盘留痕与审计报告）")
    s5.add_argument("--step2", metavar="PATH",
                    help="[step5] 可选：第二步输出 JSON，用于读取 single_tool_alerts")
    s5.add_argument("--report-dir", default=DEFAULT_REPORT_DIR,
                    help=f"[step5] 审计输出目录（默认 ./{DEFAULT_REPORT_DIR}）")
    s5.add_argument("--run-id", default=None,
                    help="[step5] 运行批次标识（默认 UTC 时间戳 YYYYMMDD_HHMMSS）")
    s5.add_argument("--report-name", default=None,
                    help="[step5] 指定报告文件名（纯文件名；默认 combo_risk_report_<run_id>.md）")
    s5.add_argument("--overwrite", action="store_true",
                    help="[step5] 显式覆盖已有 JSONL 审计日志（默认追加不覆盖历史）")

    args = ap.parse_args(argv)

    # ---- 第五步是独立落盘入口，单独处理并直接返回 ----
    if args.step5_demo or args.step5_input:
        protected = []
        if args.step5_demo:
            payload = build_step5_mock_input()
            alerts_override = None
            source_label = "step5_mock"
        else:
            payload = _load_json(args.step5_input)
            protected.append(args.step5_input)
            alerts_override = None
            if args.step2:
                protected.append(args.step2)
                step2_data = _load_json(args.step2)
                if isinstance(step2_data, dict):
                    maybe_alerts = step2_data.get("single_tool_alerts")
                    alerts_override = maybe_alerts if isinstance(maybe_alerts, list) else []
                else:
                    alerts_override = []
            source_label = str(args.step5_input)
        config5 = AuditConfig(
            report_dir=args.report_dir,
            report_name=args.report_name,
            overwrite=args.overwrite,
        )
        result5 = run_step5(
            payload,
            single_tool_alerts=alerts_override,
            config=config5,
            run_id=args.run_id,
            source_label=source_label,
            protected_paths=protected,
        )
        print(render_terminal_summary(result5, max_findings=config5.max_summary_findings))
        return 0

    step2_mode = args.step2_demo or args.inventory
    step3_mode = args.step3_demo or args.step3_candidates

    if args.demo:
        servers = parse_config(MOCK_CONFIG)
        result = build_inventory(servers, MOCK_TOOLS_BY_SERVER,
                                 MOCK_EXISTING_RULES, source="mock")
    elif args.config:
        existing_rules = _load_json(args.rules) if args.rules else None
        tools_by = load_tools_map(args.tools) if args.tools else {}
        result = build_inventory_from_config(args.config, tools_by,
                                             existing_rules)
    elif args.step2_demo:
        result = run_step2(build_step2_mock_inventory(),
                           source_label="step2_mock")
    elif args.inventory:
        result = run_step2(_load_json(args.inventory),
                           source_label=str(args.inventory))
    elif args.step3_demo:
        candidates = build_step3_mock_step2()
        config = OllamaConfig(
            model=args.model,
            base_url=args.base_url,
            timeout=args.timeout,
            temperature=args.temperature,
            think=True if args.enable_thinking else False,
            endpoint=args.endpoint,
            num_predict=args.num_predict,
        )
        result = run_step3(candidates, config, dry_run=args.dry_run,
                           max_combos=args.max_combos, source_label="step3_mock")
    else:
        candidates = _load_json(args.step3_candidates)
        config = OllamaConfig(
            model=args.model,
            base_url=args.base_url,
            timeout=args.timeout,
            temperature=args.temperature,
            think=True if args.enable_thinking else False,
            endpoint=args.endpoint,
            num_predict=args.num_predict,
        )
        result = run_step3(candidates, config, dry_run=args.dry_run,
                           max_combos=args.max_combos,
                           source_label=str(args.step3_candidates))

    if step3_mode and args.dry_run:
        _print_dry_run_prompts(result)
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))

    if not args.no_save:
        if step3_mode:
            out_path = args.out or (STEP3_DRY_OUT if args.dry_run else STEP3_OUT)
            p = save_step3_results(result, out_path)
        else:
            out_path = args.out or (STEP2_OUT if step2_mode else STEP1_OUT)
            p = save_inventory(result, out_path)
        print(f"\n[saved] {p}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
