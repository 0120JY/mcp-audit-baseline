"""mcp_scanner —— MCP 安全扫描器（第一步：画像提取；第二步：初筛；第三步：组合风险 Prompt 与本地小模型调用）。

严格只读：本包只读取配置 / tools/list / 清单数据并输出结构化 JSON，
不修改任何输入文件、不做拦截。
"""

from .config_loader import ServerConfig, load_servers, parse_config
from .rules import extract_server_rules, lookup_tool_rules, normalize_rule_block
from .tagger import tag_tool
from .tool_profile import extract_from_tools_list, extract_tool_profile, normalize_schema
from .inventory import build_inventory, build_inventory_from_config, load_tools_map, save_inventory
from .step2 import (evaluate_single_tool, find_candidate_combinations,
                    run_step2, tool_constraints)
from .step2_rules import COMBINATION_PATTERNS, HARD_RULES
from .step2_mock import build_step2_mock_inventory
from .step3 import run_step3, save_step3_results
from .step3_config import (DEFAULT_BASE_URL, DEFAULT_MODEL, OUTPUT_DIMENSIONS,
                           OllamaConfig, build_system_prompt)
from .step3_mock import build_step3_mock_step2
from .step3_ollama import OllamaError, call_model, check_ollama
from .step3_prompt import build_all_prompts, build_combination_prompt
from .step5 import run_step5
from .step5_config import (AuditConfig, DEFAULT_JSONL_NAME, DEFAULT_REPORT_DIR,
                           DEFAULT_REPORT_NAME_TEMPLATE)
from .step5_mock import build_step5_mock_input
from .step5_normalize import (build_jsonl_record, extract_findings_list,
                              format_rules_list, normalize_alert,
                              normalize_finding, normalize_likelihood,
                              normalize_status)
from .step5_report import render_markdown_report, render_terminal_summary

__version__ = "0.5.0"

__all__ = [
    "ServerConfig",
    "load_servers",
    "parse_config",
    "extract_server_rules",
    "lookup_tool_rules",
    "normalize_rule_block",
    "tag_tool",
    "extract_from_tools_list",
    "extract_tool_profile",
    "normalize_schema",
    "build_inventory",
    "build_inventory_from_config",
    "load_tools_map",
    "save_inventory",
    "evaluate_single_tool",
    "find_candidate_combinations",
    "run_step2",
    "tool_constraints",
    "HARD_RULES",
    "COMBINATION_PATTERNS",
    "build_step2_mock_inventory",
    "OllamaConfig",
    "DEFAULT_MODEL",
    "DEFAULT_BASE_URL",
    "OUTPUT_DIMENSIONS",
    "build_system_prompt",
    "build_combination_prompt",
    "build_all_prompts",
    "OllamaError",
    "call_model",
    "check_ollama",
    "run_step3",
    "save_step3_results",
    "build_step3_mock_step2",
    "AuditConfig",
    "DEFAULT_REPORT_DIR",
    "DEFAULT_JSONL_NAME",
    "DEFAULT_REPORT_NAME_TEMPLATE",
    "run_step5",
    "build_step5_mock_input",
    "normalize_finding",
    "normalize_alert",
    "normalize_likelihood",
    "normalize_status",
    "extract_findings_list",
    "build_jsonl_record",
    "format_rules_list",
    "render_markdown_report",
    "render_terminal_summary",
    "__version__",
]
