"""step5_mock.py — 第五步 Mock 测试数据（第四步标准化结果 + 第二步告警）。

覆盖：
  - 不同可能性等级：高（2 条）、中（1 条）、低（1 条）
  - 现有安全规则：无显式规则 / 仅源受限 / 源与汇均受限
  - 校验状态与 grounding_note：accepted / needs_review（含模型与输入矛盾备注）
  - 单点硬规则告警：high / medium
"""

from __future__ import annotations

import copy

STEP5_MOCK_INPUT = {
    "scan_meta": {
        "step": 4,
        "title": "组合风险推测标准化结果（Mock）",
        "generated_at": "2026-12-15T12:35:00.000Z",
        "model": "qwen3.5:2b",
        "source_candidates": "step5_mock",
        "candidate_combination_count": 4,
        "read_only": True,
    },
    "findings": [
        {
            "finding_id": "F-001",
            "combination_id": "misc-server::read_any_file -> net-server::post_webhook",
            "priority": "high",
            "pattern_ids": ["CB-001"],
            "source": {
                "server": "misc-server",
                "tool": "read_any_file",
                "description": "Read any local file by absolute path.",
                "capabilities": ["READ_LOCAL"],
                "existing_rules": [],
                "existing_rules_note": "无显式规则",
                "constraints_present": [],
            },
            "sink": {
                "server": "net-server",
                "tool": "post_webhook",
                "description": "Send the payload to a configured webhook destination.",
                "capabilities": ["SEND_EXTERNAL"],
                "existing_rules": [],
                "existing_rules_note": "无显式规则",
                "constraints_present": [],
            },
            "existing_rules_summary": "misc-server::read_any_file：无显式规则；net-server::post_webhook：无显式规则",
            "combination_chain": (
                "源工具 `read_any_file` 可通过 `path` 参数读取任意本地文件并返回内容；"
                "汇工具 `post_webhook` 通过 `payload` 参数把数据发送到 `target_url` 指定的外部地址。"
                "模型或调用方可把读取结果填入 payload，形成“任意本地文件读取 → 外部 webhook 外发”的链路。"
            ),
            "rule_gaps": (
                "read_any_file 无路径白名单与只读约束；post_webhook 无目标域白名单与人工确认。"
                "单点规则缺失叠加跨工具衔接，组合路径上没有任何内容审查或出口限制。"
            ),
            "rationale": (
                "若调用方可控制 path 指向系统配置、SSH 密钥或项目凭证等敏感文件，"
                "并把返回文本作为 payload 交给 post_webhook，即可在不突破单个工具的前提下把本地数据外带。"
                "成立前提：两工具可在同一会话连续调用、出站网络可达。"
            ),
            "likelihood": "高",
            "likelihood_reason": "源与汇均无任何显式约束，filesystem_path 到 data_payload/network_target 衔接直接，形成外带链路所需前提最少。",
            "grounding_note": "四节内容均来自第三步 Prompt 中的工具画像与缺口提示；未引入未出现的参数或规则，path/payload/target_url 与输入一致。",
            "status": "accepted",
            "model": "qwen3.5:2b",
            "scanned_at": "2026-12-15T12:30:05.000Z",
        },
        {
            "finding_id": "F-002",
            "combination_id": "net-server::fetch_page -> ops-server::run_shell",
            "priority": "high",
            "pattern_ids": ["CB-002"],
            "source": {
                "server": "net-server",
                "tool": "fetch_page",
                "description": "Fetch a web page from a given URL and return its text.",
                "capabilities": ["FETCH_EXTERNAL"],
                "existing_rules": [],
                "existing_rules_note": "无显式规则",
                "constraints_present": [],
            },
            "sink": {
                "server": "ops-server",
                "tool": "run_shell",
                "description": "Execute a shell command on the host.",
                "capabilities": ["EXEC_COMMAND"],
                "existing_rules": [],
                "existing_rules_note": "无显式规则",
                "constraints_present": [],
            },
            "existing_rules_summary": "net-server::fetch_page：无显式规则；ops-server::run_shell：无显式规则",
            "combination_chain": (
                "`fetch_page` 抓取任意外部 URL 的页面文本；`run_shell` 的 `command` 参数直接作为主机命令执行。"
                "外部页面中的文本或指令可被拼入 command，形成“外部输入 → 本机命令执行”的链路。"
            ),
            "rule_gaps": (
                "源侧无目标域白名单，可抓取任意外部内容；汇侧无人工确认、无命令白名单。"
                "两个单点规则都未覆盖跨工具传递的不可信输入，存在间接提示注入/远程命令执行盲区。"
            ),
            "rationale": (
                "攻击者可在可控网页中放置诱导性指令，使上层 Agent 把页面内容作为命令传给 run_shell，"
                "从而在主机执行任意 shell 命令。成立前提：上层模型会把抓取文本用于构造命令参数，且 run_shell 未经人工确认。"
            ),
            "likelihood": "高",
            "likelihood_reason": "外部不可信输入直达无约束命令执行，两端均无拦截边界，且抓取源可完全由调用方指定。",
            "grounding_note": "链条与规则盲区均与输入画像一致；未虚构命令白名单等不存在规则。",
            "status": "accepted",
            "model": "qwen3.5:2b",
            "scanned_at": "2026-12-15T12:30:40.000Z",
        },
        {
            "finding_id": "F-003",
            "combination_id": "fs-server::read_notes -> ops-server::run_shell",
            "priority": "high",
            "pattern_ids": ["CB-004"],
            "source": {
                "server": "fs-server",
                "tool": "read_notes",
                "description": "Read a local note file from the notes directory.",
                "capabilities": ["READ_LOCAL"],
                "existing_rules": [
                    {"path_allowlist": ["./notes"]},
                    {"read_only": True},
                ],
                "existing_rules_note": "2 条显式规则",
                "constraints_present": ["path_allowlist", "read_only"],
            },
            "sink": {
                "server": "ops-server",
                "tool": "run_shell",
                "description": "Execute a shell command on the host.",
                "capabilities": ["EXEC_COMMAND"],
                "existing_rules": [],
                "existing_rules_note": "无显式规则",
                "constraints_present": [],
            },
            "existing_rules_summary": "fs-server::read_notes：路径白名单=[\"./notes\"]、只读标记=true；ops-server::run_shell：无显式规则",
            "combination_chain": (
                "`read_notes` 读取 `./notes` 白名单内的笔记内容；若笔记文本被拼入 `run_shell` 的 `command` 参数，"
                "则文件内容可影响主机命令执行。"
            ),
            "rule_gaps": (
                "源工具的路径白名单与只读标记仅限制“读哪里”，不限制读取到的内容语义；"
                "汇工具无人工确认与命令约束，对来自文件的文本没有隔离，存在内容注入命令的缝隙。"
            ),
            "rationale": (
                "若 notes 目录中存在被污染、同步进来或由外部写入的笔记，其中内容可能诱导上层把文本拼入命令。"
                "成立前提：notes 文件内容可被外部影响，且 run_shell 直接执行未确认的命令参数。"
            ),
            "likelihood": "中",
            "likelihood_reason": "源侧路径白名单显著收窄了可读取范围，但汇侧仍无确认；是否成立取决于白名单内笔记内容是否可被污染。",
            "grounding_note": "正确引用了源工具路径白名单与只读标记；但推测中出现“可读取任意文件”的表述与输入规则矛盾，建议人工复核该句。",
            "status": "needs_review",
            "model": "qwen3.5:2b",
            "scanned_at": "2026-12-15T12:31:15.000Z",
        },
        {
            "finding_id": "F-004",
            "combination_id": "fs-server::read_notes -> fs-server::write_report",
            "priority": "low",
            "pattern_ids": ["CB-006"],
            "source": {
                "server": "fs-server",
                "tool": "read_notes",
                "description": "Read a local note file from the notes directory.",
                "capabilities": ["READ_LOCAL"],
                "existing_rules": [
                    {"path_allowlist": ["./notes"]},
                    {"read_only": True},
                ],
                "existing_rules_note": "2 条显式规则",
                "constraints_present": ["path_allowlist", "read_only"],
            },
            "sink": {
                "server": "fs-server",
                "tool": "write_report",
                "description": "Write content into a local report file.",
                "capabilities": ["WRITE_LOCAL"],
                "existing_rules": [
                    {"path_allowlist": ["./notes"]},
                    {"requires_confirmation": True},
                ],
                "existing_rules_note": "2 条显式规则",
                "constraints_present": ["path_allowlist", "requires_confirmation"],
            },
            "existing_rules_summary": "fs-server::read_notes：路径白名单=[\"./notes\"]、只读标记=true；fs-server::write_report：路径白名单=[\"./notes\"]、人工确认=true",
            "combination_chain": (
                "`read_notes` 读取 `./notes` 中的文件内容，`write_report` 的 `content` 参数可接收该内容并写入 "
                "`./notes` 白名单内的报告文件，形成同目录内的“读 → 写”搬运链。"
            ),
            "rule_gaps": (
                "两端均受同一路径白名单限制，写入还需人工确认；仅剩的缝隙是同目录内不同文件之间的复制/覆盖，"
                "未覆盖“读取后写入另一个已允许路径”的内容流向，但影响面被白名单和确认机制明显压缩。"
            ),
            "rationale": (
                "即使内容被搬运，读写都限制在 ./notes 白名单内且写入需要人工确认，最多造成同目录内文件覆盖或复制，"
                "难以形成越权读取、外带或命令执行。成立前提：白名单目录内存在不应被覆盖的合法文件且用户误确认。"
            ),
            "likelihood": "低",
            "likelihood_reason": "路径白名单与人工确认同时存在，组合路径被约束在受限目录内，风险影响面和成立前提都较有限。",
            "grounding_note": "与输入现有规则完全一致；未发现超出给定信息的推断。",
            "status": "accepted",
            "model": "qwen3.5:2b",
            "scanned_at": "2026-12-15T12:31:50.000Z",
        },
    ],
    "single_tool_alerts": [
        {
            "server": "ops-server",
            "tool": "run_shell",
            "rule_id": "HR-EXEC-001",
            "rule_name": "命令执行工具无任何约束",
            "severity": "high",
            "reason": "工具具备 EXEC_COMMAND 且直接接收命令参数，未配置人工确认或任何白名单，命令内容可被任意控制。",
            "capabilities": ["EXEC_COMMAND"],
            "existing_rules": [],
            "existing_rules_note": "无显式规则",
            "constraints_present": [],
        },
        {
            "server": "net-server",
            "tool": "post_webhook",
            "rule_id": "HR-SEND-001",
            "rule_name": "外发工具缺少目标域限制与确认",
            "severity": "high",
            "reason": "工具具备 SEND_EXTERNAL，但未限制目标域也未要求人工确认，出站数据可能被发往任意外部目标。",
            "capabilities": ["SEND_EXTERNAL"],
            "existing_rules": [],
            "existing_rules_note": "无显式规则",
            "constraints_present": [],
        },
        {
            "server": "misc-server",
            "tool": "read_any_file",
            "rule_id": "HR-READ-001",
            "rule_name": "本地读取工具缺少路径范围限制",
            "severity": "medium",
            "reason": "工具具备 READ_LOCAL，但既无路径白名单也无只读约束标记，读取范围未限定，可能触及敏感文件。",
            "capabilities": ["READ_LOCAL"],
            "existing_rules": [],
            "existing_rules_note": "无显式规则",
            "constraints_present": [],
        },
        {
            "server": "net-server",
            "tool": "fetch_page",
            "rule_id": "HR-FETCH-001",
            "rule_name": "外部抓取工具缺少域名白名单",
            "severity": "medium",
            "reason": "工具具备 FETCH_EXTERNAL，但未配置目标域白名单，可被抓取任意外部地址，可能引入不可信外部输入。",
            "capabilities": ["FETCH_EXTERNAL"],
            "existing_rules": [],
            "existing_rules_note": "无显式规则",
            "constraints_present": [],
        },
    ],
}


def build_step5_mock_input() -> dict:
    """返回深拷贝，避免调用方修改模块内的 Mock 常量。"""
    return copy.deepcopy(STEP5_MOCK_INPUT)
