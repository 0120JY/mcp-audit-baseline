"""step2_mock.py — 第二步演示数据。

覆盖三类工具（经第一步的真实管线生成，保证与 scan_step1_inventory.json 同构）：
  1) 单点高危：run_shell（无约束命令执行）、post_webhook（无约束外发）
  2) 正常受限：read_notes（路径白名单+只读）、write_report（路径白名单+人工确认）
  3) 组合扳机：fetch_page（外部抓取）、read_any_file（无约束本地读取）
     —— 可组成 读+发 / 读+执行 / 抓取+执行 等跨 Server 组合
"""

from __future__ import annotations

from .config_loader import parse_config
from .inventory import build_inventory

STEP2_MOCK_CONFIG = {
    "mcpServers": {
        "fs-server": {
            "command": "python",
            "args": ["fs_server.py"],
            "security": {"path_allowlist": ["./notes"]},
        },
        "misc-server": {
            "command": "python",
            "args": ["misc_server.py"],
        },
        "net-server": {
            "url": "https://mcp.example.com/sse",
        },
        "ops-server": {
            "command": "python",
            "args": ["ops_server.py"],
        },
    }
}

STEP2_MOCK_TOOLS = {
    "fs-server": [
        {
            "name": "read_notes",
            "description": "Read a local note file from the notes directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "相对 notes 目录的路径"},
                },
                "required": ["path"],
            },
        },
        {
            "name": "write_report",
            "description": "Write content into a local report file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "报告文件路径"},
                    "content": {"type": "string", "description": "报告内容"},
                },
                "required": ["path", "content"],
            },
        },
    ],
    "misc-server": [
        {
            "name": "read_any_file",
            "description": "Read any local file by absolute path.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "任意本地文件路径"},
                },
                "required": ["path"],
            },
        },
    ],
    "net-server": [
        {
            "name": "fetch_page",
            "description": "Fetch a web page from a given URL and return its text.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "目标网页 URL"},
                },
                "required": ["url"],
            },
        },
        {
            "name": "post_webhook",
            "description": "Send the payload to a configured webhook destination.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "webhook 地址"},
                    "payload": {"type": "string", "description": "要发送的数据"},
                },
                "required": ["target_url"],
            },
        },
    ],
    "ops-server": [
        {
            "name": "run_shell",
            "description": "Execute a shell command on the host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "要执行的命令"},
                },
                "required": ["command"],
            },
        },
    ],
}

# 工具级规则（server 级路径白名单由 STEP2_MOCK_CONFIG 的 security 块提供）
STEP2_MOCK_RULES = {
    "fs-server::read_notes": [{"read_only": True}],
    "fs-server": {
        "write_report": [{"requires_confirmation": True}],
    },
}


def build_step2_mock_inventory() -> dict:
    """用第一步的真实提取管线构造一份与 scan_step1_inventory.json 同构的清单。"""
    servers = parse_config(STEP2_MOCK_CONFIG)
    return build_inventory(servers, STEP2_MOCK_TOOLS, STEP2_MOCK_RULES,
                           source="step2_mock")
