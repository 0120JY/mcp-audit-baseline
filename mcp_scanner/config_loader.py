"""config_loader.py — 扫描钩子①：只读解析 MCP 配置文件。

支持两类常见格式：
  1. Claude Desktop 风格：{ "mcpServers": { "<name>": {command/args/url/env...} } }
  2. 通用 mcp.json：顶层直接是 { "<name>": {...} } 的对象，或 [ {...} ] 数组。

严格只读：本模块只做 json 反序列化与字段读取，绝不写回 / 修改输入文件。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .rules import extract_server_rules


@dataclass
class ServerConfig:
    name: str
    command: Optional[str] = None
    args: List[str] = field(default_factory=list)
    url: Optional[str] = None
    env: Dict[str, str] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)   # 原样保留，便于审计
    rules: List[dict] = field(default_factory=list)     # 标准化后的 server 级规则

    @property
    def transport(self) -> str:
        if self.url:
            return "http"      # 含 sse / streamable-http 等远程方式
        if self.command:
            return "stdio"
        return "unknown"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "transport": self.transport,
            "command": self.command,
            "args": self.args,
            "url": self.url,
            "env": self.env,
            "server_rules": self.rules,
        }


def _is_server_entry(value: Any) -> bool:
    return isinstance(value, dict) and any(
        k in value for k in ("command", "url", "args", "transport")
    )


def _entry_to_server(name: str, entry: Any) -> ServerConfig:
    if not isinstance(entry, dict):
        return ServerConfig(name=name, raw={"value": entry})

    args = entry.get("args") or []
    if not isinstance(args, list):
        args = [str(args)]
    env = entry.get("env") or {}
    return ServerConfig(
        name=name,
        command=entry.get("command"),
        args=args,
        url=entry.get("url"),
        env=env if isinstance(env, dict) else {},
        raw=entry,
        rules=extract_server_rules(entry),
    )


def parse_config(data: Any) -> List[ServerConfig]:
    """从已反序列化的配置 dict/list 解析出 server 列表（与 load_servers 共用）。"""
    servers: List[ServerConfig] = []

    if isinstance(data, list):
        for i, entry in enumerate(data):
            name = entry.get("name") if isinstance(entry, dict) and entry.get("name") else f"server-{i + 1}"
            servers.append(_entry_to_server(str(name), entry))
        return servers

    if not isinstance(data, dict):
        return servers

    mcp = data.get("mcpServers") or data.get("servers")
    if isinstance(mcp, dict):
        # 标准格式：mcpServers 里的每个值都是 server
        for name, entry in mcp.items():
            servers.append(_entry_to_server(str(name), entry))
    elif isinstance(mcp, list):
        for i, entry in enumerate(mcp):
            name = entry.get("name") if isinstance(entry, dict) and entry.get("name") else f"server-{i + 1}"
            servers.append(_entry_to_server(str(name), entry))
    else:
        # 顶层本身就是 server 映射：仅保留像 server 的条目，避免把无关键当 server
        for name, entry in data.items():
            if _is_server_entry(entry):
                servers.append(_entry_to_server(str(name), entry))
    return servers


def load_servers(path) -> List[ServerConfig]:
    """只读加载 MCP 配置文件并解析 server 列表。"""
    p = Path(path)
    # 仅读取，不写回；utf-8-sig 兼容 Windows 上常见的 UTF-8 BOM
    data = json.loads(p.read_text(encoding="utf-8-sig"))
    return parse_config(data)
