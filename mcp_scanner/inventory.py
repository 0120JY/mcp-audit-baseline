"""inventory.py — 编排：把 server 配置与工具画像合并为 step1 清单并落盘。

输出统一 JSON 结构，供下一步“硬规则初筛”模块直接消费。
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config_loader import ServerConfig, load_servers
from .tool_profile import extract_from_tools_list


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def load_tools_map(path) -> Dict[str, Any]:
    """加载 tools/list 响应 JSON（server 名 -> 工具数组）。

    兼容：{"<server>": [tools...]} / {"servers": {...}} / {"tools": [...]} / [tools...]
    """
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if isinstance(data, dict):
        if "tools" in data and "servers" not in data:
            return {"default": data["tools"]}
        return data.get("servers", data)
    if isinstance(data, list):
        return {"default": data}
    return {}


def build_inventory(servers: List[ServerConfig],
                    tools_by_server: Optional[Dict[str, Any]] = None,
                    existing_rules: Any = None,
                    source: str = "manual") -> dict:
    """把 server 配置 + 工具画像合并为 step1 清单。"""
    tools_by_server = tools_by_server or {}
    out_servers: List[dict] = []
    total_tools = 0

    for s in servers:
        payload = tools_by_server.get(s.name)
        if payload is None:
            profile = {
                "name": s.name,
                "tool_count": 0,
                "tools": [],
                "note": "未提供 tools/list 数据（仅登记 server 信息）",
            }
        else:
            profile = extract_from_tools_list(s.name, payload, existing_rules=existing_rules)
            # 把 server 级规则作为该 server 每个工具的基线规则（置于工具自身规则之前）
            if s.rules:
                for t in profile["tools"]:
                    t["existing_rules"] = list(s.rules) + t["existing_rules"]
                    t["has_explicit_rules"] = bool(t["existing_rules"])
                    t["rules_note"] = ("无显式规则" if not t["existing_rules"]
                                       else f"{len(t['existing_rules'])} 条显式规则")
            total_tools += profile["tool_count"]

        profile["transport"] = s.transport
        profile["command"] = s.command
        profile["args"] = s.args
        profile["url"] = s.url
        profile["env"] = s.env
        profile["server_rules"] = s.rules
        out_servers.append(profile)

    return {
        "scan_meta": {
            "step": 1,
            "title": "扫描钩子与工具画像提取",
            "generated_at": _now_iso(),
            "source": source,
            "server_count": len(out_servers),
            "tool_count": total_tools,
            "read_only": True,
        },
        "servers": out_servers,
    }


def build_inventory_from_config(config_path,
                                tools_by_server: Optional[Dict[str, Any]] = None,
                                existing_rules: Any = None) -> dict:
    """从配置文件路径构建清单（可附带 tools/list 数据与规则）。"""
    servers = load_servers(config_path)
    return build_inventory(servers, tools_by_server, existing_rules,
                           source=f"config:{config_path}")


def save_inventory(inventory: dict, path) -> Path:
    """把清单落盘为 UTF-8 JSON 文件（只写输出文件，不触碰任何输入文件）。"""
    p = Path(path)
    p.write_text(json.dumps(inventory, ensure_ascii=False, indent=2), encoding="utf-8")
    return p
