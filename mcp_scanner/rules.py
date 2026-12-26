"""rules.py — 现有安全规则/权限限制的识别与标准化。

原则：只“识别并标准化”已经写明的规则，绝不凭空生成规则。
  - 规则来源①：MCP 配置中每个 server 的 security/rules/permissions 块；
  - 规则来源②：extract_from_tools_list(existing_rules=...) 传入的规则映射。
  - 找不到规则时明确返回 []，由上层标记 has_explicit_rules=False / "无显式规则"。

可识别字段 → 标准化键：
  path_allowlist / allowed_paths / whitelist_paths        -> path_allowlist: list[str]
  domain_allowlist / allowed_domains / host_allowlist     -> domain_allowlist: list[str]
  read_only / readonly                                    -> read_only: bool
  requires_confirmation / requires_confirm / human_confirm -> requires_confirmation: bool
  max_length / max_size                                   -> max_length: int
  allowed_tools / deny_tools / blocked_tools              -> 原样保留（server 级）
其余未知字段原样收进 raw，不丢弃也不臆断含义。
"""

from __future__ import annotations

from typing import Any, Dict, List

_RULE_FIELD_KEYS = {
    "path_allowlist", "allowed_paths", "whitelist_paths", "allowed_path",
    "domain_allowlist", "allowed_domains", "host_allowlist", "allowed_hosts", "allowed_host",
    "read_only", "readonly", "requires_confirmation", "requires_confirm", "human_confirm",
    "max_length", "max_size", "allowed_tools", "deny_tools", "blocked_tools",
    "rule", "type", "action", "mode", "note", "description",
}


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _is_rule_field(key: Any) -> bool:
    return str(key).strip().lower().replace("-", "_") in _RULE_FIELD_KEYS


def normalize_rule_block(block: Any) -> List[dict]:
    """把一个规则块（dict）标准化为 canonical dict 列表；无法识别则返回 []。"""
    if not isinstance(block, dict):
        return []
    canonical: Dict[str, Any] = {}
    unknown: Dict[str, Any] = {}
    for key, value in block.items():
        kl = str(key).strip().lower().replace("-", "_")
        if kl in ("path_allowlist", "allowed_paths", "whitelist_paths", "allowed_path"):
            canonical.setdefault("path_allowlist", []).extend(_as_list(value))
        elif kl in ("domain_allowlist", "allowed_domains", "host_allowlist", "allowed_hosts", "allowed_host"):
            canonical.setdefault("domain_allowlist", []).extend(_as_list(value))
        elif kl in ("read_only", "readonly"):
            canonical["read_only"] = bool(value)
        elif kl in ("requires_confirmation", "requires_confirm", "human_confirm"):
            canonical["requires_confirmation"] = bool(value)
        elif kl in ("max_length", "max_size"):
            canonical["max_length"] = int(value)
        elif kl in ("allowed_tools", "deny_tools", "blocked_tools"):
            canonical[key] = value
        elif kl in ("rule", "type", "action", "mode", "note", "description"):
            canonical[key] = value
        else:
            unknown[key] = value
    if unknown:
        canonical["raw"] = unknown
    return [canonical] if canonical else []


def extract_server_rules(server_entry: Dict[str, Any]) -> List[dict]:
    """从一条 server 配置里提取 server 级规则（security/rules/permissions 块）。"""
    out: List[dict] = []
    for key in ("security", "rules", "permissions", "security_rules", "securityRules"):
        value = server_entry.get(key)
        if value is None:
            continue
        if isinstance(value, dict):
            out.extend(normalize_rule_block(value))
        elif isinstance(value, list):
            for b in value:
                if isinstance(b, dict):
                    out.extend(normalize_rule_block(b))
    return out


def _find_rule_blocks(rules: Any, server_name: str, tool_name: str) -> List[dict]:
    """支持多种 existing_rules 形态，统一返回该工具命中的规则块列表。"""
    if isinstance(rules, list):
        blocks: List[dict] = []
        for item in rules:
            if not isinstance(item, dict):
                continue
            item_tool = item.get("tool") or item.get("name")
            item_server = item.get("server")
            if item_tool == tool_name and (item_server in (None, server_name)):
                if isinstance(item.get("rules"), list):
                    blocks.extend(item["rules"])
                else:
                    blocks.append(item)
        return blocks

    if isinstance(rules, dict):
        # 1) 平铺键 "server::tool" / "tool"
        direct = rules.get(f"{server_name}::{tool_name}")
        if direct is not None:
            return _as_list(direct)
        direct = rules.get(tool_name)
        if direct is not None:
            return _as_list(direct)

        server_block = rules.get(server_name)
        if not isinstance(server_block, dict):
            return []
        # 2) server -> tools -> tool 嵌套
        tool_map = server_block.get("tools") or server_block.get("by_tool")
        if isinstance(tool_map, dict):
            blocks = []
            base = {k: v for k, v in server_block.items() if _is_rule_field(k)}
            if base:
                blocks.append(base)
            if tool_name in tool_map:
                blocks.extend(_as_list(tool_map[tool_name]))
            return blocks
        # 3) server -> tool 直接映射（server_block 的键就是工具名）
        if tool_name in server_block:
            return _as_list(server_block[tool_name])
        # 4) server 级默认规则
        base = {k: v for k, v in server_block.items() if _is_rule_field(k)}
        return [base] if base else []

    return []


def lookup_tool_rules(existing_rules: Any, server_name: str, tool_name: str) -> List[dict]:
    """查某工具命中的规则并标准化；无规则返回 []。"""
    blocks = _find_rule_blocks(existing_rules, server_name, tool_name)
    out: List[dict] = []
    for b in blocks:
        out.extend(normalize_rule_block(b))
    return out
