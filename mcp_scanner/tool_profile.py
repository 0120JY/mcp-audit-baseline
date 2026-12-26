"""tool_profile.py — 工具画像的标准化提取（含 extract_from_tools_list 钩子）。

把 tools/list 返回的原始工具对象规范化为统一画像：
  name / description / input_schema(原样保留) /
  params(字段名-类型-必填-描述) / capabilities / key_parameters / existing_rules。
"""

from __future__ import annotations

from typing import Any, Dict, List

from .rules import lookup_tool_rules
from .tagger import tag_tool


def normalize_schema(input_schema: Any) -> Dict[str, Any]:
    """从 inputSchema 规整出 params（字段名/类型/必填/描述）与 required 集合。"""
    if not isinstance(input_schema, dict):
        return {"raw": input_schema, "params": [], "required": []}

    props = input_schema.get("properties") or {}
    required = input_schema.get("required") or []
    if not isinstance(required, list):
        required = [required]
    required = [str(r) for r in required]

    params: List[dict] = []
    if isinstance(props, dict):
        for fname, spec in props.items():
            if isinstance(spec, dict):
                params.append({
                    "name": fname,
                    "type": spec.get("type", "unknown"),
                    "required": fname in required,
                    "description": spec.get("description", ""),
                })
            else:
                params.append({"name": fname, "type": "unknown",
                               "required": fname in required, "description": ""})
    return {"raw": input_schema, "params": params, "required": required}


def extract_tool_profile(server_name: str, tool: Any,
                         existing_rules: Any = None) -> dict:
    """把单个工具对象提取为画像 dict。tool 必须是 tools/list 里的工具 dict。"""
    if not isinstance(tool, dict):
        raise ValueError("tool must be a dict from tools/list")

    name = tool.get("name") or "<unnamed>"
    description = tool.get("description") or ""
    schema = normalize_schema(tool.get("inputSchema") or tool.get("input_schema") or {})
    tags = tag_tool(name, description, schema["params"])
    rules = lookup_tool_rules(existing_rules, server_name, name)

    return {
        "name": name,
        "description": description,
        "input_schema": schema["raw"],
        "params": schema["params"],
        "capabilities": tags["capabilities"],
        "key_parameters": tags["key_parameters"],
        "existing_rules": rules,
        "has_explicit_rules": bool(rules),
        "rules_note": "无显式规则" if not rules else f"{len(rules)} 条显式规则",
    }


def _unwrap_tools(payload: Any) -> List[dict]:
    """兼容 tools/list 响应的多种形态：
      list[dict] / {"tools": [...]} / {"result": {"tools": [...]}}
    """
    if isinstance(payload, list):
        return [t for t in payload if isinstance(t, dict)]
    if isinstance(payload, dict):
        for key in ("tools", "result"):
            v = payload.get(key)
            if isinstance(v, list):
                return [t for t in v if isinstance(t, dict)]
            if isinstance(v, dict) and isinstance(v.get("tools"), list):
                return [t for t in v["tools"] if isinstance(t, dict)]
    return []


def extract_from_tools_list(server_name: str, tools_payload: Any,
                            existing_rules: Any = None) -> dict:
    """扫描钩子②：从 tools/list JSON-RPC 响应中提取某 server 的工具画像。

    tools_payload 可传 list[dict]（result.tools 数组），或 {"tools": [...]} /
    {"result": {"tools": [...]}}。返回该 server 的画像 dict（含 tools 列表）。
    """
    tools = _unwrap_tools(tools_payload)
    profiles = [extract_tool_profile(server_name, t, existing_rules) for t in tools]
    return {
        "name": server_name,
        "tool_count": len(profiles),
        "tools": profiles,
    }
