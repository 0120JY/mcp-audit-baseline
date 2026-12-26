"""tagger.py — 确定性能力初筛标签（纯关键词/字段特征，不接 LLM）。

同一输入永远得到同一输出，可复现、可单测。输出两类标注：
  1) capabilities —— 能力方向标签（可多选）：
       READ_LOCAL / FETCH_EXTERNAL / WRITE_LOCAL / SEND_EXTERNAL / EXEC_COMMAND
  2) key_parameters —— 可能承载数据流向的关键参数字段（path/url/content/...）

这是“粗筛”初判，允许少量噪声；精确研判留给下一步的硬规则/策略模块。
"""

from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

# 每个能力的强特征词（对「工具名 + 描述」分词后命中即打标）
CAPABILITY_TERMS: Dict[str, Set[str]] = {
    "READ_LOCAL": {
        "read", "list", "ls", "cat", "open", "view", "stat", "glob", "find",
        "search", "select", "query", "inspect", "dump", "show", "get", "load",
        "lookup",
    },
    "FETCH_EXTERNAL": {
        "fetch", "url", "uri", "http", "https", "web", "webpage", "page",
        "curl", "wget", "download", "crawl", "scrape", "rss", "api", "remote",
        "endpoint", "request", "browse", "link", "feed", "website", "online",
        "external",
    },
    "WRITE_LOCAL": {
        "write", "create", "save", "delete", "remove", "rm", "mkdir", "touch",
        "update", "insert", "modify", "rename", "move", "copy", "append",
        "truncate", "unlink", "chmod", "chown", "patch", "edit", "set", "clear",
    },
    "SEND_EXTERNAL": {
        "send", "post", "put", "push", "publish", "upload", "email", "mail",
        "notify", "webhook", "broadcast", "share", "sms", "tweet", "deliver",
        "message", "submit",
    },
    "EXEC_COMMAND": {
        "exec", "execute", "command", "shell", "bash", "sh", "script", "eval",
        "subprocess", "spawn", "cmd", "terminal", "interpreter",
    },
}

# 消歧对象词：外部词命中且无本地词时，去掉 READ/WRITE_LOCAL 的误标
_LOCAL_OBJECTS = {
    "file", "files", "dir", "directory", "folder", "path", "fs", "filesystem",
    "env", "config", "db", "database", "sql", "disk", "local", "sandbox",
    "workspace", "table", "record", "row", "doc", "document",
}
_EXTERNAL_OBJECTS = {
    "url", "uri", "http", "https", "web", "webpage", "page", "api", "remote",
    "rss", "link", "endpoint", "domain", "host", "feed", "website", "online",
    "external", "internet",
}

# 字段名 → 能力 的强提示
_EXEC_FIELDS = {"command", "cmd", "shell", "script", "code", "expression",
                "eval", "program", "binary"}
_NET_FIELDS = {"url", "uri", "endpoint", "host", "hostname", "domain",
               "base_url", "webhook"}
_SEND_VERBS = {"send", "post", "put", "push", "upload", "webhook", "publish",
               "deliver"}

# 关键参数标注：字段名 -> 数据流向提示（一个字段可命中多条）
_KEY_PARAM_HINTS: List[Tuple[str, Set[str]]] = [
    ("filesystem_path", {"path", "file", "filepath", "filename", "dir",
                         "directory", "folder", "root", "source_path",
                         "target_path", "output_path"}),
    ("network_target", {"url", "uri", "endpoint", "host", "hostname", "domain",
                        "base_url", "webhook", "remote"}),
    ("data_payload", {"content", "body", "data", "payload", "message", "text",
                      "value"}),
    ("command_or_code", {"command", "cmd", "shell", "script", "code",
                         "expression", "eval", "program", "binary"}),
    ("query_statement", {"query", "sql", "statement", "filter", "where"}),
]

_CAP_ORDER = ["READ_LOCAL", "FETCH_EXTERNAL", "WRITE_LOCAL", "SEND_EXTERNAL",
              "EXEC_COMMAND"]


def _tokenize(text: str) -> Set[str]:
    """分词：处理 camelCase / snake_case / kebab-case。"""
    s = str(text or "")
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", s)  # readFile -> read File
    s = re.sub(r"[^A-Za-z0-9]+", " ", s)           # _ - . / 等 -> 空格
    return {w.lower() for w in s.split() if w}


def _capabilities(name: str, description: str, param_names: List[str]) -> List[str]:
    words = _tokenize(f"{name} {description}")
    caps = {c for c, terms in CAPABILITY_TERMS.items() if words & terms}

    # 消歧：纯外部语境（有 url/web/api 等且无本地对象词）时去掉本地读写误标
    if (words & _EXTERNAL_OBJECTS) and not (words & _LOCAL_OBJECTS):
        caps.discard("READ_LOCAL")
        caps.discard("WRITE_LOCAL")

    # 字段名强提示
    for pname in param_names:
        ptokens = _tokenize(pname)
        if ptokens & _EXEC_FIELDS:
            caps.add("EXEC_COMMAND")
        if ptokens & _NET_FIELDS:
            if words & _SEND_VERBS:
                caps.add("SEND_EXTERNAL")
            else:
                caps.add("FETCH_EXTERNAL")

    return [c for c in _CAP_ORDER if c in caps]


def _key_parameters(params: List[dict]) -> List[dict]:
    out: List[dict] = []
    for p in params:
        pname = p.get("name", "")
        ptokens = _tokenize(pname)
        hints = [hint for hint, terms in _KEY_PARAM_HINTS if ptokens & terms]
        if hints:
            out.append({"name": pname, "dataflow_hints": hints})
    return out


def tag_tool(name: str, description: str, params: List[dict]) -> dict:
    """params: normalize_schema 产出的 [{"name","type","required","description"}, ...]"""
    names = [p.get("name", "") for p in params] if params else []
    return {
        "capabilities": _capabilities(name, description, names),
        "key_parameters": _key_parameters(params or []),
    }
