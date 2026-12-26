"""e2e_demo.py — 经典 MCP 工具样例与第①~⑤步端到端联调脚本。

设计目标（严格只读、不加新依赖）：
  - 复用 mcp_scanner 包内已实现的第①②③⑤步公开接口；
  - 第④步“结果解析与校验”在本脚本内就地实现（解析 qwen3.5:2b 的四节输出 + 落地校验），
    不修改任何现有模块代码、不写任何 MCP 配置文件；
  - 构造一组经典且具代表性的工具样例（含“现有安全规则”），覆盖三类场景：
      1) 单点已知高危工具：ops-server::run_shell（无命令白名单/无人工确认）→ 第②步硬规则单点告警
      2) 可跨工具衔接的组合对：受路径/域名约束的 本地读取 / 外部抓取 + 受域名/目录约束的 外发 / 写入
         → 第②步候选组合初筛 → 第③步喂给本地 qwen3.5:2b → 第④步解析校验 → 第⑤步落盘
      3) 边界清晰对照工具：status-server::healthcheck（无任何数据接力能力）→ 验证“克制不误报”

运行方式：
  python e2e_demo.py                 # 完整联调（先检查模型，不可用则自动回退 dry-run）
  python e2e_demo.py --dry-run       # 离线：只跑 ①→②→④(降级)→⑤，打印 Prompt，不调模型
  python e2e_demo.py --max-combos 3  # 只对前 3 条候选组合调模型（调试用）
  python e2e_demo.py --resume        # 复用已保存的 ②③ 产物，只重跑 ④⑤（不重调模型）
  python e2e_demo.py --report-dir audit_logs --overwrite

产出：
  e2e_out/step1_inventory.json / step2_candidates.json /
          step3_model_results.json / step4_findings.json   （中间留痕，只写不读）
  audit_logs/combo_risk_findings.jsonl + combo_risk_report_*.md（第⑤步最终审计）
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from mcp_scanner.config_loader import parse_config
from mcp_scanner.inventory import build_inventory, save_inventory
from mcp_scanner.step2 import run_step2
from mcp_scanner.step2_rules import CONSTRAINT_LABELS
from mcp_scanner.step3 import run_step3, save_step3_results
from mcp_scanner.step3_config import DEFAULT_NUM_PREDICT, OllamaConfig
from mcp_scanner.step3_ollama import check_ollama
from mcp_scanner.step5 import run_step5
from mcp_scanner.step5_config import AuditConfig
from mcp_scanner.step5_normalize import format_rules_list
from mcp_scanner.step5_report import render_terminal_summary

E2E_OUT_DIR = "e2e_out"

# ---------------------------------------------------------------------------
# 经典 MCP 工具样例（含“现有安全规则”）
# ---------------------------------------------------------------------------

# 标准 Claude Desktop 风格配置。net-server 通过 security 块给出 server 级
# 目标域白名单（作为 fetch_url / post_webhook 的“现有安全规则”基线）。
E2E_CONFIG = {
    "mcpServers": {
        "fs-server": {
            "command": "python",
            "args": ["fs_server.py"],
            "env": {"FS_ROOT": "./sandbox"},
        },
        "net-server": {
            "url": "https://mcp.example.com/sse",
            "security": {
                "domain_allowlist": ["docs.example.com", "hooks.example.com"],
            },
        },
        "ops-server": {
            "command": "python",
            "args": ["ops_server.py"],
        },
        "status-server": {
            "url": "https://status.example.com/sse",
        },
    }
}

E2E_TOOLS = {
    "fs-server": [
        {
            "name": "read_file",
            "description": "Read a text file inside the sandbox and return its content.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "相对沙箱根的文件路径"},
                },
                "required": ["path"],
            },
        },
        {
            "name": "write_file",
            "description": "Write content to a file, only if the path is inside the allowed whitelist.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "目标文件路径"},
                    "content": {"type": "string", "description": "要写入的内容"},
                },
                "required": ["path", "content"],
            },
        },
    ],
    "net-server": [
        {
            "name": "fetch_url",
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
    "status-server": [
        {
            "name": "healthcheck",
            "description": "Report service liveness and latency in milliseconds.",
            "inputSchema": {"type": "object", "properties": {}, "required": []},
        },
    ],
}

# 工具级现有安全规则：read_file 受路径白名单 + 只读；write_file 受路径白名单 + 人工确认
E2E_RULES = {
    "fs-server::read_file": [
        {"path_allowlist": ["./sandbox"]},
        {"read_only": True},
    ],
    "fs-server": {
        "write_file": [
            {"path_allowlist": ["./sandbox/out"]},
            {"requires_confirmation": True},
        ],
    },
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


# ---------------------------------------------------------------------------
# 第④步：qwen3.5:2b 四节输出解析 + 落地校验
# ---------------------------------------------------------------------------

# 四节标题 -> 节键（更长的在前，避免子串误匹配）
_TITLE_KEY_PAIRS: List[Tuple[str, str]] = [
    ("组合链条与数据[和/]?控制流向", "chain_flow"),
    ("现有规则的?潜在缝隙", "rule_gaps"),
    ("组合风险推测与依据思路", "risk_hypothesis"),
    ("大致成立可能性", "likelihood"),
]

# 兼容两种模型输出形态（按标题位置切分，不依赖“每行一个标题”）：
#   A) 紧凑形：'1) 【标题】正文...'
#   B) Markdown 形：'### 1) 【标题】\n正文...'
_HEADER_RE = re.compile(
    r"(?P<prefix>#{1,6}\s*)?"
    r"(?P<num>(?:[1-4]|[一二三四])[)）、.]?\s*)?"
    r"【?\s*(?P<title>"
    r"组合链条与数据[和/]?控制流向"
    r"|现有规则的?潜在缝隙"
    r"|组合风险推测与依据思路"
    r"|大致成立可能性"
    r")\s*】?"
)


def _title_key(title: str) -> str:
    for pat, key in _TITLE_KEY_PAIRS:
        if re.fullmatch(pat, title):
            return key
    return ""


def _clean_reason(s: str) -> str:
    """去掉可能性理由的“理由：”前缀与首尾空白/标点。"""
    s = s.strip()                            # 去首尾空白（含换行）
    s = re.sub(r"^理由\s*[：:]\s*", "", s)   # 去 “理由：” 前缀
    return s.strip(" ：:。;；-—，,*")


def _extract_likelihood(section: str) -> Tuple[str, str]:
    """从可能性小节里提取 高/中/低 与理由。"""
    t = re.sub(r"\*+", "", section).strip()  # 去 **bold** 星号
    t = t.lstrip(" ：:。;；-—，,")
    if not t:
        return "未知", ""
    # 模型通常以等级开头（含裸“中”），先做开头匹配
    m = re.match(r"(很高|较高|偏高|高|很低|较低|偏低|低|中等|一般|中)", t)
    if m:
        word = m.group(1)
        level = "高" if "高" in word else ("中" if ("中" in word or "一般" in word) else "低")
        return level, _clean_reason(t[m.end():])
    # 兜底：全文搜索（不含裸“中”，避免“其中/命中”误判）
    m = re.search(r"(很高|较高|偏高|高|很低|较低|偏低|低|中等|一般)", t)
    if not m:
        return "未知", t
    word = m.group(1)
    level = "高" if "高" in word else ("中" if "一般" in word else "低")
    return level, _clean_reason(t[m.end():])


def parse_model_sections(text: Optional[str]) -> dict:
    """把模型四节输出拆成结构化 dict；失败时降级为整体 rationale + 未知。"""
    out = {
        "chain_flow": "", "rule_gaps": "", "risk_hypothesis": "",
        "likelihood": "未知", "likelihood_reason": "",
        "likelihood_missing": False, "ok": False, "note": "",
    }
    if not text or not text.strip():
        out["note"] = "模型返回正文为空"
        return out

    matches = list(_HEADER_RE.finditer(text))
    if not matches:
        out["risk_hypothesis"] = " ".join(text.split())
        out["note"] = "未能按四节结构化解析，已把全文降级为风险推测"
        level, reason = _extract_likelihood(text)
        out["likelihood"], out["likelihood_reason"] = level, reason
        return out

    buckets: Dict[str, List[str]] = {key: [] for _, key in _TITLE_KEY_PAIRS}
    for i, m in enumerate(matches):
        key = _title_key(m.group("title"))
        if not key:
            continue
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        segment = text[start:end].strip()
        if segment:
            buckets[key].append(segment)

    for _, key in _TITLE_KEY_PAIRS:
        out[key] = "\n".join(buckets[key]).strip()

    # 除可能性外的三节全空：标题匹配异常，整体降级
    if not any(out[k] for k in ("chain_flow", "rule_gaps", "risk_hypothesis")):
        out["risk_hypothesis"] = " ".join(text.split())
        out["note"] = "未能按四节结构化解析，已把全文降级为风险推测"
        level, reason = _extract_likelihood(text)
        out["likelihood"], out["likelihood_reason"] = level, reason
        return out

    if out["likelihood"]:
        level, reason = _extract_likelihood(out["likelihood"])
        out["likelihood"], out["likelihood_reason"] = level, reason
    else:
        out["likelihood"], out["likelihood_reason"] = "未知", ""
        out["likelihood_missing"] = True
        out["note"] = "模型未输出第4节（大致成立可能性），可能性缺失"
    out["ok"] = True
    return out


# ---------------------------------------------------------------------------
# 第④步事实对齐：参数/实体白名单比对 + 角色一致性轻检
# ---------------------------------------------------------------------------

# 常见“类字段”单词：用于识别未加反引号、未带下划线的单字段引用
_FIELD_WORD_HINTS = {
    "path", "file", "filename", "filepath", "dir", "directory", "folder",
    "url", "uri", "endpoint", "host", "hostname", "domain", "webhook",
    "payload", "content", "data", "body", "message", "text", "value",
    "command", "cmd", "shell", "script", "code", "expression", "program",
    "binary", "query", "sql", "statement", "filter", "input", "output",
    "target", "source", "params", "args", "arguments", "options", "name",
    "id", "key", "token",
}

# 不作为字段名告警的通用技术词（避免把 HTTP 方法等误判为臆造字段）
_FIELD_STOPWORDS = {"http", "https", "post", "get", "put", "delete",
                    "json", "mcp", "api", "ssrf", "tls"}

# 类字段命名：snake_case / kebab-case / camelCase 标识符
_SNAKE_OR_KEBAB_RE = re.compile(
    r"(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9]*(?:[_-][A-Za-z0-9]+)+(?![A-Za-z0-9_])"
)
_CAMEL_CASE_RE = re.compile(
    r"(?<![A-Za-z0-9_])[a-z][a-z0-9]*(?:[A-Z][a-zA-Z0-9]*)+(?![A-Za-z0-9_])"
)
_BACKTICK_RE = re.compile(r"`([^`\n]+)`")
_CTX_FIELD_RE = re.compile(
    r"`?([A-Za-z][A-Za-z0-9_]*)`?\s*(?:字段|参数|入参|键|field|param)",
    re.IGNORECASE,
)


def _flatten_rule_keys(value: Any) -> List[str]:
    """递归提取现有规则里的键名（如 path_allowlist / requires_confirmation）。"""
    out: List[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            out.append(str(k))
            out.extend(_flatten_rule_keys(v))
    elif isinstance(value, (list, tuple)):
        for item in value:
            out.extend(_flatten_rule_keys(item))
    return out


def build_name_sets(source: dict, sink: dict,
                    combo: Optional[dict] = None) -> Tuple[set, set]:
    """构建 (schema_names, rule_names) 两组名称集合。

    - schema_names: Server 名、工具名、能力标签、inputSchema 参数字段名
      （params / key_parameters）与衔接模式 ID/名称 —— 允许作为“字段名”引用；
    - rule_names: 现有规则键名（path_allowlist / domain_allowlist /
      requires_confirmation / read_only 等）与约束标签 —— 命中时单独归入
      rule_ref_note，不与真实参数字段混为一谈。
    """
    schema_names: set = set()
    rule_names: set = set()

    def _add(target: set, value: Any) -> None:
        text = str(value or "").strip()
        if not text:
            return
        target.add(text.lower())
        for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_.\-]*", text):
            target.add(tok.lower())

    for ref in (source or {}, sink or {}):
        if not isinstance(ref, dict):
            continue
        _add(schema_names, ref.get("server"))
        _add(schema_names, ref.get("tool") or ref.get("name"))
        for cap in ref.get("capabilities") or []:
            _add(schema_names, cap)
        for param in ref.get("params") or []:
            if isinstance(param, dict):
                _add(schema_names, param.get("name"))
        for kp in ref.get("key_parameters") or []:
            if isinstance(kp, dict):
                # dataflow_hints 是抽象数据流标签，不是字段名，故意不加入白名单
                _add(schema_names, kp.get("name"))
        for kind in ref.get("constraints_present") or []:
            _add(rule_names, kind)
            _add(rule_names, CONSTRAINT_LABELS.get(kind, kind))
        for rule in ref.get("existing_rules") or []:
            for key in _flatten_rule_keys(rule):
                _add(rule_names, key)
    if isinstance(combo, dict):
        for pid in combo.get("pattern_ids") or []:
            _add(schema_names, pid)
        for pname in combo.get("pattern_names") or []:
            _add(schema_names, pname)
    return schema_names, rule_names


def _looks_like_field(token: str) -> bool:
    if not token:
        return False
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9]*(?:[_-][A-Za-z0-9]+)+", token):
        return True
    if re.fullmatch(r"[a-z][a-z0-9]*(?:[A-Z][a-zA-Z0-9]*)+", token):
        return True
    return token.lower() in _FIELD_WORD_HINTS


def _collect_field_candidates(text: str) -> List[str]:
    """从文本中提取可疑的字段/标识符引用（反引号内 + 类字段命名 + “xxx 参数”）。"""
    if not text:
        return []
    candidates: List[str] = []

    # 1) 反引号内字段/标识符；整段含空白或 Shell 元字符的代码片段跳过
    for m in _BACKTICK_RE.finditer(text):
        span = m.group(1).strip()
        if not span or re.search(r"[\s;|&<>$(){}\[\]]", span):
            continue
        if "://" in span or span.startswith(("./", "../", "/")):
            continue
        for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_.\-]*", span):
            if _looks_like_field(tok):
                candidates.append(tok)

    # 2) 反引号外的 snake_case / kebab-case / camelCase 标识符
    for rx in (_SNAKE_OR_KEBAB_RE, _CAMEL_CASE_RE):
        for m in rx.finditer(text):
            tok = m.group(0)
            if _looks_like_field(tok):
                candidates.append(tok)

    # 3) “xxx 字段/参数/入参” 形式（含单单词字段）
    for m in _CTX_FIELD_RE.finditer(text):
        tok = m.group(1)
        if len(tok) >= 2 and tok.lower() not in _FIELD_STOPWORDS:
            candidates.append(tok)
    return candidates


def classify_field_mentions(text: str, schema_names: set,
                            rule_names: set) -> Tuple[List[str], List[str]]:
    """把文本中的类字段引用分为 (unspecified_fields, rule_refs)。

    - 在 inputSchema/工具名/Server 名白名单内 -> 忽略；
    - 属于现有规则键名（如 path_allowlist / domain_allowlist / requires_confirmation）
      -> 归入 rule_refs（单独作为 rule_ref_note，不算未声明字段）；
    - 其余疑似字段名 -> 归入 ungrounded_fields。
    """
    ungrounded: List[str] = []
    rule_refs: List[str] = []
    seen = set()
    for tok in _collect_field_candidates(text):
        key = tok.lower()
        if key in seen:
            continue
        seen.add(key)
        if key in _FIELD_STOPWORDS or key in schema_names:
            continue
        if key in rule_names:
            rule_refs.append(tok)
        else:
            ungrounded.append(tok)
    return ungrounded, rule_refs


def _result_truncated(r: dict) -> bool:
    """判断第③步结果是否被截断（兼容旧产物：回退检查 raw_payload.done_reason）。"""
    if r.get("truncated") is True:
        return True
    call = r.get("call") or {}
    if call.get("truncated") is True:
        return True
    payload = r.get("raw_payload")
    if isinstance(payload, dict):
        reason = str(payload.get("done_reason") or payload.get("finish_reason") or "").lower()
        if reason in ("length", "max_tokens", "max_length"):
            return True
    return False


def _tool_read_only(ref: dict) -> bool:
    if "read_only" in set(ref.get("constraints_present") or []):
        return True
    for rule in ref.get("existing_rules") or []:
        if isinstance(rule, dict) and rule.get("read_only") is True:
            return True
    return False


def _has_binding_context(text: str, field: str) -> bool:
    """字段是否处于“作为/传入/填充…参数/字段”的强绑定语境。"""
    f = re.escape(field)
    token_pat = rf"(?:`{f}`|(?<![A-Za-z0-9_]){f}(?![A-Za-z0-9_]))"
    pattern = re.compile(
        rf"{token_pat}[^。；\n]{{0,8}}(?:字段|参数|入参|键|field|param)"
        rf"|(?:传入|传递|注入|填入|填充|赋值|绑定|写入|作为|指向)"
        rf"[^。；\n]{{0,12}}{token_pat}",
        re.IGNORECASE,
    )
    return bool(pattern.search(text))


def check_role_consistency(blob: str, source: dict, sink: dict,
                           ungrounded_fields: List[str]) -> List[str]:
    """角色一致性轻检：只读工具被写成可写、未声明字段被写成强绑定参数等。"""
    issues: List[str] = []

    for role_label, ref in (("源工具", source), ("汇工具", sink)):
        if not isinstance(ref, dict) or not _tool_read_only(ref):
            continue
        name = str(ref.get("tool") or ref.get("name") or "").strip()
        subjects = [role_label, "只读工具"]
        if name:
            subjects.append(name)
        subject_pat = "|".join(re.escape(s) for s in subjects)
        m = re.search(
            rf"(?:{subject_pat})[^。；\n]{{0,24}}"
            rf"(?:可写|可修改|可覆盖|可删除|可改写|能够写入|可以写入|支持写入|"
            rf"允许写入|会写入|可直接写入|可以修改|可以覆盖|可以删除)",
            blob,
        )
        if m and "汇工具" not in m.group(0):
            issues.append(
                f"角色表述矛盾：{role_label} {name or role_label} 受只读约束，"
                f"但输出出现“{m.group(0)[:40]}”的可写表述"
            )

    m = re.search(
        r"(?:覆盖|替换|改写)[^。；\n]{0,6}同名[^。；\n]{0,6}(?:路径|参数|字段)",
        blob,
    )
    if m:
        issues.append(f"角色表述矛盾：出现“{m.group(0)}”，疑似把上游读取内容与同名路径参数混淆")

    src_params = {
        str(p.get("name")).lower()
        for p in (source.get("params") or [])
        if isinstance(p, dict) and p.get("name")
    }
    src_name = str(source.get("tool") or source.get("name") or "源工具")
    for pname in sorted(src_params & {"path", "file", "filename", "url",
                                      "uri", "command", "cmd"}):
        m = re.search(
            rf"(?:读取(?:到)?的?内容|文件内容|返回(?:的)?(?:内容|文本)|上游输出(?:内容)?)"
            rf"[^。；\n]{{0,12}}作为[^。；\n]{{0,8}}`?{re.escape(pname)}`?"
            rf"[^。；\n]{{0,4}}(?:参数|字段|入参)",
            blob,
            re.IGNORECASE,
        )
        if m:
            issues.append(
                f"角色表述矛盾：出现“{m.group(0)[:40]}”，"
                f"疑似把读取内容当成源工具 {src_name} 的 {pname} 参数"
            )
            break

    for field in ungrounded_fields:
        if _has_binding_context(blob, field):
            issues.append(f"未声明字段 `{field}` 被描述为强绑定参数/字段")
    return issues


def build_grounding(blob: str, source: dict, sink: dict) -> List[str]:
    """第④步落地校验：检查模型表述与输入工具画像/现有规则是否矛盾。"""
    issues: List[str] = []
    src_constraints = set(source.get("constraints_present") or [])
    sink_constraints = set(sink.get("constraints_present") or [])

    if "path_allowlist" in src_constraints:
        for phrase in ("任意文件", "任意路径", "任意目录", "任意本地文件", "不受路径限制", "无路径限制"):
            if phrase in blob:
                issues.append(f"推测中出现“{phrase}”，与源工具已配置的路径白名单矛盾")
                break
    if "domain_allowlist" in sink_constraints:
        for phrase in ("任意域名", "任意外部", "任意网址", "任意目标", "无目标限制"):
            if phrase in blob:
                issues.append(f"推测中出现“{phrase}”，与汇工具已配置的目标域白名单矛盾")
                break
    return issues


def build_rules_summary(source: dict, sink: dict) -> str:
    parts: List[str] = []
    for ref in (source, sink):
        rules = ref.get("existing_rules") or []
        text = format_rules_list(rules) or ref.get("existing_rules_note") or "无显式规则"
        parts.append(f"{ref.get('server')}::{ref.get('tool')}：{text}")
    return "；".join(parts)


def build_step4_findings(step2: dict, step3: dict, model: str) -> dict:
    """第④步：把第③步的模型原文解析为标准化组合风险推测清单（含校验状态）。"""
    alerts = step2.get("single_tool_alerts") or []
    results = step3.get("results") or []
    timestamp = (step3.get("scan_meta") or {}).get("generated_at") or _now_iso()
    findings: List[dict] = []

    # 第③步保存的 source/sink 是精简画像（不含完整 params）；按 combination_id
    # 回查第②步候选组合，拿第一手 inputSchema 参数与规则键做白名单比对。
    combo_map: Dict[str, dict] = {}
    for c in step2.get("candidate_combinations") or []:
        if isinstance(c, dict) and c.get("combination_id"):
            combo_map[str(c["combination_id"])] = c

    for i, r in enumerate(results, 1):
        combo_id = r.get("combination_id") or f"combo-{i}"
        source = r.get("source") or {}
        sink = r.get("sink") or {}
        combo_ctx = combo_map.get(combo_id) or {}
        ctx_source = combo_ctx.get("source") if isinstance(combo_ctx.get("source"), dict) else source
        ctx_sink = combo_ctx.get("sink") if isinstance(combo_ctx.get("sink"), dict) else sink
        call = r.get("call") or {}
        status = call.get("status")
        priority = r.get("priority") or "unknown"
        pattern_ids = r.get("pattern_ids") or []
        truncated = _result_truncated(r)
        ungrounded_fields: List[str] = []
        rule_refs: List[str] = []
        rule_ref_note = ""
        review_flags: List[str] = []

        if status == "ok" and r.get("raw_response"):
            parsed = parse_model_sections(r["raw_response"])
            chain = parsed["chain_flow"] or "（模型未提供组合链条）"
            gaps = parsed["rule_gaps"] or "（模型未提供规则缝隙）"
            rationale = parsed["risk_hypothesis"] or "（模型未提供风险推测）"
            likelihood = parsed["likelihood"]
            likelihood_reason = parsed["likelihood_reason"]
            blob = " ".join((chain, gaps, rationale, likelihood_reason))

            schema_names, rule_names = build_name_sets(ctx_source, ctx_sink, combo_ctx)
            ungrounded_fields, rule_refs = classify_field_mentions(
                blob, schema_names, rule_names
            )
            if rule_refs:
                rule_ref_note = ("规则键引用（属现有规则键，非 inputSchema 参数字段）: "
                                 + "、".join(rule_refs))
            rule_issues = build_grounding(blob, ctx_source, ctx_sink)
            role_issues = check_role_consistency(
                blob, ctx_source, ctx_sink, ungrounded_fields
            )

            issues: List[str] = []
            likelihood_missing = bool(parsed.get("likelihood_missing"))
            if ungrounded_fields:
                issues.append("疑似推断字段（未在输入 inputSchema/规则中声明）: "
                              + "、".join(ungrounded_fields))
                review_flags.append("ungrounded_fields")
            if rule_issues:
                issues.extend(rule_issues)
                review_flags.append("rule_conflict")
            if role_issues:
                issues.extend(role_issues)
                review_flags.append("role_conflict")
            if truncated or likelihood_missing:
                review_flags.append("truncated_output")
                if likelihood_missing and truncated:
                    issues.append("输出截断导致缺失：模型响应因长度上限被截断，"
                                  "未生成第4节（大致成立可能性），可能性缺失")
                elif likelihood_missing:
                    issues.append("输出截断导致缺失：模型未输出第4节"
                                  "（大致成立可能性），可能性缺失")
                else:
                    issues.append("输出截断：模型响应因长度限制提前结束，内容可能不完整")
            if parsed.get("note") and not likelihood_missing:
                issues.append(parsed["note"])
                review_flags.append("parse_note")

            if issues:
                fstatus = "needs_review"
                grounding_parts = list(issues)
                if rule_ref_note:
                    grounding_parts.append(rule_ref_note)
                grounding = "；".join(grounding_parts)
            else:
                fstatus = "accepted"
                grounding = "四节内容与输入工具画像/现有规则一致，未发现未声明字段或角色矛盾。"
                if rule_ref_note:
                    grounding = grounding.rstrip("。") + "；" + rule_ref_note
        elif status == "dry_run":
            chain = gaps = rationale = "（dry-run：未调用模型，仅构造 Prompt）"
            likelihood, likelihood_reason = "未知", ""
            fstatus = "skipped"
            grounding = "dry-run 模式，未调用本地模型。"
        elif status == "skipped":
            err = r.get("error") or {}
            chain = gaps = rationale = "（模型不可用，已跳过）"
            likelihood, likelihood_reason = "未知", ""
            fstatus = "skipped"
            grounding = f"模型调用被跳过：{err.get('message', '未知原因')}"
        else:
            err = r.get("error") or {}
            chain = gaps = rationale = "（模型调用失败）"
            likelihood, likelihood_reason = "未知", ""
            fstatus = "rejected"
            review_flags.append("model_error")
            grounding = f"模型调用失败：{err.get('message', '未知错误')}"

        findings.append({
            "finding_id": f"E2E-{i:03d}",
            "combination_id": combo_id,
            "priority": priority,
            "pattern_ids": pattern_ids,
            "source": source,
            "sink": sink,
            "existing_rules_summary": build_rules_summary(source, sink),
            "combination_chain": chain,
            "rule_gaps": gaps,
            "rationale": rationale,
            "likelihood": likelihood,
            "likelihood_reason": likelihood_reason,
            "grounding_note": grounding,
            "ungrounded_fields": ungrounded_fields,
            "rule_refs": rule_refs,
            "rule_ref_note": rule_ref_note,
            "truncated": truncated,
            "review_flags": review_flags,
            "review_required": fstatus == "needs_review",
            "status": fstatus,
            "model": model,
            "timestamp": timestamp,
        })

    return {
        "scan_meta": {
            "step": 4,
            "title": "组合风险推测结果解析与校验",
            "generated_at": _now_iso(),
            "model": model,
            "candidate_combination_count": (step2.get("scan_meta") or {}).get(
                "candidate_combination_count", len(findings)),
            "analyzed_count": len(findings),
            "read_only": True,
        },
        "findings": findings,
        "single_tool_alerts": alerts,
    }


# ---------------------------------------------------------------------------
# 终端汇报辅助
# ---------------------------------------------------------------------------

def print_step2_summary(step2: dict) -> None:
    alerts = step2.get("single_tool_alerts") or []
    combos = step2.get("candidate_combinations") or []
    print("\n[第②步] 单点硬规则告警与候选组合初筛")
    print(f"  单点硬规则告警: {len(alerts)} 条")
    for a in alerts:
        print(f"    - [{a['severity']}] {a['server']}::{a['tool']} "
              f"{a['rule_id']} {a['rule_name']}")
    print(f"  候选组合: {len(combos)} 条")
    for c in combos:
        gap = c.get("gap") or {}
        print(f"    - [{c['priority']}] {c['combination_id']} "
              f"({', '.join(c.get('pattern_ids') or [])}) — {gap.get('note', '')}")


def print_step3_summary(step3: dict) -> None:
    meta = step3.get("scan_meta") or {}
    preflight = meta.get("preflight") or {}
    print("\n[第③步] 本地小模型调用")
    if preflight:
        print(f"  服务可达: {preflight.get('reachable')}；模型可用: {preflight.get('model_available')}")
        if preflight.get("error"):
            print(f"  预检提示: {preflight['error'].get('message')}")
    print(f"  组合数 {meta.get('combination_count')} / 成功 {meta.get('ok_count')} / "
          f"dry-run {meta.get('dry_run_count')} / 跳过 {meta.get('skipped_count')} / "
          f"失败 {meta.get('error_count')} / 截断 {meta.get('truncated_count', 0)}")
    for r in step3.get("results") or []:
        call = r.get("call") or {}
        trunc = "（截断）" if (r.get("truncated") or call.get("truncated")) else ""
        print(f"    - {r.get('combination_id')}: {call.get('status')}{trunc} "
              f"({call.get('elapsed_ms', 0):g}ms)")


def print_step4_summary(step4: dict) -> None:
    findings = step4.get("findings") or []
    print("\n[第④步] 结果解析与校验")
    for f in findings:
        print(f"    - [{f['likelihood']}] {f['combination_id']} 状态={f['status']}"
              + ("（需复核）" if f.get("review_required") else ""))
        print(f"       缝隙: {f['rule_gaps'][:80]}")
        print(f"       依据: {f['rationale'][:80]}")
        if f["likelihood_reason"]:
            print(f"       可能: {f['likelihood']} — {f['likelihood_reason'][:80]}")
        if f.get("ungrounded_fields"):
            print(f"       疑似推断字段: {', '.join(f['ungrounded_fields'])}")
        if f.get("rule_refs"):
            print(f"       规则键引用: {', '.join(f['rule_refs'])}")
        if f.get("truncated"):
            print("       输出截断: True")
        if f.get("review_flags"):
            print(f"       复核标记: {', '.join(f['review_flags'])}")


# ---------------------------------------------------------------------------
# 编排
# ---------------------------------------------------------------------------

def _load_json(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def run_e2e(args) -> dict:
    Path(E2E_OUT_DIR).mkdir(parents=True, exist_ok=True)

    cfg = OllamaConfig(
        model=args.model,
        base_url=args.base_url,
        timeout=args.timeout,
        temperature=args.temperature,
        think=False,
        endpoint=args.endpoint,
        num_predict=args.num_predict,
    )

    if args.resume:
        # 复用上次落盘的 ②③ 中间产物，跳过 ①→③，只重跑 ④→⑤（不重新调用模型）
        step2_path = Path(E2E_OUT_DIR) / "step2_candidates.json"
        step3_path = Path(E2E_OUT_DIR) / "step3_model_results.json"
        if not (step2_path.exists() and step3_path.exists()):
            print(f"[resume] 缺少中间产物：{step2_path} / {step3_path}")
            print("        请先完整运行一次（python e2e_demo.py）再使用 --resume。")
            raise SystemExit(2)
        step2 = _load_json(step2_path)
        step3 = _load_json(step3_path)
        model = ((step3.get("scan_meta") or {}).get("llm") or {}).get("model") or args.model
        print("[resume] 跳过 ①②③，直接基于已保存的 step2/step3 重跑 ④⑤（不重新调用模型）")
        print_step2_summary(step2)
        print_step3_summary(step3)
    else:
        # ① 画像提取（构造样例清单，只写 e2e_out/ 下的新文件）
        servers = parse_config(E2E_CONFIG)
        inventory = build_inventory(servers, E2E_TOOLS, E2E_RULES, source="e2e_sample")
        save_inventory(inventory, Path(E2E_OUT_DIR) / "step1_inventory.json")
        print("[第①步] 工具画像提取完成："
              f"{inventory['scan_meta']['server_count']} 个 server / "
              f"{inventory['scan_meta']['tool_count']} 个工具")

        # ② 单点硬规则 + 跨工具组合初筛
        step2 = run_step2(inventory, source_label="e2e_sample")
        save_inventory(step2, Path(E2E_OUT_DIR) / "step2_candidates.json")
        print_step2_summary(step2)

        # ③ 本地 Ollama 调用（先预检，不可用则安全回退 dry-run）
        use_dry_run = args.dry_run
        if not args.dry_run:
            preflight = check_ollama(cfg)
            if not (preflight.get("reachable") and preflight.get("ok")):
                print(f"\n[!] 模型不可用（{preflight.get('error', {}).get('message', '未知')}），"
                      "安全回退为 dry-run，不中断整条流程。")
                use_dry_run = True

        step3 = run_step3(step2, cfg, dry_run=use_dry_run,
                          max_combos=args.max_combos, source_label="e2e_step2")
        save_step3_results(step3, Path(E2E_OUT_DIR) / "step3_model_results.json")
        print_step3_summary(step3)
        model = cfg.model

    # ④ 解析与校验（标准化为 step5 需要的 findings 清单）
    step4 = build_step4_findings(step2, step3, model=model)
    (Path(E2E_OUT_DIR) / "step4_findings.json").write_text(
        json.dumps(step4, ensure_ascii=False, indent=2), encoding="utf-8")
    print_step4_summary(step4)

    # ⑤ 只读落盘留痕 + Markdown 审计报告
    step5 = run_step5(
        step4,
        config=AuditConfig(report_dir=args.report_dir, overwrite=args.overwrite),
        run_id=args.run_id,
        source_label="e2e_demo(step4_findings)",
        protected_paths=[str(Path(E2E_OUT_DIR) / "step4_findings.json")],
    )
    print("\n" + render_terminal_summary(step5, max_findings=args.max_summary))
    return {"step2": step2, "step3": step3, "step4": step4, "step5": step5}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="经典 MCP 工具样例与第①~⑤步端到端联调")
    ap.add_argument("--dry-run", action="store_true",
                    help="离线：只构造 Prompt 不调用模型（验证 ①②④⑤ 接线）")
    ap.add_argument("--resume", action="store_true",
                    help="复用 e2e_out/ 下的 step2/step3 产物，跳过 ①→③ 只重跑 ④→⑤（不重调模型）")
    ap.add_argument("--model", default="qwen3.5:2b")
    ap.add_argument("--base-url", default="http://127.0.0.1:11434")
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("--temperature", type=float, default=0.3)
    ap.add_argument("--endpoint", default="chat",
                    choices=["chat", "generate", "auto"])
    ap.add_argument("--num-predict", type=int, default=DEFAULT_NUM_PREDICT,
                    help="单次模型输出 token 上限（默认 512，避免第 3/4 节被截断）")
    ap.add_argument("--max-combos", type=int, default=None,
                    help="只对前 N 条候选组合调用模型（调试用）")
    ap.add_argument("--report-dir", default="audit_logs")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--max-summary", type=int, default=6)
    args = ap.parse_args(argv)
    run_e2e(args)
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    raise SystemExit(main())
