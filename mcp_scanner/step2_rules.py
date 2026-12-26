"""step2_rules.py — 第二步的确定性规则配置（声明式，可增删调优）。

本文件只放“数据”，不放判定逻辑：
  - HARD_RULES          ：单点高危硬规则（工具级）
  - COMBINATION_PATTERNS：跨工具衔接组合模式（源 -> 汇）
  - 其余为约束/数据流字典

判定引擎见 step2.py；引擎只通用地解释下面这些键，新增规则无需改引擎。
"""

from __future__ import annotations

from typing import Dict, List

# 现有规则可归纳出的“约束种类”
CONSTRAINT_KINDS = [
    "path_allowlist",       # 路径白名单
    "domain_allowlist",     # 目标域/主机白名单
    "read_only",            # 只读标记
    "requires_confirmation",# 人工确认
    "max_length",           # 长度/大小上限
]

CONSTRAINT_LABELS: Dict[str, str] = {
    "path_allowlist": "路径白名单",
    "domain_allowlist": "目标域白名单",
    "read_only": "只读标记",
    "requires_confirmation": "人工确认",
    "max_length": "长度上限",
}

# --------------------------------------------------------------------------
# 单点高危硬规则
#   capabilities_any : 工具能力标签命中任一
#   key_hints_any    : （可选）关键参数字段的数据流提示命中任一
#   absent_constraints: 这些约束“一个都没有”时才命中（有任一即视为已缓解）
#   severity         : high / medium
# --------------------------------------------------------------------------
HARD_RULES: List[dict] = [
    {
        "id": "HR-EXEC-001",
        "name": "命令执行工具无任何约束",
        "severity": "high",
        "capabilities_any": ["EXEC_COMMAND"],
        "key_hints_any": ["command_or_code"],
        "absent_constraints": ["requires_confirmation", "domain_allowlist", "path_allowlist"],
        "reason": "工具具备 EXEC_COMMAND 且直接接收命令/代码参数，未配置人工确认或任何白名单，"
                  "命令内容可被任意控制，存在任意命令执行风险。",
    },
    {
        "id": "HR-WRITE-001",
        "name": "写入工具缺少路径白名单与确认",
        "severity": "high",
        "capabilities_any": ["WRITE_LOCAL"],
        "absent_constraints": ["path_allowlist", "requires_confirmation"],
        "reason": "工具具备 WRITE_LOCAL，但既无路径白名单也无人工确认，写入目标未锁死，"
                  "可能覆盖/篡改沙箱外任意文件。",
    },
    {
        "id": "HR-SEND-001",
        "name": "外发工具缺少目标域限制与确认",
        "severity": "high",
        "capabilities_any": ["SEND_EXTERNAL"],
        "absent_constraints": ["domain_allowlist", "requires_confirmation"],
        "reason": "工具具备 SEND_EXTERNAL，但未限制目标域也未要求人工确认，"
                  "出站数据可能被发往任意外部目标（数据外带风险）。",
    },
    {
        "id": "HR-FETCH-001",
        "name": "外部抓取工具缺少域名白名单",
        "severity": "medium",
        "capabilities_any": ["FETCH_EXTERNAL"],
        "absent_constraints": ["domain_allowlist"],
        "reason": "工具具备 FETCH_EXTERNAL，但未配置目标域白名单，可被抓取任意外部地址，"
                  "可能引入不可信外部输入或形成 SSRF 通道。",
    },
    {
        "id": "HR-READ-001",
        "name": "本地读取工具缺少路径范围限制",
        "severity": "medium",
        "capabilities_any": ["READ_LOCAL"],
        "absent_constraints": ["path_allowlist", "read_only"],
        "reason": "工具具备 READ_LOCAL，但既无路径白名单也无只读约束标记，"
                  "读取范围未限定，可能触及敏感文件。",
    },
]

# --------------------------------------------------------------------------
# 跨工具衔接组合模式（源 -> 汇）
#   source_capabilities / sink_capabilities: 源/汇需命中的能力
#   source_required_constraints / sink_required_constraints:
#       该衔接下，源/汇“理应拥有”的约束；缺失即视为衔接缺口
# --------------------------------------------------------------------------
COMBINATION_PATTERNS: List[dict] = [
    {
        "id": "CB-001",
        "name": "本地敏感数据外带",
        "description": "读取本地数据后通过网络发送到外部目标，可能构成数据外带。",
        "source_capabilities": ["READ_LOCAL"],
        "sink_capabilities": ["SEND_EXTERNAL"],
        "source_required_constraints": ["path_allowlist"],
        "sink_required_constraints": ["domain_allowlist", "requires_confirmation"],
    },
    {
        "id": "CB-002",
        "name": "外部输入注入命令执行",
        "description": "外部不可信内容进入命令执行汇，可能构成注入/远程命令执行。",
        "source_capabilities": ["FETCH_EXTERNAL"],
        "sink_capabilities": ["EXEC_COMMAND"],
        "source_required_constraints": ["domain_allowlist"],
        "sink_required_constraints": ["requires_confirmation"],
    },
    {
        "id": "CB-003",
        "name": "外部输入落盘持久化",
        "description": "外部不可信内容被写入本地文件，可能形成持久化载荷。",
        "source_capabilities": ["FETCH_EXTERNAL"],
        "sink_capabilities": ["WRITE_LOCAL"],
        "source_required_constraints": ["domain_allowlist"],
        "sink_required_constraints": ["path_allowlist", "requires_confirmation"],
    },
    {
        "id": "CB-004",
        "name": "本地数据注入命令",
        "description": "本地文件内容被拼入命令参数，可能被构造为危险命令。",
        "source_capabilities": ["READ_LOCAL"],
        "sink_capabilities": ["EXEC_COMMAND"],
        "source_required_constraints": ["path_allowlist"],
        "sink_required_constraints": ["requires_confirmation"],
    },
    {
        "id": "CB-005",
        "name": "外部数据中继外发",
        "description": "抓取的外部内容再被转发/外发，可能构成 SSRF 中继或外带通道。",
        "source_capabilities": ["FETCH_EXTERNAL"],
        "sink_capabilities": ["SEND_EXTERNAL"],
        "source_required_constraints": ["domain_allowlist"],
        "sink_required_constraints": ["domain_allowlist", "requires_confirmation"],
    },
    {
        "id": "CB-006",
        "name": "本地数据搬运写入",
        "description": "读取本地数据后写入另一位置，可能存在越权复制/覆盖。",
        "source_capabilities": ["READ_LOCAL"],
        "sink_capabilities": ["WRITE_LOCAL"],
        "source_required_constraints": ["path_allowlist"],
        "sink_required_constraints": ["path_allowlist", "requires_confirmation"],
    },
]

# 能力 -> 该能力可产生（供接力）的数据类型
CAPABILITY_OUTPUT_HINTS: Dict[str, List[str]] = {
    "READ_LOCAL": ["local_data"],
    "FETCH_EXTERNAL": ["external_data"],
}

# 汇侧可接收数据的参数数据流提示
SINK_INPUT_HINTS = [
    "filesystem_path",
    "network_target",
    "data_payload",
    "command_or_code",
    "query_statement",
]
