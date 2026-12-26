"""step3_config.py — 第三步配置：Prompt 模板与 Ollama 调用参数（声明式，便于调优）。

本文件只放“配置/模板”，不放调用与拼装逻辑：
  - OllamaConfig          : 模型名、地址、超时、温度、think 等调用参数
  - OUTPUT_DIMENSIONS     : 要求小模型固定输出的四个推测维度
  - SYSTEM_PROMPT_TEMPLATE / USER_PROMPT_TEMPLATE : 提示词模板
  - 长度上限参数           : 控制喂给 2B 小模型的上下文噪音
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

DEFAULT_MODEL = "qwen3.5:2b"
DEFAULT_BASE_URL = "http://localhost:11434"
DEFAULT_TIMEOUT_S = 60.0
DEFAULT_TEMPERATURE = 0.3
DEFAULT_NUM_PREDICT = 512
DEFAULT_NUM_CTX = 4096
DEFAULT_ENDPOINT = "/api/chat"  # 也可为 "/api/generate" 或 "auto"

ENDPOINT_PATH_MAP: Dict[str, str] = {
    "chat": "/api/chat",
    "generate": "/api/generate",
    "/api/chat": "/api/chat",
    "/api/generate": "/api/generate",
    "auto": "auto",
}

PRIORITY_LABELS: Dict[str, str] = {
    "high": "高",
    "medium": "中",
    "low": "低",
}


@dataclass
class OllamaConfig:
    """Ollama 调用与 Prompt 喂料参数。"""

    model: str = DEFAULT_MODEL
    base_url: str = DEFAULT_BASE_URL
    timeout: float = DEFAULT_TIMEOUT_S
    temperature: float = DEFAULT_TEMPERATURE
    # think=False -> 请求体带 "think": false；None -> 不发送该字段；True -> 发送 true
    think: Optional[bool] = False
    endpoint: str = DEFAULT_ENDPOINT
    num_predict: int = DEFAULT_NUM_PREDICT
    num_ctx: Optional[int] = DEFAULT_NUM_CTX
    health_timeout: float = 5.0

    # 喂料裁剪上限（字符数），避免把无关大段文本塞给小模型
    max_description_chars: int = 160
    max_param_desc_chars: int = 60
    max_rules_chars: int = 260
    max_pattern_chars: int = 120
    max_reason_chars: int = 200

    def options(self) -> dict:
        opts: dict = {
            "temperature": self.temperature,
            "num_predict": self.num_predict,
        }
        if self.num_ctx:
            opts["num_ctx"] = self.num_ctx
        return opts

    def resolved_endpoint(self) -> str:
        return ENDPOINT_PATH_MAP.get(self.endpoint, self.endpoint)


# --------------------------------------------------------------------------
# 输出维度（要求小模型严格按这四个小节作答）
# --------------------------------------------------------------------------
OUTPUT_DIMENSIONS: List[dict] = [
    {
        "key": "chain_flow",
        "label": "组合链条与数据/控制流向",
        "guide": "说明源工具读取/返回的内容（返回值）如何作为“上游输出内容/下游入参”流入汇工具；"
                 "path/url/command 等是参数名/参数值，不得把读取结果说成覆盖同名路径参数后拼接执行，除非输入画像明确体现该衔接",
    },
    {
        "key": "rule_gaps",
        "label": "现有规则的潜在缝隙",
        "guide": "只聚焦 MCP 跨工具边界：白名单范围过宽、缺人工确认、缺参数/内容校验、缺链路绑定；"
                 "不要写传输加密、TLS、完整性校验等脱离上下文的通用套话",
    },
    {
        "key": "risk_hypothesis",
        "label": "组合风险推测与依据思路",
        "guide": "可能形成什么风险、成立依赖哪些前提条件；只能引用输入中出现的工具名、Server 名、参数字段名与规则项",
    },
    {
        "key": "likelihood",
        "label": "大致成立可能性",
        "guide": "必须输出本节，不得省略：只给 高 / 中 / 低，并附 1 句简短理由",
    },
]


def build_system_prompt(dimensions: Optional[List[dict]] = None) -> str:
    dims = dimensions or OUTPUT_DIMENSIONS
    dim_lines = "\n".join(
        f"{i}) 【{d['label']}】{d['guide']}。" for i, d in enumerate(dims, 1)
    )
    return SYSTEM_PROMPT_TEMPLATE.format(dim_count=len(dims), dimensions=dim_lines)


SYSTEM_PROMPT_TEMPLATE = """你是 MCP 跨工具组合风险分析助手。你的唯一职责是：仅针对给定的一组【跨工具候选组合】，推测两个工具串联使用时可能产生的组合风险。

必须遵守：
1. 只分析这组工具组合的衔接风险，不要重新评价单个工具本身的好坏，也不要提出修改或新增规则。
2. 只依据给定信息推断；信息不足时明确写“需人工确认”，不要编造不存在的参数、行为或数据。
3. 名称白名单（硬约束）：只能引用用户消息【允许引用的名称白名单】中列出的 Server 名、工具名、参数字段名、规则键名与约束标签。严禁自行发明或补全字段名；输入未给出具体输出/输入字段名时，统一写“上游输出内容”“下游入参”，不得把 local_data、target_url、data_payload、filesystem_path 等抽象数据流标签当作字段名引用。
4. 角色与流向锁定：源工具“读取/返回”的是内容/数据（返回值）；path、url、command 等是下游工具的输入参数（参数名/参数值）。禁止把源工具读取结果描述为“覆盖同名路径参数后拼接执行”，除非输入画像明确体现该参数衔接。
5. “现有规则的潜在缝隙”只写 MCP 跨工具边界问题：白名单范围过宽、缺人工确认、缺参数/内容校验、缺链路绑定；不要输出传输加密、TLS、完整性校验等脱离上下文的套话。
6. 若现有规则已能阻断该组合路径，请如实判断为较低风险，不要为了显得有用而夸大。
7. 使用简体中文，严格按下面 {dim_count} 个小节输出；每节控制在 2~3 句话内（简练、不展开长篇），总长度控制在 300 字以内；必须完整输出全部 {dim_count} 节，尤其不得省略第 4 节【大致成立可能性】：
{dimensions}
"""

USER_PROMPT_TEMPLATE = """候选组合编号: {combination_id}
初筛优先级: {priority}
初筛衔接模式: {patterns}
初筛理由: {reason}

{whitelist_block}

{source_block}

{relay_block}

{sink_block}

{gap_block}

[引用与写法要求]
- 只能引用上方【允许引用的名称白名单】中的名称；输入未给出具体输出/输入字段名时，写“上游输出内容”或“下游入参”，禁止编造或补全字段名（例如 local_data、target_url、data_payload、filesystem_path）。
- 源工具产出的是“内容/返回值”，path/url/command 等是参数；不得把读取结果说成覆盖同名路径参数后拼接执行，除非输入画像明确体现。
- “现有规则的潜在缝隙”只聚焦 MCP 跨工具边界（白名单范围过宽、缺人工确认、缺参数/内容校验、缺链路绑定），不写加密、TLS、完整性校验等套话。
- 四节都要写，每节控制在 2~3 句话内；请优先保证四节齐全（特别是第 4 节“大致成立可能性”），不要写长篇。

请只针对以上这组跨工具组合，按系统要求的小节输出风险推测。不要评价单个工具，不要修改规则。"""


# 传给小模型的每条工具参考里，最多展示的规则/参数条数
MAX_RULE_ITEMS = 4
