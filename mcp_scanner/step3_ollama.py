"""step3_ollama.py — 本地 Ollama HTTP 接口封装（仅标准库 urllib）。

能力：
  - check_ollama  : GET /api/tags 做服务/模型可用性预检（不抛异常）
  - call_model    : 调用 /api/chat 或 /api/generate，返回统一结果 dict
  - think: false  : 默认发送；若服务端返回 400/422 不识别该字段，则自动去掉 think 重试一次
  - 容错          : 连接失败 / 超时 / HTTP 非 200 / JSON 非法 / 结构异常 / 空内容
                    全部转为结构化 error，不向调用方抛异常中断整批扫描
  - 截断检测      : 依据 done_reason=length / eval_count 达到 num_predict / done=false
                    标记 truncated=true，供第四步区分“输出截断导致缺失”与普通解析备注
"""

from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .step3_config import OllamaConfig


class OllamaError(Exception):
    def __init__(self, kind: str, message: str,
                 status: Optional[int] = None, body: str = ""):
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.status = status
        self.body = body

    def to_dict(self) -> dict:
        out = {"type": self.kind, "message": self.message}
        if self.status is not None:
            out["http_status"] = self.status
        if self.body:
            out["body_snippet"] = self.body[:300]
        return out


def _join_url(base_url: str, path: str) -> str:
    return str(base_url or "").rstrip("/") + "/" + path.lstrip("/")


def _extract_error_message(body: str) -> str:
    try:
        data = json.loads(body)
        if isinstance(data, dict):
            for key in ("error", "message", "detail"):
                val = data.get(key)
                if isinstance(val, str) and val:
                    return val
    except Exception:
        pass
    return " ".join(str(body or "").split())[:200]


def _http_error_kind(status: int, body: str) -> str:
    msg = _extract_error_message(body).lower()
    if status == 404 and "model" in msg:
        return "model_not_found"
    return "http_error"


def _request_json(method: str, url: str, timeout: float,
                  payload: Optional[dict] = None) -> Any:
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        detail = _extract_error_message(body) or str(e.reason)
        raise OllamaError(
            _http_error_kind(e.code, body),
            f"HTTP {e.code}: {detail}",
            status=e.code,
            body=body,
        )
    except urllib.error.URLError as e:
        reason = getattr(e, "reason", e)
        if isinstance(reason, (socket.timeout, TimeoutError)):
            raise OllamaError("timeout", f"请求超时（{timeout:g}s）：{url}")
        raise OllamaError("connection_error", f"无法连接 Ollama（{url}）：{reason}")
    except (socket.timeout, TimeoutError):
        raise OllamaError("timeout", f"请求超时（{timeout:g}s）：{url}")
    except OSError as e:
        raise OllamaError("connection_error", f"网络异常（{url}）：{e}")

    if not raw.strip():
        raise OllamaError("empty_body", "Ollama 返回了空响应体")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise OllamaError("invalid_json", f"返回内容不是合法 JSON：{e.msg}", body=raw)


# --------------------------------------------------------------------------
# 服务与模型预检
# --------------------------------------------------------------------------
def _model_matches(wanted: str, available: List[str]) -> bool:
    if wanted in available:
        return True
    if ":" not in wanted and f"{wanted}:latest" in available:
        return True
    return False


def check_ollama(config: OllamaConfig) -> dict:
    """GET /api/tags 检查服务可达性与目标模型是否存在，永不抛异常。"""
    url = _join_url(config.base_url, "/api/tags")
    try:
        data = _request_json("GET", url, config.health_timeout)
    except OllamaError as e:
        return {
            "reachable": False,
            "ok": False,
            "models": [],
            "model_available": False,
            "error": e.to_dict(),
        }

    models: List[str] = []
    if isinstance(data, dict) and isinstance(data.get("models"), list):
        for item in data["models"]:
            if isinstance(item, dict):
                name = item.get("name") or item.get("model")
                if isinstance(name, str) and name:
                    models.append(name)

    available = _model_matches(config.model, models)
    result = {
        "reachable": True,
        "ok": available,
        "models": sorted(models),
        "model_available": available,
        "error": None,
    }
    if not available:
        sample = ", ".join(sorted(models)[:8]) if models else "（列表为空）"
        result["error"] = {
            "type": "model_not_found",
            "message": f"模型 {config.model} 未在 /api/tags 中找到；本机可用模型: {sample}",
        }
    return result


# --------------------------------------------------------------------------
# 请求体构造与响应解析
# --------------------------------------------------------------------------
def _build_payload(endpoint: str, system_prompt: str, user_prompt: str,
                   config: OllamaConfig, include_think: bool) -> dict:
    if endpoint == "/api/chat":
        payload: Dict[str, Any] = {
            "model": config.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "options": config.options(),
        }
    else:  # /api/generate
        payload = {
            "model": config.model,
            "system": system_prompt,
            "prompt": user_prompt,
            "stream": False,
            "options": config.options(),
        }
    if include_think and config.think is not None:
        payload["think"] = config.think
    return payload


_TRUNCATED_REASONS = {"length", "max_tokens", "max_length"}


def _detect_truncation(data: Any, config: OllamaConfig) -> Tuple[bool, Optional[str], Optional[int]]:
    """检测 Ollama 响应是否因长度上限被截断，返回 (truncated, done_reason, eval_count)。"""
    if not isinstance(data, dict):
        return False, None, None
    raw_reason = data.get("done_reason") or data.get("finish_reason")
    done_reason = str(raw_reason).lower() if raw_reason else None
    eval_count = data.get("eval_count")
    if isinstance(eval_count, bool) or not isinstance(eval_count, int):
        eval_count = None

    truncated = False
    if done_reason in _TRUNCATED_REASONS:
        truncated = True
    elif eval_count is not None and config.num_predict and eval_count >= config.num_predict:
        truncated = True
    elif data.get("done") is False:
        truncated = True
    return truncated, done_reason, eval_count


def _extract_text(endpoint: str, data: Any) -> Tuple[str, Optional[str]]:
    """返回 (正文, thinking 文本或 None)；结构异常抛 OllamaError。"""
    if not isinstance(data, dict):
        raise OllamaError("unexpected_response", "Ollama 返回结构异常：顶层不是 JSON 对象")
    if data.get("error"):
        raise OllamaError("ollama_error", f"Ollama 报错：{data.get('error')}")

    if endpoint == "/api/chat":
        msg = data.get("message")
        if not isinstance(msg, dict):
            raise OllamaError("unexpected_response", "Ollama /api/chat 返回缺少 message 字段")
        content = msg.get("content")
        thinking = msg.get("thinking")
    else:
        if "response" not in data:
            raise OllamaError("unexpected_response", "Ollama /api/generate 返回缺少 response 字段")
        content = data.get("response")
        thinking = data.get("thinking")

    text = content if isinstance(content, str) else ("" if content is None else str(content))
    think_text = thinking if isinstance(thinking, str) and thinking.strip() else None
    return text, think_text


def call_model(system_prompt: str, user_prompt: str,
               config: Optional[OllamaConfig] = None) -> dict:
    """调用 Ollama 并返回统一结构（不抛异常）。

    返回 dict 字段：
      status: "ok" | "error"
      endpoint, model, elapsed_ms, attempts[]
      truncated: bool、done_reason、eval_count（截断元数据）
      text / thinking / raw（成功时）
      error: OllamaError.to_dict()（失败时）
    """
    config = config or OllamaConfig()
    started = time.perf_counter()
    endpoint_cfg = config.resolved_endpoint()
    if endpoint_cfg == "auto":
        endpoints = ["/api/chat", "/api/generate"]
    elif endpoint_cfg in ("/api/chat", "/api/generate"):
        endpoints = [endpoint_cfg]
    else:
        return {
            "status": "error",
            "endpoint": endpoint_cfg,
            "model": config.model,
            "elapsed_ms": 0.0,
            "attempts": [],
            "truncated": False,
            "done_reason": None,
            "eval_count": None,
            "error": {
                "type": "config_error",
                "message": f"不支持的 endpoint 配置：{config.endpoint}",
            },
        }

    attempts: List[dict] = []
    last_error: Optional[OllamaError] = None

    for endpoint in endpoints:
        include_think = config.think is not None
        while True:
            payload = _build_payload(endpoint, system_prompt, user_prompt,
                                     config, include_think)
            sent_think = include_think and config.think is not None
            try:
                data = _request_json("POST", _join_url(config.base_url, endpoint),
                                     config.timeout, payload)
                text, thinking = _extract_text(endpoint, data)
                if not text.strip():
                    hint = "（仅有 thinking 内容，可能未成功关闭思考模式）" if thinking else ""
                    raise OllamaError(
                        "empty_response",
                        f"模型返回正文为空{hint}",
                        body=json.dumps(data, ensure_ascii=False)[:500],
                    )
                elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
                truncated, done_reason, eval_count = _detect_truncation(data, config)
                attempts.append({
                    "endpoint": endpoint,
                    "with_think_field": sent_think,
                    "status": "ok",
                })
                out = {
                    "status": "ok",
                    "endpoint": endpoint,
                    "model": config.model,
                    "elapsed_ms": elapsed_ms,
                    "attempts": attempts,
                    "truncated": truncated,
                    "done_reason": done_reason,
                    "eval_count": eval_count,
                    "text": text,
                    "thinking": thinking,
                    "raw": data,
                }
                return out
            except OllamaError as e:
                last_error = e
                attempts.append({
                    "endpoint": endpoint,
                    "with_think_field": sent_think,
                    "status": "error",
                    "error_type": e.kind,
                    "http_status": e.status,
                    "message": e.message,
                })
                # think 字段兼容：服务端不识别导致 400/422 -> 去掉 think 重试一次
                if sent_think and e.kind == "http_error" and e.status in (400, 422):
                    include_think = False
                    continue
                break  # 当前 endpoint 结束；若为 auto 则尝试下一个
        if last_error and last_error.kind in ("timeout", "connection_error", "model_not_found"):
            break

    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    return {
        "status": "error",
        "endpoint": endpoints[-1],
        "model": config.model,
        "elapsed_ms": elapsed_ms,
        "attempts": attempts,
        "truncated": False,
        "done_reason": None,
        "eval_count": None,
        "error": (last_error.to_dict() if last_error
                  else {"type": "unknown_error", "message": "调用失败"}),
    }
