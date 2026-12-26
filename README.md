# MCP 组合风险只读审计流水线（v0.1）

面向 MCP 的只读组合风险审计初版（v0.1）：仅依赖 Python 标准库，硬规则兜底单点高危，
本地 Ollama（默认 `http://127.0.0.1:11434`，模型目录由 `OLLAMA_MODELS` 指定）驱动 `qwen3.5:2b`
初筛组合盲区，支持校验降级与 JSONL/Markdown 双留痕。

流水线对 MCP Server 配置与工具 `inputSchema` 做只读画像，先用确定性规则打出单点硬规则告警并筛选
可衔接的跨工具候选组合，再把结构化 Prompt 交给本地模型 `qwen3.5:2b` 做组合风险推测，最后解析校验
并落盘为 JSONL 与 Markdown 审计报告。

> **免责声明**：仅作只读审计与研究留痕，不构成安全合规背书，也不对离线小模型误报/漏报承担责任。

> **边界声明**：整条流水线只读——不修改任何 MCP 配置、不调用被扫描工具、不执行拦截或自动修复。
> 唯一网络访问是调用本机 Ollama HTTP 服务（默认 `http://127.0.0.1:11434`）。

## 五步只读闭环

| 步骤 | 模块 | 职责 | 产物 |
|---|---|---|---|
| ① 工具画像提取 | `mcp_scanner/config_loader.py`、`inventory.py`、`tagger.py`、`tool_profile.py`、`rules.py` | 只读解析 MCP 配置/工具清单/现有安全规则，打上确定性能力标签（`READ_LOCAL` / `FETCH_EXTERNAL` / `WRITE_LOCAL` / `SEND_EXTERNAL` / `EXEC_COMMAND`） | `e2e_out/step1_inventory.json` |
| ② 单点告警与组合初筛 | `mcp_scanner/step2.py`、`step2_rules.py` | 执行确定性硬规则（如 `HR-EXEC-001`），并基于能力/数据流筛选跨工具候选组合（`CB-001`…）与初筛优先级 | `e2e_out/step2_candidates.json` |
| ③ 结构化 Prompt 与本地模型调用 | `mcp_scanner/step3.py`、`step3_config.py`、`step3_prompt.py`、`step3_ollama.py` | 注入“允许引用的名称白名单”，锁定读写角色与规则缝隙口径；先调用 `/api/tags` 预检，再调用本地 Ollama `/api/chat`（默认 `qwen3.5:2b`）；不可用时安全回退 dry-run | `e2e_out/step3_model_results.json` |
| ④ 结果解析与事实对齐校验 | `e2e_demo.py` 内联实现 | 解析模型四节输出；比对 `inputSchema` 白名单，区分 `ungrounded_fields`（疑似推断字段）与 `rule_ref_note`（规则键引用）；做只读↔可写等角色一致性轻检；标记 `truncated_output`（输出截断/第 4 节缺失）并决定 `accepted` / `needs_review` | `e2e_out/step4_findings.json` |
| ⑤ 只读落盘留痕 | `mcp_scanner/step5.py`、`step5_normalize.py`、`step5_report.py`、`step5_config.py` | 归一化 finding，覆盖/追加写入 JSONL，并生成人类可读的 Markdown 审计报告 | `audit_logs/combo_risk_findings.jsonl`、`audit_logs/combo_risk_report_*.md` |

端到端入口：`e2e_demo.py`。它内置一组经典 MCP 样例（单点高危 `ops-server::run_shell`、受约束的
`fs-server::read_file` / `fs-server::write_file` / `net-server::fetch_url` / `net-server::post_webhook`、
边界对照 `status-server::healthcheck`）及对应“现有安全规则”。

## 本地 Ollama 调用方式

默认参数（见 `mcp_scanner/step3_config.py`）：

| 参数 | 默认值 |
|---|---|
| 模型 | `qwen3.5:2b` |
| 地址 | `http://127.0.0.1:11434` |
| 端点 | `/api/chat`（`--endpoint generate` 可切 `/api/generate`） |
| `num_ctx` | `4096` |
| `num_predict` | `512`（要求四节各 2～3 句话，降低第 3/4 节截断概率） |
| `think` | `false` |
| `timeout` | `60s` |

准备与运行（Windows PowerShell / Bash 均适用）：

```bash
# 1) 启动 Ollama 服务并拉取模型（只需一次）
ollama serve
ollama pull qwen3.5:2b

# 2) 完整五步联调（先预检 /api/tags；不可用则自动安全回退 dry-run）
python e2e_demo.py

# 常用参数
python e2e_demo.py --overwrite                  # 覆盖写入 JSONL 与报告
python e2e_demo.py --dry-run                    # 不调用模型，仅验证 ①②④⑤ 与 Prompt
python e2e_demo.py --resume                     # 复用已保存的 ②③ 产物，只重跑 ④⑤
python e2e_demo.py --model qwen3.5:2b --base-url http://127.0.0.1:11434
python e2e_demo.py --num-predict 512 --timeout 60
```

关于 `OLLAMA_MODELS`：模型权重由本机 Ollama 服务管理（如 `OLLAMA_MODELS` 指向自定义模型目录），
扫描器只通过 HTTP 调用，不读取、不修改、不提交任何权重文件；`.gitignore` 已排除 `Ollama/`、
`*.gguf`、`*.ggml`、`*.safetensors` 等模型/日志文件。若服务不可达或模型未就绪，第③步会在结果中
写入 `skipped` 原因，`e2e_demo.py` 自动以 `dry_run` 继续，不会静默崩溃。

## 只读 / 不自动拦截边界

- **不修改** MCP 配置文件、工具清单、模型权重或现有规则。
- **不调用** 被扫描的 MCP 工具，不发起被扫描工具声明的外部请求，不执行命令。
- **不拦截、不自动修复**：报告只用于审计留痕与人工复核；即使命中高危组合也只输出建议，不改变运行时行为。
- 文件写入仅限输出目录：`e2e_out/`（中间 JSON 留痕）与 `audit_logs/`（JSONL + Markdown 报告）；
  第⑤步还会把 `step4_findings.json` 加入保护路径，防止误覆盖输入。
- 对外网络请求仅为 `http://127.0.0.1:11434` 上的本地 Ollama 预检与推理。

## 样例基线留痕

`audit_logs/baseline/` 保留了 2 份具代表性的真实运行基线（其余历史调试报告已清理）：

- `v0.1_baseline_report_clean_20261223_161137.md`：调高 `num_predict=512` 并完善 Prompt 后的
  完整基线（6 条组合，高 3 / 中 3，`accepted 6`，`truncated 0`，含 `rule_ref_note` 规则键引用）。
- `v0.1_baseline_report_needs_review_20261223_033505.md`：包含 `needs_review` 的复核基线
  （6 条中 2 条 `needs_review`，展示 `ungrounded_fields` 与缺失第 4 节的复核标注）。
- `v0.1_baseline_findings_20261223_161137.jsonl`：与 clean 报告同批次的 JSONL 审计记录
  （含 `ungrounded_fields` / `rule_refs` / `rule_ref_note` / `truncated` / `review_flags` 等字段）。

## 已知局限（v0.1）

- **字段漂移仍可能发生**：虽然第③步注入名称白名单、第④步做字段/实体比对，但 2B 小模型仍可能
  把规则键、抽象数据流标签或看似合理的字段名混入输出；第④步会将其区分为 `ungrounded_fields`
  或 `rule_ref_note` 并要求复核，但无法保证 100% 消除幻觉。
- **假设性因果而非实证**：组合风险推测基于静态工具画像与规则文本推断，依赖模型给出的前提条件，
  可能夸大或遗漏真实利用链；它说明“可能如何串联”，不构成漏洞可利用性证明。
- **尚无真实网关流量**：扫描对象是配置、`tools/list` 清单与规则声明，不是运行时 MCP 流量、
  调用日志或实际参数值；没有网关/代理侧拦截或遥测数据作为佐证。
- **小模型输出稳定性**：受上下文长度与 `num_predict` 限制，仍可能出现输出截断、小节缺失、
  中英文/格式波动；第④步已标记 `truncated_output` 并降级为 `needs_review`，但需人工复核。
- **规则覆盖面有限**：第②步的硬规则与组合模式是人工维护的声明式规则，无法覆盖全部 MCP 工具语义；
  无显式规则的工具可能被保守标记为缺约束。
- **解析器对格式有假设**：第④步依赖四节标题（如 `【组合链条与数据/控制流向】`）进行切分，
  模型大幅改写标题时可能降级为整体解析并标注 `parse_note`。

## 许可证

本项目采用 [Apache License 2.0](LICENSE) 许可（Copyright 2026 0120JY）。

## 目录结构

```text
.
├── e2e_demo.py                 # 经典样例与第①～⑤步端到端联调入口（含第④步解析校验）
├── mcp_scanner/                # 第①②③⑤步模块与配置
│   ├── config_loader.py / inventory.py / tagger.py / tool_profile.py / rules.py
│   ├── step2.py / step2_rules.py / step2_mock.py
│   ├── step3.py / step3_config.py / step3_prompt.py / step3_ollama.py / step3_mock.py
│   └── step5.py / step5_config.py / step5_normalize.py / step5_report.py / step5_mock.py
├── audit_logs/baseline/        # 2 份 v0.1 基线报告 + 1 份 JSONL 留痕
├── LICENSE                     # Apache License 2.0
├── .gitignore
└── README.md
```

> 注：本地若仍保留早期“经典安全 MCP Server 原型”脚本（`mcp.py` / `mcp_tools.py` /
> `mcp_security.py` / `mcp_audit.py`）及其运行夹具，已在 `.gitignore` 中排除，不属于
> v0.1 五步扫描器提交范围。
