# VulnLens

**基于 LLM 的 Web 代码漏洞智能检测及修复系统**  
四川大学 网络空间安全学院《网络空间安全技术》课程实践项目

VulnLens 是一个可本地部署的 Web 代码安全审计系统。它把 **Python AST 污点分析、跨语言源汇启发式、YAML 签名规则、CWE 知识检索与大语言模型语义研判**组合成一条可解释、可降级、可复现的检测流水线，并给出带语法校验与静态回归的修复补丁。

> 仅用于已获授权的代码与请求包审计。系统不执行被分析代码、不向 HTTP 目标发送请求、不提供漏洞利用能力。分析结论不构成安全认证。

![系统总览](../docs/screenshots/01_dashboard.png)

## 功能

- **四类输入**：单/多文件、ZIP 压缩包、粘贴代码、Raw HTTP 请求包。
- **五门语言**：Python、JavaScript/TypeScript、PHP、Java 深度分析；HTML/模板、XML、YAML/.env 等配置规则分析。
- **17 类 CWE**：XSS、SQL 注入、命令注入、代码注入、路径遍历、SSRF、反序列化、SSTI、XXE、硬编码凭据、弱加密、开放重定向、文件上传、安全配置、信息泄露等（完整清单见 `app/analyzers/types.py`）。
- **混合检测**：静态分析始终执行；配置模型后叠加 LLM 语义研判与知识增强。
- **证据可核验**：LLM 返回的 evidence 必须在源码中回定位，严格模式下无法定位的结论直接丢弃。
- **统一风险评级**：类型基础分 × 置信度 + 上下文修正，输出 0–10 分与严重/高危/中危/低危/信息。
- **修复闭环**：整文件补丁 → 去围栏/体积检查 → 语法校验（ast/node/php/javac）→ 静态回归 → unified diff；补丁不自动写入源文件。
- **HTTP 被动研判**：解析 Query/Body/Cookie/Header/Path 注入点，识别攻击载荷与可疑注入面，明确区分“请求像攻击”与“服务端存在漏洞”。
- **工程能力**：异步任务+轮询、失败降级、LLM 调用预算/熔断、密钥遮盖、限流、审计日志、Markdown/JSON/SARIF 报告、30 天保留策略。

## 快速开始

环境：Python 3.10+（开发与测试使用 3.14.5），Windows/Linux/macOS。

```bash
cd vulnlens
python -m pip install -r requirements.txt
copy .env.example .env        # Linux/macOS: cp .env.example .env
python run.py
```

打开 <http://127.0.0.1:8000>。首次启动会自动创建 `data/vulnlens.db`、日志与临时目录。

### 配置真实模型（可选）

编辑 `.env`：

```dotenv
# DeepSeek
LLM_PROVIDER=openai
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_API_KEY=sk-...
LLM_MODEL=deepseek-chat

# 本地 Ollama（无需 Key）
# LLM_BASE_URL=http://127.0.0.1:11434/v1
# LLM_MODEL=qwen2.5-coder:7b

# Anthropic 原生
# LLM_PROVIDER=anthropic
# LLM_BASE_URL=https://api.anthropic.com
# LLM_MODEL=claude-sonnet-5-5
```

不配置 Key 也能使用：系统自动进入离线规则模式，静态检测、知识库修复建议与报告导出均可用。

> 本地模型地址（127.0.0.1/localhost）会自动绕过系统代理；外部模型可通过 `LLM_PROXY` 指定代理。

## 使用

1. **上传文件**：新建扫描 → 上传文件，支持多选；单文件 ≤1 MB、单次 ≤20 个。
2. **上传压缩包**：仅接受 ZIP；自动拒绝 `../`、绝对路径、符号链接、加密条目与压缩炸弹，跳过依赖目录与二进制。
3. **粘贴代码**：选择语言或自动识别；可点击“填入漏洞示例”。
4. **HTTP 请求包**：从 Burp Suite/ZAP 复制 Raw 请求，粘贴提交；只做被动分析，不发送请求。

扫描在后台线程池执行，页面自动轮询。结果页支持按等级筛选、关键字搜索、查看源码、查看 diff、下载修复文件、导出 Markdown/SARIF/JSON。

### 结果字段

| 字段 | 说明 |
| --- | --- |
| 风险等级 / 分数 | 严重/高危/中危/低危/信息；0–10，参考 CVSS 区间但非官方评分 |
| 来源 | 规则引擎 / 污点分析 / LLM 推理 / 静态+LLM 融合 |
| 置信度 | 污点直连通常 ≥0.9；结构性动态 0.62–0.70；模型结论经证据校验后可能上调 |
| 证据 | 真实行号 + 原文片段；LLM 证据无法定位时严格模式丢弃 |
| 修复状态 | passed（语法+回归通过）/ partial / unverified / failed / not_run |

## 架构

![总体架构](../docs/figures/architecture.png)

```
web (原生 SPA)
  ↓ REST/JSON
api (FastAPI) → services (scan_service / ingest / http_parser / grounding / risk / repair / report)
  ↓                    ↓
SQLite              analyzers (python_ast / taint / patterns / engine) + knowledge (BM25) + llm_client
```

更完整的模块、流程、ER 与时序图见 `../docs/figures/`；设计说明见两份报告。

## 目录

```
vulnlens/                   # 项目代码（本目录）
├── app/                    # 后端 30 个 Python 文件（约 5.2k 行）
│   ├── main.py             # FastAPI 入口、中间件、生命周期
│   ├── config.py           # 环境变量配置
│   ├── db.py / repository.py
│   ├── api/                # scans.py / system.py
│   ├── analyzers/          # python_ast / taint / patterns / engine / types
│   └── services/           # ingest / http_parser / prompt / llm_client
│                           # grounding / risk / repair / verifier / report / scan_service
├── rules/patterns.yaml     # 29 条签名规则
├── kb/cwe_kb.yaml          # 17 条 CWE 知识
├── web/                    # index.html / app.js / styles.css（约 2.0k 行）
├── benchmark/              # 51 个标注样本、评测结果、性能数据、DVWA 结果
├── tests/                  # 34 项 pytest
├── requirements.txt
├── .env.example
└── run.py

../docs/                    # 与代码同级：课程报告、图、截图、调研
../scripts/                 # 与代码同级：评测、图表、截图、Mock LLM
```

## 测试与评测

以下命令从仓库根目录执行：

```bash
# 自动化测试在 vulnlens/ 下运行
cd vulnlens
python -m pytest -q                     # 34 passed
# 评测脚本在仓库根目录运行
cd ..
python scripts/evaluate.py              # 51 个样本，写入 vulnlens/benchmark/results.*
python scripts/external_validation.py   # DVWA 抽样（需先 clone 到 references/dvwa）
python scripts/perf_probe.py            # 静态引擎延迟/吞吐
```

当前结果（**自建基准，规则与样本同源，指标偏乐观**）：

| 指标 | 结果 |
| --- | --- |
| 样本 | 51（35 开发 + 6 留出 + 10 噪声） |
| TP / FP / FN | 34 / 1 / 0 |
| Precision / Recall / F1 | 0.9714 / 1.0000 / 0.9855 |
| 完全正确文件 | 50 / 51 |
| 行号命中率（±2 行） | 1.0000 |
| 噪声集误报 | 1 / 10 文件（可信本地 pickle 的保守告警） |
| DVWA 低难度抽样 | 6 / 8（存储型 XSS、跨文件 include 未覆盖） |
| 静态分析延迟 | 中位 0.284 ms、P95 0.611 ms（51 个小文件） |

![评测结果](../docs/figures/eval_by_type.png)

> 未配置真实 LLM API。模型链路使用 `../scripts/mock_llm_server.py` 完成协议、JSON 解析、证据校验、修复与降级的端到端联调；Mock 结果不代表真实模型能力。真实模型质量评测脚本/协议见实现报告。

## 安全设计

- 上传/解包：basename、ZIP 路径/符号链接/压缩比/大小检查，内容存 SQLite 而非用户路径。
- 提示注入：代码放入 `<UNTRUSTED_CODE>`，系统提示词声明其为数据；固定 JSON schema；evidence 回定位；检测到可疑指令时记录事件。
- 数据外泄：发送前遮盖密钥字面量；HTTP 的 Authorization/Cookie/password 打码；日志不含源码。
- 前端：`textContent` 渲染、CSP `script-src 'self'`、无内联脚本、无外部 CDN。
- 访问边界：默认仅监听 127.0.0.1；创建扫描按 IP 限流；模型测试单独限流。
- 不执行代码、不主动发包、补丁不自动落盘。

## 相关研究与参考

- **IRIS** (ICLR 2025)：LLM 推断 taint 规格 + CodeQL 全仓库分析。参考其“LLM 辅助静态分析、证据优先”的思想。<https://github.com/iris-sast/iris>
- **Vul-RAG** (arXiv:2406.11147)：知识级 RAG 增强漏洞检测。本项目用 BM25 + 静态类型加权实现轻量知识检索。
- **LLM4Vuln** (arXiv:2401.16185)：拆解知识、上下文、提示、指令遵循对 LLM 漏洞推理的影响。
- **GPTScan** (ICSE 2024)：LLM + 程序分析；启发本项目“静态线索约束模型”的流程。
- **SecLLMHolmes** (IEEE S&P 2024)：LLM 漏洞检测可靠性评测；提醒不能把模型当通用安全助手。
- **PentestGPT** (USENIX Security 2024)、**hackingBuddyGPT** (ESEC/FSE 2023)：LLM 自动化测试的任务分解；本项目刻意不实现主动利用。
- **Semgrep**、**OWASP ZAP**、**sqlmap**、**DVWA**：规则静态分析、动态测试与教学靶场的代表。
- 参考仓库仅用于阅读与对比（`../references/`，不随交付代码打包）；本项目代码为独立实现，未复制第三方源码。

## 报告

- `../docs/基于LLM的Web代码漏洞智能检测及修复系统-详细设计报告.docx` / `.pdf`
- `../docs/基于LLM的Web代码漏洞智能检测及修复系统-实现报告.docx` / `.pdf`
- 图表：`../docs/figures/`；截图：`../docs/screenshots/`；报告生成脚本：`../docs/build/`
- 在仓库根目录重新生成报告：`python docs/build/build_detailed_design.py`、`python docs/build/build_implementation_report.py`，再运行 `docs/build/update_docx.ps1` 更新目录并导出 PDF（需要 Word）。

## 已知局限

- 跨文件/跨函数与对象字段污点未覆盖；DVWA 的存储型 XSS 与文件包含因此未命中。
- 静态规则对框架隐式 sink（模板自动输出、ORM 链式调用）覆盖有限。
- LLM 路径未在真实 API Key 下评测；修复质量依赖模型。
- 本地 SQLite 明文保存源码；单用户、无认证，不适合直接公网部署。
- 风险分是启发式排序工具，不等同 CVSS 官方定级。

## 常见问题

**页面显示“离线模式”？** 未配置 `LLM_API_KEY` 或 Base URL 不可达；检查 `.env` 后重启，并用顶部状态按钮测试连接。

**LLM 502/超时？** 检查代理、Base URL 与模型名；本地模型确认已启动。系统会自动降级并保留静态结果。

**补丁没有生成？** 离线模式、模型未返回完整文件、文件超过 3 万字符或语法/回归失败都会导致不生成；查看文件旁的验证说明。

**如何重置数据？** 停止服务，删除 `data/vulnlens.db` 后重启；或在记录页逐个删除。

## 许可与使用

本项目为课程实践作品，仅用于学习、研究与**已获授权**的安全测试。使用者需自行确保对被测代码/请求包拥有审计权限，并遵守当地法律法规。报告与代码中的第三方名称、论文与仓库归原作者所有。
