# VulnLens 基准集

用于评估静态/混合分析引擎的检测质量与行号定位。样本为人工构造的教学/评测代码，**规则与样本同源，指标偏乐观**，不能代表真实项目泛化能力。

## 结构

```
benchmark/
├── cases/                 # 51 个源码/配置样本
├── labels.json            # 文件-漏洞类型标注与参考行号
├── results.json/.csv/.md  # evaluate.py 输出
├── performance.json/.md   # perf_probe.py 输出
└── dvwa_validation.json   # DVWA 抽样结果（需 references/dvwa）
```

## 划分

| 划分 | 数量 | 用途 |
| --- | --- | --- |
| dev | 35 | 规则开发与调试 |
| holdout | 6 | 观察不同写法的泛化 |
| noise | 10 | 安全对照/噪声，量化误报 |

覆盖 Python、JavaScript、PHP、Java 与 12 类漏洞（SQLi、XSS、RCE、代码注入、路径遍历、SSRF、反序列化、SSTI、XXE、硬编码凭据、弱加密、开放重定向、文件上传等）。

## 运行

在仓库根目录执行（脚本位于同级 `scripts/`）：

```bash
python scripts/build_benchmark.py     # 重新生成样本与 labels.json（会覆盖）
python scripts/evaluate.py            # 指标 + results.*
python scripts/perf_probe.py          # 延迟/吞吐
```

## 指标定义

- TP：标注存在的“文件-类型”被同文件同类型任一告警命中；
- FN：标注存在但未命中；
- FP：文件中出现的非标注类型告警（每个额外类型计 1）；
- Precision = TP/(TP+FP)，Recall = TP/(TP+FN)，F1 为调和平均；
- 行号命中：命中类型的最小告警行与标注行相差 ≤2 行；
- 噪声集无正例，仅统计误报文件数与误报条数，不计算 P/R/F1。

## 当前结果

```
cases=51 TP=34 FP=1 FN=0
precision=0.9714 recall=1.0000 f1=0.9855
exact=50/51 line_accuracy=1.0000
```

唯一误报为可信本地 `pickle.load` 的保守告警；这体现了“反序列化一律告警”的策略取舍。

## DVWA 抽样

在仓库根目录执行：

```bash
git clone --depth 1 https://github.com/digininja/DVWA.git references/dvwa
python scripts/external_validation.py
```

结果 6/8：exec、sqli、sqli_blind、open_redirect、upload、xss_r 命中；xss_s（存储型，输出在另一文件）与 fi（跨文件 include）未命中，属于片段级分析边界。
