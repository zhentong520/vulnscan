---
name: vuln-scan-orchestrator
description: 漏洞扫描全流程编排：单命令 run_scan.py 集成 Gitleaks/OSV-Scanner/Trivy/Nuclei 四引擎，对自有或已书面授权资产做密钥/SCA/IaC 扫描与 Web 站点 DAST，聚合去重定级后输出 Markdown + 可交互 HTML 报告。触发词：漏洞扫描、安全扫描、扫漏洞、vuln scan、SAST、SCA、依赖漏洞、密钥泄露、secret scanning、代码审计扫描、semgrep、trivy、gitleaks、checkov、nuclei、Web 扫描、内网站点扫描、安全体检、漏洞报告。NOT for：对未授权第三方目标主动扫描或利用（违反《网络安全法》285/286 条，一律拒绝）；渗透测试的授权验证与利用阶段（用 pentest-orchestrator）；编写攻击载荷或免杀。
allowed-tools: Read, Grep, Glob, Bash, Write, Edit, WebFetch, WebSearch
---

# 漏洞扫描编排层（vuln-scan-orchestrator）

## Scope（范围，先读）
本技能是**漏洞扫描的编排层**：调用业界最佳开源扫描器，对**你拥有或已获书面授权的资产**做系统化安全扫描，
并把多工具结果**聚合、去重、定级**成 Markdown + 可交互 HTML 双报告。

**核心主张：集成优于重写。** 扫描引擎全部用成熟开源项目（Gitleaks / OSV-Scanner / Trivy / Nuclei，
可选扩展 Semgrep / Checkov / ZAP），本技能只负责四件引擎不做的事：

1. **选型决策**——目标是什么，该跑哪几个扫描器、用什么参数（`references/scanner-matrix.md`）
2. **能力探测与优雅降级**——本机有哪些工具可用，缺的工具怎么装，不能跑的要明说而不是假装跑过
3. **聚合去重定级**——同一 CVE 被 Trivy 和 OSV-Scanner 同时报出时合并成一条；各工具 severity 词汇归一化
4. **授权闸门**——Web DAST（nuclei/ZAP）必须绑定授权确认，缺授权直接终止

## 红线（无例外）
- **只扫自己拥有或已书面授权的资产。** 对未授权第三方目标主动扫描违反《网络安全法》第 285/286 条，
  本技能在任何形态下都不提供该能力——不因为加了"仅供学习"而改变性质。
- **Web 扫描降噪强制**：nuclei 必须 `-exclude-tags intrusive,dos,fuzz` + 限速，避免影响目标可用性。
- **密钥证据脱敏。** 报告与终端输出中的密钥片段只留头尾，中间省略（聚合层自动处理）。
- **扫描结果不外传。** 不把发现的漏洞细节、目标信息发送到任何第三方服务。

## 架构

```
vuln-scan-orchestrator/
├── SKILL.md                          # 本文件：选型决策、流水线、闸门、报告
├── tools/
│   ├── run_scan.py                   # ★ 单命令编排器：闸门→引擎→聚合→MD+HTML 双报告
│   ├── probe_tools.py                # 探测本机可用扫描器（原生/Docker/pip），输出能力清单
│   ├── aggregate_findings.py         # 多工具输出聚合：归一化 severity、跨工具去重、排序、脱敏
│   ├── render_report.py              # findings.json → Markdown 报告
│   └── render_report_html.py         # findings.json → 独立 HTML 报告（零依赖、可筛选、可打印）
└── references/
    ├── scanner-matrix.md             # 扫描器能力对比矩阵 + 选型决策树
    ├── integration-guide.md          # 各工具安装、CLI、输出格式、聚合要点（含 Nuclei Web DAST 节）
    ├── triage-playbook.md            # 定级、去重、误报处置、修复优先级排序
    └── authorization-gate.md         # DAST 授权四要素模板（与 pentest-orchestrator 同源）
```

## 引擎与目标映射

| 类别 | 查什么 | 引擎 | 目标类型 |
|---|---|---|---|
| **Secrets** | 硬编码密钥/令牌 | Gitleaks | 本地目录 |
| **SCA** | 依赖的已知 CVE | OSV-Scanner（误报最低）、Trivy | 本地目录 |
| **IaC** | Terraform/K8s/CFn 误配 | Trivy（misconfig） | 本地目录 |
| **Web DAST** ⚠️ | 运行中站点的暴露/误配 | Nuclei v3.x（14k 模板） | http(s)://URL |

> 语言专用补充：Python→Bandit、Go→gosec；SAST 首选 Semgrep（见 scanner-matrix）。
> **DAST 需过授权闸门**（见 Phase 0）；nuclei 模板包约 100MB+，从
> `codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/tags/<ver>` 整包下载
>（不支持断点续传），解压到 `~/nuclei-templates`。

## 执行流水线

### 快速路径（推荐）：一条命令
```bash
# 本地目录（密钥 + SCA + IaC）
python tools/run_scan.py --target <项目目录> --out-dir <输出目录> --project <名称>

# Web 站点（内网/自有站点，必须 --authorized）
python tools/run_scan.py --target https://internal.example.com --engines nuclei \
    --authorized --out-dir <输出目录>

# 引擎二进制不在 PATH 时
python tools/run_scan.py ... --scan-tools-dir <含 gitleaks.exe/osv.exe/trivy.exe/nuclei.exe 的目录>
```
run_scan.py 自动完成：闸门校验 → 逐引擎扫描（单引擎失败不阻塞）→ 聚合去重定级 →
生成 `vuln-report.md` + `vuln-report.html`（同目录含 `raw/<引擎>.json` 原始结果）。
**HTML 报告是最终交付物**：双击即开（零外部依赖），支持按严重级/关键字筛选、展开证据与修复建议、
隐藏疑似误报、直接打印。

### 分步路径（需要精细控制时）
1. **Phase 0 — 授权闸门（Web DAST 必须）**
   目标是你自己的资产 → 可直接 `--authorized`；否则必须具备书面授权四要素
   （授权方签字、明确目标范围、明确时间窗、测试方法边界），缺任一 → **直接终止**。
   纯静态扫描（目录目标）针对自己的代码，无需此闸门。
2. **Phase 1 — 能力探测**
   ```bash
   python tools/probe_tools.py --target <目录>
   ```
   输出可用引擎清单 + 目标特征识别 + 建议扫描计划。目标没有对应生态时明确说"无适用引擎"，不硬凑。
3. **Phase 2 — 执行扫描**：按计划逐个跑，每引擎输出原始 JSON（不转 Markdown）。
4. **Phase 3 — 聚合**：`python tools/aggregate_findings.py --inputs <各引擎JSON> --out findings.json`
   （severity 归一化、CVE+package 去重、test 路径误报降权、密钥脱敏）。
5. **Phase 4 — 双报告**：
   ```bash
   python tools/render_report.py       --findings findings.json --out vuln-report.md
   python tools/render_report_html.py  --findings findings.json --out vuln-report.html
   ```

## 误报控制（本技能的核心价值）
开源扫描器的已知短板，必须在报告里如实标注而不是照单全收：
- **Trivy/OSV-Scanner**：仅"依赖存在 CVE"不等于"可达可利用"——无可达性分析时标注"需人工确认可达性"
- **Semgrep OSS**：单文件模式匹配，无跨文件污点分析；规则命中需人工复核上下文
- **Nuclei**：info 级模板降为 LOW；tech 指纹类命中常为噪音，优先看 CVE/暴露面类
- **所有工具**：测试夹具/示例代码/死代码中的命中，优先级应低于生产路径命中
  → 聚合时按文件路径分层（`test/`、`fixtures/`、`examples/` 降权，HTML 报告可一键隐藏）

## 常见坑速查
| 现象 | 处理 |
|---|---|
| 引擎未安装 | `probe_tools.py` 给出安装命令；或 `--scan-tools-dir` 指定二进制目录 |
| osv-scanner / nuclei 卡死 | 必须直连（脚本已剔除代理环境变量）；确认 api.osv.dev / 目标可达 |
| nuclei 首扫很慢 | 正常：加载 14k 模板需 1-3 分钟；`-duc` 已禁联网更新 |
| 模板包下载失败 | codeload 不支持断点续传，只能整包单连接重试；zip 完整性用 `unzip -tq` 校验 |
| 扫描超时 | 缩小范围（指定子目录）或降低规则集 |
| 结果为空 | 先确认目标有对应生态（Java 项目跑 Bandit 必然空手）；空 ≠ 无漏洞，看报告"未覆盖项" |
| 同一 CVE 报多次 | 正常，聚合层会合并并标注 detected_by |
| URL 目标想跑 gitleaks | 不支持：URL 目标仅 nuclei；目录目标仅 gitleaks/osv/trivy |

## 完成前验证清单（必过）
- [ ] 已确认目标为自有或已授权资产（Web DAST 额外过了授权闸门，`--authorized`）
- [ ] 报告中的 finding 数是**去重后**的唯一 finding 数，且标注了各自由哪些工具检出
- [ ] Severity 已归一化，非原始工具词汇
- [ ] 密钥证据已脱敏（头尾保留、中间省略）
- [ ] 明确列出**未覆盖项**（哪些引擎因缺失/失败没跑，因此哪些漏洞类别没查）
- [ ] 修复建议按"可处置性"排序（有 fixed_version 的在前）
- [ ] **HTML 报告已生成并可正常打开**（最终交付物），Markdown 报告同步留存

更多细节见：
`references/scanner-matrix.md`、`references/integration-guide.md`（含 Nuclei 节）、
`references/triage-playbook.md`、`references/authorization-gate.md`。
