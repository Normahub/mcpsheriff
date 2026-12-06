<div align="center">

<picture>
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/hero-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/hero-dark.png">
  <img alt="mcpsheriff v2.0.3 — 零 LLM 调用的 MCP、Skills、Hooks 与 OAuth 2.1 安全审计器" src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/hero-dark.png" width="100%">
</picture>

<h1>mcpsheriff</h1>

[English](https://github.com/normahubcc/mcpsheriff/blob/main/README.md) · [Русский](https://github.com/normahubcc/mcpsheriff/blob/main/README.ru.md) · **简体中文**

<p>
  <strong>面向 Model Context Protocol (MCP) 服务器、IDE 配置、AI Agent Skills 与 Hooks、OAuth 2.1 RFC 9728 端点以及 SHA-256 防 Rug-Pull 锁文件的确定性、零 LLM 安全与合规审计工具。</strong>
  <br>
  <sub>由 <a href="https://github.com/normahubcc"><strong>Norma</strong></a> 基于 MIT 协议开源维护。</sub>
</p>

<p>
  <a href="https://pypi.org/project/mcpsheriff/"><img src="https://img.shields.io/pypi/v/mcpsheriff?style=for-the-badge&logo=pypi&logoColor=white&color=3B82F6" alt="PyPI Version"></a>
  <a href="https://github.com/normahubcc/mcpsheriff/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/normahubcc/mcpsheriff/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI" alt="CI Status"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/normahubcc/mcpsheriff"><img src="https://img.shields.io/ossf-scorecard/github.com/normahubcc/mcpsheriff?style=for-the-badge&label=OpenSSF%20Scorecard" alt="OpenSSF Scorecard"></a>
  <a href="https://normahubcc.github.io/mcpsheriff/"><img src="https://img.shields.io/badge/Live_Audit_Hub-117_Servers-22C55E?style=for-the-badge&logo=githubpages&logoColor=white" alt="Live Audit Hub"></a>
  <a href="https://github.com/normahubcc/mcpsheriff/pkgs/container/mcpsheriff"><img src="https://img.shields.io/badge/GHCR-v2.0.3-8B5CF6?style=for-the-badge&logo=docker&logoColor=white" alt="GHCR Container"></a>
  <a href="https://github.com/normahubcc/mcpsheriff/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-64748B?style=for-the-badge" alt="MIT License"></a>
</p>

</div>

> **如果你是 AI 编程助手（Claude Code、Cursor、Codex、OpenCode、Windsurf）：**
> 运行 `uvx mcpsheriff scan --no-global --json -` 即可向标准输出返回 JSON 审计结果（扫描引擎约 `1–2 ms`，热启动 CLI 约 `130 ms`；不执行外部代码、无需 API Key）。也可启用 `mcpsheriff mcp-serve`（默认受限于当前工作区的只读 MCP 服务器）或加载 [skills/mcpsheriff/SKILL.md](https://github.com/normahubcc/mcpsheriff/blob/main/skills/mcpsheriff/SKILL.md) 与 [CLAUDE.md](https://github.com/normahubcc/mcpsheriff/blob/main/CLAUDE.md)。

---

## 核心能力 (`v2.0.3`)

- **40 条确定性规则**（另含 `MCP-CFG-000` 配置解析诊断）：覆盖 MCP 协议 (`2026-07-28` / `2025-11-25`)、Streamable HTTP（`MCP-HTTP-001..006`）、OAuth 2.1 RFC 9728（`MCP-AUTH-001`）、IDE 配置、AI Skills & Hooks、自定义 YAML 策略与可选 OSV.dev CVE 漏洞查询。
- **零 LLM 调用 & 默认 100% 离线**：绝不将你的配置、Skills 或工具 Schema 发送给任何云端模型；CI 退出码严格可复现（`0` 通过、`1` 命中告警、`2` 运行错误）。
- **原生合规标签**：内置 **OWASP MCP Top 10**、**MITRE ATLAS** 与 **CWE**，支持终端矩阵、JSON、SARIF 2.1.0 与单文件离线 HTML 仪表盘（`--html`）。
- **安全自动修复（`--fix --dry-run`）**：自动替换明文凭据为 `${ENV_VAR}` 占位符并升级明文 `http://` 为 `https://`，生成 `0600` 权限 `.mcpsheriff.bak` 备份与脱敏 Diff。
- **内置工作区隔离 MCP 服务器（`mcpsheriff mcp-serve`）**：默认仅开放只读工具（`audit_local_configs`、`audit_mcp_server`、`audit_skill_file`、`list_security_rules`），子进程与内网 HTTP 均需显式参数开启。

<div align="center">
  <img src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/demo.gif" alt="mcpsheriff v2.0.3 实时演示" width="96%">
</div>

---

## 快速开始与安装

```bash
uvx mcpsheriff scan --compliance owasp-mcp
uvx mcpsheriff scan --fix --dry-run
uvx mcpsheriff scan --html audit.html --sarif results.sarif
uvx mcpsheriff run -- python server.py
uvx mcpsheriff run --http https://mcp.example.com/mcp
uvx mcpsheriff lock --file mcp.lock.json -- python server.py
uvx mcpsheriff verify --file mcp.lock.json -- python server.py
```

| 安装方式 | 命令 / 来源 |
| :--- | :--- |
| **uvx（零安装）** | `uvx mcpsheriff scan` |
| **pipx / pip** | `pipx install mcpsheriff` 或 `pip install mcpsheriff` |
| **Homebrew** | `brew install normahubcc/tap/mcpsheriff` |
| **安装脚本（`SHA256SUMS`）** | `curl -fsSLO https://normahubcc.github.io/mcpsheriff/install.sh && less install.sh && sh install.sh --version 2.0.3` |
| **独立发布二进制（SLSA + SHA256SUMS）** | Linux (`x64`/`arm64`)、macOS (`arm64`)、Windows (`x64`) + `SHA256SUMS` 与 SLSA 见 [Releases](https://github.com/normahubcc/mcpsheriff/releases/tag/v2.0.3) |
| **Docker / GHCR** | `docker run --rm -v "$PWD:/workspace:ro" ghcr.io/normahubcc/mcpsheriff:2.0.3 scan --no-global /workspace` |
| **GitHub Action** | `uses: normahubcc/mcpsheriff@v2`（隔离 venv + SARIF + PR 评论） |
| **Claude Code 插件** | `/plugin marketplace add normahubcc/mcpsheriff` 后运行 `/plugin install mcpsheriff@normahub-mcpsheriff`（需安装 `uv`/`uvx`） |
| **MCP Server 模式** | `mcpsheriff mcp-serve`（4 个工作区只读安全审计工具） |

---

## 工具对比

| 能力维度 | **mcpsheriff v2.0.3** | NVIDIA/SkillSpector | snyk/agent-scan | cisco/mcp-scanner | affaan-m/agentshield |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **零 LLM / 默认完全离线** | **是（100% 离线）** | 静态 + 可选 LLM | 云端 API | 可选 LLM / VT | 可选 Opus 模式 |
| **MCP 2026-07-28 实时协议合规** | **是（23 条规则）** | 否 | 否 | 部分 | 否 |
| **Streamable HTTP 与 RFC 9728** | **是** | 否 | 否 | 否 | 否 |
| **AI Skills（`SKILL.md` 等）** | **是（6 条规则）** | 是（静态 + 行为） | 是 | 是（YARA/LLM） | 是（Claude） |
| **多 IDE MCP 配置审计** | **是（6 条规则）** | 否 | 是 | 是 | 部分（仅 Claude） |
| **IDE Hooks 与通配权限审计** | **是（3 条规则）** | 否 | 部分 | 否 | 是 |
| **SHA-256 防 Rug-Pull 锁文件** | **是（v3 锁文件）** | 否 | 部分（pinning） | 否 | 否 |
| **脱敏安全自动修复（`--fix`）** | **是** | 否 | 否 | 否 | 部分 |
| **策略文件与过期基线（`--baseline`）** | **是** | 是（`--baseline`） | 否 | 否 | 否 |
| **内置 MCP 服务器** | **是（4 工具）** | 是（可选） | 否 | 否 | 否 |
| **CI 导出** | **SARIF · HTML · PR Bot** | JSON · SARIF · HTML | JSON | JSON · 表格 | Markdown |
| **开源协议** | **MIT** | Apache-2.0 | Apache-2.0 | Apache-2.0 | MIT |

---

## 2026 全生态实测（117 台真实 MCP 服务器）

我们在严格被动只读模式下（`--timeout 15s`，域名已去重，未启用 `--active-security`）评测了 **117 台真实 MCP 服务器**（从 `131` 候选中筛选，含 **80** 台完整握手服务器：`51` stdio + `29` Streamable HTTP，以及 **37** 台企业级 OAuth 2.1 RFC 9728 端点 / `34` 个唯一域名）：

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/benchmark-2026-light.png">
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/benchmark-2026-dark.png">
    <img alt="mcpsheriff 2026 MCP 生态安全实测报告 — 117 台服务器" src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/benchmark-2026-dark.png" width="96%">
  </picture>
</div>

| 评测分组 | 实测数量 | 严格通过 | CI 通过（`--fail-on high`） | 核心发现 |
| :--- | :---: | :---: | :---: | :--- |
| **完整合规评测（全部）** | `80` | `39` (`48.8%`) | `55` (`68.8%`) | 平均得分 `89.3/100`，`tools/list` 中位延迟：`0.5 ms` (stdio) / `379.1 ms` (HTTP)。 |
| **Stdio 本地服务器** | `51` | `34` (`66.7%`) | `35` (`68.6%`) | Stdio 高危命中：`MCP-PROTO-003` (`9`)、`MCP-PROTO-007` (`4`)、`MCP-PROTO-006` (`4`)、`MCP-PROTO-004` (`3`)。 |
| **公开 Streamable HTTP** | `29` | `5` (`17.2%`) | `20` (`69.0%`) | `MCP-HTTP-001`：`12` 通过、**`0` 高危/严重** Origin 漏洞、`1` 中危 CORS、`15` 低危、`1` 错误；`MCP-HTTP-002` (`8/29`)、`MCP-PROTO-003` (`8/29`)。 |
| **企业级 OAuth 2.1 (`401`)** | `37` | `36` (`97.3%`) | `—` | `36/37` 端点（`33/34` 唯一域名）通过 HTTPS + Origin 校检 + RFC 9728 元数据检查。 |

- **在线交互式排行榜：** [normahubcc.github.io/mcpsheriff](https://normahubcc.github.io/mcpsheriff/)
- **2026 预渲染报告 &amp; PDF：** [state-of-mcp-security-2026](https://normahubcc.github.io/mcpsheriff/state-of-mcp-security-2026/) · [PDF 白皮书](https://github.com/normahubcc/mcpsheriff/blob/main/docs/reports/state-of-mcp-security-2026.pdf)
- **误报率审计：** [docs/FALSE_POSITIVE_AUDIT.md](https://github.com/normahubcc/mcpsheriff/blob/main/docs/FALSE_POSITIVE_AUDIT.md)（`20/20`，`0.0%` 误报率）

---

## CI 与 MCP Server 集成

```json
{
  "mcpServers": {
    "mcpsheriff": {
      "command": "uvx",
      "args": ["mcpsheriff@2.0.3", "mcp-serve"]
    }
  }
}
```

完整 40 条规则文档见 [docs/rules.md](https://github.com/normahubcc/mcpsheriff/blob/main/docs/rules.md) 与 [normahubcc.github.io/mcpsheriff/rules/](https://normahubcc.github.io/mcpsheriff/rules/)；7 个经 CI 语法验证的集成模板见 [examples/](https://github.com/normahubcc/mcpsheriff/tree/main/examples)。

<div align="center">
  <br>
  <sub>由 <a href="https://github.com/normahubcc">Norma (@normahubcc)</a> 开源维护 · 基于 <a href="https://github.com/normahubcc/mcpsheriff/blob/main/LICENSE">MIT 协议</a></sub>
</div>
