<div align="center">

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.png">
  <img alt="mcpsheriff v2.0.0 — 零 LLM 调用的 MCP、Skills、Hooks 与 OAuth 2.1 安全审计器" src="docs/assets/hero-dark.png" width="100%">
</picture>

<br>

[English](README.md) · **简体中文**

<p>
  <strong>面向 Model Context Protocol (MCP) 服务器、IDE 配置、AI Agent Skills 与 Hooks、OAuth 2.1 RFC 9728 端点以及防 Rug-Pull 锁文件的确定性、零 LLM 安全与合规审计工具。</strong>
  <br>
  <sub>由 <a href="https://normahub.cc"><strong>Norma</strong></a> 开源维护 — 统一多模型 AI 网关与 MCP 开发者工具链。</sub>
</p>

<p>
  <a href="https://pypi.org/project/mcpsheriff/"><img src="https://img.shields.io/pypi/v/mcpsheriff?style=for-the-badge&logo=pypi&logoColor=white&color=3B82F6" alt="PyPI Version"></a>
  <a href="https://github.com/normahubcc/mcpsheriff/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/normahubcc/mcpsheriff/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI" alt="CI Status"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/normahubcc/mcpsheriff"><img src="https://img.shields.io/ossf-scorecard/github.com/normahubcc/mcpsheriff?style=for-the-badge&label=OpenSSF%20Scorecard" alt="OpenSSF Scorecard"></a>
  <a href="https://normahubcc.github.io/mcpsheriff/"><img src="https://img.shields.io/badge/Live_Audit_Hub-119_Servers-22C55E?style=for-the-badge&logo=githubpages&logoColor=white" alt="Live Audit Hub"></a>
  <a href="https://github.com/normahubcc/mcpsheriff/pkgs/container/mcpsheriff"><img src="https://img.shields.io/badge/GHCR-v2.0.1-8B5CF6?style=for-the-badge&logo=docker&logoColor=white" alt="GHCR Container"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-64748B?style=for-the-badge" alt="MIT License"></a>
</p>

<p>
  <a href="#快速开始">快速开始</a> ·
  <a href="#为什么选择-mcpsheriff">核心价值</a> ·
  <a href="#工具对比">工具对比</a> ·
  <a href="#2026-全生态实测119-台真实-mcp-服务器">119 服务器实测</a> ·
  <a href="#40-条确定性安全与合规规则">40 条规则</a> ·
  <a href="#ci-与-mcp-server-集成">CI 与集成</a> ·
  <a href="#norma-开源生态">Norma 生态</a> ·
  <a href="https://normahubcc.github.io/mcpsheriff/">在线排行榜</a>
</p>

</div>

> [!NOTE]
> **如果你是 AI 编程助手（Claude Code、Cursor、Codex、OpenCode、Windsurf）：**
> 直接运行 `uvx mcpsheriff scan --json`，无需执行外部代码或配置 API Key，即可在 `< 50ms` 内完成当前工作区
> MCP 配置、Agent Skills 与 Hooks 的静态安全审计。也可将 `mcpsheriff mcp-serve` 注册为只读 MCP 服务器，或加载
> [skills/mcpsheriff/SKILL.md](skills/mcpsheriff/SKILL.md) 与 [CLAUDE.md](CLAUDE.md)。

---

## 为什么选择 mcpsheriff

现代 AI 编程工作区同时加载了 MCP 服务器、Markdown 格式的 `SKILL.md` / `.cursor/rules`、生命周期 Hooks 以及远程
Streamable HTTP 接口。只要出现一处明文 Token、未锁版本的 `npx -y` 命令、隐藏 Unicode 投毒或 `curl | bash`
指令，攻击者即可接管整台开发机。

<table>
  <tr>
    <td width="33%" valign="top">
      <img src="docs/assets/icon-secrets.svg" width="36" height="36" alt="密钥与配置风险">
      <h4>明文凭据与未锁定依赖</h4>
      检测 <code>.mcp.json</code> / <code>claude_desktop_config.json</code> 中的明文密钥、未固定版本的
      <code>npx -y</code> / <code>uvx</code> 供应链入口以及工具描述静默变更（Rug-Pull）。
    </td>
    <td width="33%" valign="top">
      <img src="docs/assets/icon-skills.svg" width="36" height="36" alt="Agent Skills 与 Hooks 风险">
      <h4>恶意 Skills 与高危 Hooks</h4>
      深度审计 <code>SKILL.md</code>、<code>.cursor/rules</code>、<code>CLAUDE.md</code> 和
      <code>settings.json</code> 中的提示词注入、不可见字符、密钥外传以及 <code>Bash(*)</code> 通配自动放行。
    </td>
    <td width="33%" valign="top">
      <img src="docs/assets/icon-http.svg" width="36" height="36" alt="HTTP 与 OAuth 协议风险">
      <h4>协议不合规与 DNS 重绑定</h4>
      在我们对 119 台真实 MCP 服务器的实测中，<strong>54.9%</strong> 未通过严格协议合规检查，
      <strong>61.3%</strong> 的公开 Streamable HTTP 端点缺少 <code>Origin</code> 校验。
    </td>
  </tr>
</table>

**`mcpsheriff v2.0.0`** 在单个离线、确定性工具中解决以上全部问题：

- **40 条确定性规则**：全面覆盖 MCP 协议 (`2026-07-28` / `2025-11-25`)、Streamable HTTP、OAuth 2.1 RFC 9728、
  IDE 配置、AI Skills & Hooks、自定义 YAML 策略与可选 OSV.dev CVE 漏洞查询。
- **零 LLM 调用 & 默认 100% 离线**：绝不将你的配置、Skills 或工具 Schema 发送给任何云端模型；CI 退出码完全可复现
  （`0` 通过、`1` 发现风险、`2` 执行错误）。
- **原生合规映射**：完整内置 **OWASP MCP Top 10**、**MITRE ATLAS** 与 **CWE** 标签，支持终端矩阵、SARIF 2.1.0、
  JSON、Markdown 与单文件离线交互式 HTML 仪表盘（`--html`）。
- **安全自动修复（`--fix --dry-run`）**：自动将明文凭据替换为 `${ENV_VAR}` 占位符，将明文 `http://` 升级为
  `https://`，同时生成 `0600` 权限 `.mcpsheriff.bak` 备份并对 Diff 自动脱敏。
- **内置 MCP 服务器（`mcpsheriff mcp-serve`）与 Claude Code 插件**：通过自身实时协议审计获得 **`100/100 (A+)`**。

---

## 实测演示

<div align="center">
  <img src="docs/assets/demo.gif" alt="mcpsheriff v2.0.0 实时演示：OWASP 扫描矩阵、--fix --dry-run 自动修复与 100/100 A+ 自测" width="96%">
</div>

<br>

通过 `--html report.html` 生成零外部依赖、支持深浅主题切换、规则搜索与 OWASP/ATLAS/CWE 过滤的离线审计报告：

<div align="center">
  <img src="docs/assets/html-dashboard-preview.png" alt="mcpsheriff v2.0.0 离线交互式 HTML 安全仪表盘" width="96%">
</div>

---

## 快速开始

使用 `uvx` 零安装直接运行（推荐）：

```bash
# 1. 静态安全扫描 IDE MCP 配置 + AI Skills + IDE Hooks（默认不执行任何外部代码）
uvx mcpsheriff scan --compliance owasp-mcp

# 2. 预览安全自动修复 Diff（明文密钥 -> ${ENV_VAR}，http:// -> https://）
uvx mcpsheriff scan --fix --dry-run

# 3. 导出离线交互式 HTML 仪表盘 + GitHub Code Scanning 兼容的 SARIF 2.1.0
uvx mcpsheriff scan --html audit.html --sarif results.sarif

# 4. 实时审计 stdio 或 Streamable HTTP MCP 服务器（协议 + OAuth 2.1 + 工具安全）
uvx mcpsheriff run -- uvx mcpsheriff mcp-serve
uvx mcpsheriff run --http https://mcp.example.com/mcp

# 5. 生成并校验 SHA-256 工具指纹锁文件，在 CI 中阻断 Rug-Pull 投毒
uvx mcpsheriff lock --file mcp.lock.json -- python server.py
uvx mcpsheriff verify --file mcp.lock.json -- python server.py
```

### 多渠道安装

| 安装方式 | 命令 |
| :--- | :--- |
| **uvx（零安装）** | `uvx mcpsheriff scan` |
| **一键 Shell 安装** | `curl -fsSL https://normahubcc.github.io/mcpsheriff/install.sh \| sh` |
| **pip / pipx** | `pipx install mcpsheriff` 或 `pip install mcpsheriff` |
| **Homebrew** | `brew install normahubcc/tap/mcpsheriff` |
| **Docker / GHCR** | `docker run --rm -v "$PWD:/work:ro" ghcr.io/normahubcc/mcpsheriff:2.0.1 scan --no-global /work` |
| **GitHub Action** | `uses: normahubcc/mcpsheriff@v2`（内置 SARIF 与 PR 评论机器人） |
| **Claude Code 插件** | `/plugin marketplace add normahubcc/mcpsheriff` |
| **MCP Server 模式** | `mcpsheriff mcp-serve`（stdio 只读 MCP 服务器，提供 4 个安全审计工具） |

---

## 工具对比

| 能力维度 | **mcpsheriff v2.0** | snyk/agent-scan | cisco/mcp-scanner | affaan-m/agentshield | NVIDIA/SkillSpector |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **默认 100% 离线 / 零 LLM API Key** | **是（默认）** | 部分（依赖云端 API） | 可选（LLM 评判） | 部分（Opus 模式） | 静态 + LLM |
| **多 IDE MCP 配置扫描（5+ IDE）** | **是** | 是 | 是 | 部分（仅 Claude） | 否 |
| **AI Skills 与规则扫描（`SKILL.md` 等）** | **是（6 条规则）** | 是 | 是 | 是（Claude） | 是 |
| **IDE Hooks 与通配权限审计** | **是（3 条规则）** | 部分 | 否 | 是 | 否 |
| **MCP 2026-07-28 实时协议合规审计** | **是（22 条规则）** | 否 | 部分 | 否 | 否 |
| **Streamable HTTP Origin 与 RFC 9728** | **是** | 否 | 否 | 否 | 否 |
| **SHA-256 防 Rug-Pull 锁文件** | **是** | 部分 | 否 | 否 | 否 |
| **脱敏安全自动修复（`--fix`）** | **是** | 否 | 否 | 部分 | 否 |
| **自定义 YAML 策略 + 过期基线管理** | **是** | 否 | 否 | 否 | 否 |
| **内置只读 MCP 服务器（`mcp-serve`）** | **是（100/100 A+）** | 否 | 否 | 否 | 否 |
| **SARIF + 离线 HTML + PR 评论机器人** | **是** | JSON | JSON / 表格 | Markdown | JSON / HTML |
| **开源协议** | **MIT** | Apache-2.0 | Apache-2.0 | MIT | Apache-2.0 |

---

## 2026 全生态实测（119 台真实 MCP 服务器）

我们在被动只读模式下实测了 **119 台真实 MCP 服务器**（含 `82` 台完整协议合规实测服务器与 `37` 台企业级 OAuth 2.1
RFC 9728 端点）：

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/benchmark-2026-light.png">
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmark-2026-dark.png">
    <img alt="mcpsheriff 2026 MCP 生态安全实测报告 — 119 台服务器" src="docs/assets/benchmark-2026-dark.png" width="96%">
  </picture>
</div>

| 评测分组 | 实测数量 | 严格通过 | 核心实测发现 |
| :--- | :---: | :---: | :--- |
| **完整合规评测（全部）** | `82` | `37` (`45.1%`) | `45/82` (`54.9%`) 存在协议或安全失败项；平均得分 `87.3/100`。 |
| **Stdio 本地服务器** | `51` | `34` (`66.7%`) | 主要失败项：未知工具错误码不规范（`MCP-PROTO-003`）、stdout 污染（`MCP-PROTO-006`）。 |
| **公开 Streamable HTTP** | `31` | `3` (`9.7%`) | `19/31` (`61.3%`) 接受任意跨域 `Origin` 请求头，存在 DNS 重绑定风险（`MCP-HTTP-001`）。 |
| **企业级 OAuth 2.1 (`401`)** | `37` | `36` (`97.3%`) | `36/37` 正确提供 RFC 9728 受保护资源元数据并实施 `Origin` 防护。 |

- **在线交互式排行榜与文档中心**：[normahubcc.github.io/mcpsheriff](https://normahubcc.github.io/mcpsheriff/)
- **2026 MCP 安全白皮书（PDF）**：[docs/reports/state-of-mcp-security-2026.pdf](docs/reports/state-of-mcp-security-2026.pdf)
- **误报率与精确率实测报告**：[docs/FALSE_POSITIVE_AUDIT.md](docs/FALSE_POSITIVE_AUDIT.md)

---

## 40 条确定性安全与合规规则

运行 `mcpsheriff list-checks` 查看全部 40 条规则、严重等级与 OWASP MCP Top 10 映射，完整修复指南见
[docs/rules.md](docs/rules.md)。

| 类别 | 规则数 | 核心检查项 | OWASP MCP |
| :--- | :---: | :--- | :--- |
| **协议规范 (`MCP-PROTO-001..009`)** | `9` | 握手契约、SEP-986 工具命名、未知工具 `-32602`、stdout 洁净度、错误恢复、延迟与缓存确定性 | `MCP08` |
| **Schema 合规 (`MCP-SCHEMA-001..003`)** | `3` | JSON Schema 合法性、跨 OpenAI/Anthropic/Gemini 兼容性、工具只读/破坏性注解 | `MCP02`, `MCP08` |
| **Streamable HTTP (`MCP-HTTP-001..004`)** | `4` | 跨域 DNS 重绑定 `Origin`、`MCP-Protocol-Version`、`Accept` 协商与会话生命周期 | `MCP07`, `MCP08` |
| **OAuth 2.1 认证 (`MCP-AUTH-001..003`)** | `3` | RFC 9728 元数据、`WWW-Authenticate` 挑战与未认证绕过探测 | `MCP01`, `MCP07` |
| **实时工具安全 (`MCP-SEC-001..004`)** | `4` | 工具描述投毒、不可见字符、跨服务器工具遮蔽、主动注入探测（`--active-security`） | `MCP03`, `MCP05`, `MCP06`, `MCP09` |
| **IDE 配置 (`MCP-CFG-001..005`)** | `5` | 明文密钥、未锁版本 `npx`/`uvx`/`docker`、明文 `http://`、高危 Shell/根目录挂载、重复定义 | `MCP01`, `MCP02`, `MCP04`, `MCP07`, `MCP09` |
| **AI Skills (`MCP-SKILL-001..006`)** | `6` | 提示词注入、`curl \| bash`、敏感文件外传、硬编码密钥、Base64 混淆、非安全源安装 | `MCP01`, `MCP04`, `MCP05`, `MCP06` |
| **IDE Hooks (`MCP-HOOK-001..003`)** | `3` | Hook 命令注入、`Bash(*)` / `bypassPermissions` 通配放行、`/tmp` 或远程脚本执行 | `MCP02`, `MCP04`, `MCP05` |
| **供应链与策略 (`MCP-SUPPLY-001`, `MCP-POLICY-001`)** | `2` | 可选 OSV.dev 批量 CVE 查询（`--check-cve`）与企业自定义 YAML 策略（`--rules`） | `MCP02`, `MCP04`, `MCP07` |
| **防 Rug-Pull 锁文件 (`verify`)** | `1` | 工具、输入 Schema、描述、Prompts 与 Resources 的 SHA-256 漂移检测 | `MCP03`, `MCP04`, `MCP08` |

---

## CI 与 MCP Server 集成

查看 [examples/](examples/) 中的 7 个开箱即用示例（GitHub Actions + PR 评论机器人、GitLab CI、pre-commit、企业级 YAML
策略、过期基线、安全 Claude Code Hook、离线演示工作区）。

```yaml
# .github/workflows/mcp-security.yml
- uses: normahubcc/mcpsheriff@v2
  with:
    mode: scan
    args: '--no-global --compliance owasp-mcp'
    comment-pr: 'true'
    upload-sarif: 'true'
    fail-on: high
```

```json
// Claude Code / Cursor / OpenCode MCP 配置
{
  "mcpServers": {
    "mcpsheriff": {
      "command": "uvx",
      "args": ["mcpsheriff@2.0.1", "mcp-serve"]
    }
  }
}
```

---

## Norma 开源生态

`mcpsheriff` 由 [Norma](https://normahub.cc)（`normahub.cc`）团队开源维护。如果你在离线安全审计之外还需要统一的多模型路由或即装即用的 MCP 工具：

| 项目 | 定位与能力 | 相关链接 |
| :--- | :--- | :--- |
| **Norma 网关** | 统一 OpenAI 兼容多模型 API 网关（`https://api.normahub.cc/v1`），一站接入前沿闭源与开源模型 | [normahub.cc](https://normahub.cc) · [文档](https://normahub.cc/docs) · [模型库](https://normahub.cc/models) |
| **`@normahub/mcp-server`** | 官方多模型推理与成本对比 MCP 服务器 — 已通过 `mcpsheriff` **`100/100 (A+)`** 合规验证 | [GitHub](https://github.com/normahubcc/mcp-server-normahub) · [接入指南](https://normahub.cc/guides) |
| **`normahub-vscode-extension`** | 面向 VS Code / Cursor 的多模型 AI 编程助手与并排对比扩展 | [GitHub](https://github.com/normahubcc/normahub-vscode-extension) |
| **`mcpsheriff`** | 零 LLM 调用的 MCP、Skills、Hooks 与 OAuth 2.1 安全审计器（本仓库） | [在线排行榜](https://normahubcc.github.io/mcpsheriff/) · [PyPI](https://pypi.org/project/mcpsheriff/) |

---

## 参与贡献与开源协议

欢迎提交新规则、误报案例与社区基准测试！详见 [CONTRIBUTING.md](CONTRIBUTING.md)、[ROADMAP.md](ROADMAP.md)、
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) 与 [SECURITY.md](SECURITY.md)。本项目基于 [MIT](LICENSE) 协议开源。

<div align="center">
  <br>
  <sub>由 <a href="https://normahub.cc">Norma</a>（<a href="https://github.com/normahubcc">@normahubcc</a>）精心构建 · 基于 <a href="LICENSE">MIT 协议</a>开源</sub>
</div>
