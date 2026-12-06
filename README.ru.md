<div align="center">

<h1>mcpsheriff</h1>

[English](https://github.com/normahubcc/mcpsheriff/blob/main/README.md) · **Русский** · [简体中文](https://github.com/normahubcc/mcpsheriff/blob/main/README.zh-CN.md)

<p>
  <strong>Детерминированный Zero-LLM сканер безопасности и соответствия спецификации для MCP-серверов, конфигураций IDE, AI Skills и Hooks, OAuth 2.1 RFC 9728 эндпоинтов и SHA-256 lock-файлов против rug-pull атак.</strong>
  <br>
  <sub>Open-source проект (MIT) от команды <a href="https://normahub.cc/?utm_source=github&utm_medium=readme_ru&utm_campaign=mcpsheriff"><strong>Norma</strong></a> (<a href="https://github.com/normahubcc">@normahubcc</a>).</sub>
</p>

<p>
  <a href="https://pypi.org/project/mcpsheriff/"><img src="https://img.shields.io/pypi/v/mcpsheriff?style=flat-square&logo=pypi&logoColor=white&color=3B82F6" alt="PyPI Version"></a>
  <a href="https://github.com/normahubcc/mcpsheriff/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/normahubcc/mcpsheriff/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI Status"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/normahubcc/mcpsheriff"><img src="https://img.shields.io/ossf-scorecard/github.com/normahubcc/mcpsheriff?style=flat-square&label=OpenSSF%20Scorecard" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/normahubcc/mcpsheriff/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-64748B?style=flat-square" alt="MIT License"></a>
</p>

<p>
  <a href="#быстрый-старт">Быстрый старт</a> ·
  <a href="#почему-mcpsheriff">Возможности</a> ·
  <a href="#сравнение-инструментов">Сравнение</a> ·
  <a href="#аудит-117-живых-mcp-серверов-2026">Аудит 117 серверов</a> ·
  <a href="#ограничения-и-non-goals">Ограничения</a> ·
  <a href="#экосистема-norma">Экосистема Norma</a>
</p>

</div>

## Быстрый старт

```bash
# Статический аудит MCP-конфигов, Skills и Hooks (без запуска стороннего кода и без LLM)
uvx mcpsheriff scan --compliance owasp-mcp
```

<div align="center">
  <img src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/demo.gif" alt="Демо mcpsheriff v2.0.3: офлайн-сканирование, OWASP MCP Top 10, автофикс и проверка lock-файла" width="96%">
</div>

```bash
# Предпросмотр безопасного автофикса (секреты -> ${ENV_VAR}, http -> https)
uvx mcpsheriff scan --fix --dry-run

# Генерация офлайн HTML-дашборда и SARIF 2.1.0 для GitHub Code Scanning
uvx mcpsheriff scan --html audit.html --sarif results.sarif

# Аудит живого stdio или Streamable HTTP MCP-сервера (протокол + OAuth 2.1 + безопасность)
uvx mcpsheriff run -- python server.py
uvx mcpsheriff run --http https://mcp.example.com/mcp

# Фиксация SHA-256 хешей инструментов, схем, промптов и инструкций (lockfile v3)
uvx mcpsheriff lock --file mcp.lock.json -- python server.py
uvx mcpsheriff verify --file mcp.lock.json -- python server.py
```

> **Используете AI-агента (Claude Code, Cursor, Codex, OpenCode, Windsurf)?**
> Запустите `uvx mcpsheriff scan --no-global --json -`, чтобы получить структурированный JSON в `stdout` (`~1–2 мс` движок, `~130 мс` тёплый запуск CLI) — без выполнения стороннего кода и без API-ключей. Также можно подключить `mcpsheriff mcp-serve` (изолированный по рабочей директории read-only MCP-сервер) или загрузить [skills/mcpsheriff/SKILL.md](https://github.com/normahubcc/mcpsheriff/blob/main/skills/mcpsheriff/SKILL.md) и [CLAUDE.md](https://github.com/normahubcc/mcpsheriff/blob/main/CLAUDE.md).

---

## Почему mcpsheriff

Современные AI-воркспейсы объединяют сторонние MCP-серверы, markdown-инструкции `SKILL.md` / `.cursor/rules`, lifecycle-хуки и удалённые Streamable HTTP эндпоинты. Один утекший токен в `.mcp.json`, непинированный `npx -y`, отравленный skill-файл или разрешение `Bash(*)` дают атакующему полный доступ к рабочей станции.

<table>
  <tr>
    <td width="33%" valign="top">
      <img src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/icon-secrets.svg" width="36" height="36" alt="Secrets and Config Risk">
      <h4>Секреты и непинированные раннеры</h4>
      Токены в открытом виде в <code>.mcp.json</code> / <code>claude_desktop_config.json</code>, запуск <code>npx -y</code> / <code>uvx</code> без фиксации версии и скрытый rug-pull дрейф схем при обновлениях.
    </td>
    <td width="33%" valign="top">
      <img src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/icon-skills.svg" width="36" height="36" alt="Agent Skills and Hooks Risk">
      <h4>Отравленные Skills и wildcard-хуки</h4>
      Промпт-инъекции, невидимый bidi-Unicode, цепочки эксфильтрации, обфусцированные команды и правила вроде <code>Bash(*)</code> в <code>SKILL.md</code>, <code>.cursor/rules</code> и <code>settings.json</code>.
    </td>
    <td width="33%" valign="top">
      <img src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/icon-http.svg" width="36" height="36" alt="HTTP and OAuth Conformance Risk">
      <h4>Ошибки протокола и HTTP/OAuth</h4>
      Среди 80 полностью проверенных живых серверов <strong>51.2%</strong> (`41/80`) провалили хотя бы одну строгую проверку, тогда как <strong>97.3%</strong> (`36/37` эндпоинтов; `33/34` уник. доменов) корпоративных OAuth 2.1 серверов корректно отдали RFC 9728.
    </td>
  </tr>
</table>

- **40 детерминированных правил** (+ диагностика парсинга `MCP-CFG-000`): протокол MCP (`2026-07-28` / `2025-11-25`), Streamable HTTP (`MCP-HTTP-001..006`), OAuth 2.1 RFC 9728 (`MCP-AUTH-001`), конфиги 7 IDE, AI Skills и Hooks, кастомные YAML-политики и опциональная проверка CVE через OSV.dev.
- **Zero-LLM и 100% офлайн по умолчанию:** конфиги, ключи и промпты никогда не покидают машину; детерминированные коды возврата для CI (`0` — чисто, `1` — есть проблемы выше порога, `2` — ошибка запуска).
- **Встроенный маппинг на OWASP MCP Top 10, MITRE ATLAS и CWE** во всех security-форматах: таблица в терминале, JSON, SARIF 2.1.0, Markdown и интерактивный однофайловый HTML-отчёт (`--html`).
- **Безопасный автофикс (`--fix --dry-run`):** заменяет открытые токены (`MCP-CFG-001`) на `${ENV_VAR}` и переводит удалённый `http://` (`MCP-CFG-003`) на `https://` с атомарными бэкапами `.mcpsheriff.bak` (`0600`) и маскированием секретов в diff.
- **Встроенный MCP-сервер (`mcpsheriff mcp-serve`):** предоставляет 4 read-only инструмента аудита с изоляцией по workspace (`audit_local_configs`, `audit_mcp_server`, `audit_skill_file`, `list_security_rules`); запуск подпроцессов, чтение глобальных конфигов и приватные IP отключены без явного opt-in.

<div align="center">
  <img src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/html-dashboard-preview.png" alt="Офлайн HTML-отчёт mcpsheriff v2.0.3 в светлой и тёмной темах" width="96%">
</div>

### Способы установки

| Способ | Команда / Источник |
| :--- | :--- |
| **uvx (без установки)** | `uvx mcpsheriff scan` |
| **pipx / pip** | `pipx install mcpsheriff` или `pip install mcpsheriff` |
| **Homebrew** | `brew install normahubcc/tap/mcpsheriff` |
| **Скрипт-установщик (`SHA256SUMS`)** | `curl -fsSLO https://normahubcc.github.io/mcpsheriff/install.sh && less install.sh && sh install.sh --version 2.0.3` |
| **Бинарники + SLSA + SHA256SUMS** | Linux (`x64`, `arm64`), macOS (`arm64`), Windows (`x64`) в [GitHub Releases](https://github.com/normahubcc/mcpsheriff/releases/tag/v2.0.3) |
| **Docker / GHCR** | `docker run --rm -v "$PWD:/workspace:ro" ghcr.io/normahubcc/mcpsheriff:2.0.3 scan --no-global /workspace` |
| **GitHub Action** | `uses: normahubcc/mcpsheriff@v2` (изолированный venv + SARIF + PR-комментарии) |
| **Плагин Claude Code** | `/plugin marketplace add normahubcc/mcpsheriff` затем `/plugin install mcpsheriff@normahub-mcpsheriff` (нужен `uv`/`uvx`) |
| **Режим MCP-сервера** | `mcpsheriff mcp-serve` (`audit_local_configs`, `audit_mcp_server`, `audit_skill_file`, `list_security_rules`) |

---

## Сравнение инструментов

`mcpsheriff` дополняет облачные и LLM-ориентированные сканеры как быстрый, воспроизводимый air-gapped CI gate и живой аудитор MCP wire-протокола:

| Возможность | **mcpsheriff v2.0.3** | NVIDIA/SkillSpector | snyk/agent-scan | cisco/mcp-scanner | affaan-m/agentshield |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Zero-LLM / офлайн по умолчанию** | **Да (100% офлайн)** | Статика + LLM (опц.) | Облачный API | LLM / VT (опц.) | Opus (опц.) |
| **Живой MCP-протокол (`2026-07-28`)** | **Да (23 правила)** | Нет | Нет | Частично | Нет |
| **HTTP Origin и OAuth 2.1 RFC 9728** | **Да** | Нет | Нет | Нет | Нет |
| **AI Skills (`SKILL.md`, `.cursor/rules`)** | **Да (6 правил)** | Да | Да | Да (YARA/LLM) | Да (Claude) |
| **Конфиги IDE (7 клиентов)** | **Да (6 правил)** | Нет | Да | Да | Частично (Claude) |
| **Хуки IDE и wildcard-права** | **Да (3 правила)** | Нет | Частично | Нет | Да |
| **SHA-256 lock-файлы (`lock`/`verify` v3)** | **Да (SHA-256)** | Нет | Частично (pinning) | Нет | Нет |
| **Безопасный `--fix` с бэкапом `0600`** | **Да** | Нет | Нет | Нет | Частично |
| **Политики и временный `--baseline`** | **Да** | Да (`--baseline`) | Нет | Нет | Нет |
| **Встроенный MCP-сервер** | **Да (4 инструмента)** | Да (опц.) | Нет | Нет | Нет |
| **CI-экспорты** | **SARIF · HTML · PR Bot** | JSON · SARIF · HTML | JSON | JSON · Таблица | Markdown |
| **Лицензия** | **MIT** | Apache-2.0 | Apache-2.0 | Apache-2.0 | MIT |

---

## Аудит 117 живых MCP-серверов (2026)

Мы прогнали `mcpsheriff` в строго пассивном режиме (`--timeout 15s`, с дедупликацией доменов, без `--active-security`) по **117 реальным публичным MCP-серверам** (из `131` кандидата): **80** серверов с завершённым handshake (`51` stdio + `29` Streamable HTTP без ключа) и **37** корпоративных OAuth 2.1 RFC 9728 эндпоинтов (`34` уникальных домена).

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/benchmark-2026-light.png">
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/benchmark-2026-dark.png">
    <img alt="mcpsheriff 2026 Live Ecosystem Audit — 117 живых MCP-серверов" src="https://raw.githubusercontent.com/normahubcc/mcpsheriff/main/docs/assets/benchmark-2026-dark.png" width="96%">
  </picture>
</div>

| Когорта | Проверено | Строгий проход | CI проход (`--fail-on high`) | Ключевой результат |
| :--- | :---: | :---: | :---: | :--- |
| **Полное соответствие (Все)** | `80` | `39` (`48.8%`) | `55` (`68.8%`) | Средний балл `89.3/100`; медиана `tools/list`: `0.5 ms` (stdio), `379.1 ms` (HTTP). |
| **Stdio серверы (npm + PyPI)** | `51` | `34` (`66.7%`) | `35` (`68.6%`) | `high`-ошибки stdio: `MCP-PROTO-003` (`9`), `MCP-PROTO-007` (`4`), `MCP-PROTO-006` (`4`), `MCP-PROTO-004` (`3`). |
| **Публичный Streamable HTTP** | `29` | `5` (`17.2%`) | `20` (`69.0%`) | `MCP-HTTP-001`: `12` ок, **`0` crit/high** Origin-багов, `1` medium CORS-блок, `15` low, `1` ошибка; `MCP-HTTP-002`: `8/29`; `MCP-PROTO-003`: `8/29`. |
| **Enterprise OAuth 2.1 (`401`)** | `37` | `36` (`97.3%`) | `—` | `36/37` эндпоинтов (`33/34` уник. доменов) проходят HTTPS + `Origin` + RFC 9728. |

- **Интерактивный хаб и лидерборд:** [normahubcc.github.io/mcpsheriff](https://normahubcc.github.io/mcpsheriff/)
- **Веб-отчёт 2026:** [normahubcc.github.io/mcpsheriff/state-of-mcp-security-2026/](https://normahubcc.github.io/mcpsheriff/state-of-mcp-security-2026/)
- **Whitepaper (PDF):** [docs/reports/state-of-mcp-security-2026.pdf](https://github.com/normahubcc/mcpsheriff/blob/main/docs/reports/state-of-mcp-security-2026.pdf)
- **Оценка ложных срабатываний (`evals/`):** [docs/FALSE_POSITIVE_AUDIT.md](https://github.com/normahubcc/mcpsheriff/blob/main/docs/FALSE_POSITIVE_AUDIT.md) (`20/20`, `0.0%` FPR)
- **Сырой датасет:** [benchmarks/ecosystem-audit-2026/](https://github.com/normahubcc/mcpsheriff/tree/main/benchmarks/ecosystem-audit-2026)

---

## Встроенный MCP-сервер и CI

Подключите `mcpsheriff` в Claude Code, Cursor, OpenCode или Windsurf как изолированный read-only MCP-сервер с 4 инструментами (`audit_local_configs`, `audit_mcp_server`, `audit_skill_file`, `list_security_rules`):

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

Для CI/CD используйте готовый GitHub Action (`normahubcc/mcpsheriff@v2`) с выгрузкой SARIF в GitHub Code Scanning и PR-ботом, а также каталог всех 40 правил в [docs/rules.md](https://github.com/normahubcc/mcpsheriff/blob/main/docs/rules.md) и [normahubcc.github.io/mcpsheriff/rules/](https://normahubcc.github.io/mcpsheriff/rules/).

---

## Ограничения и Non-Goals

- **Без семантического LLM-анализа и межпроцедурного taint-анализа:** `mcpsheriff` принципиально не обращается к LLM и работает детерминированно (`~1–2 мс` движок статики). Он находит утечки секретов, непинированные раннеры, баги HTTP/OAuth и известные паттерны инъекций/хуков, но не заменяет ручное ревью сложной обфусцированной логики.
- **Не заменяет runtime-песочницу или eBPF-изоляцию:** сканер проверяет конфиги, skills, hooks и wire-протокол до запуска или в CI, но не ограничивает syscalls и исходящий трафик уже запущенного процесса на уровне ОС.
- **Флаг `--active-security` — строго opt-in:** активные проверки (`MCP-SEC-003` на path traversal) отключены по умолчанию в `run`, `mcp-serve` и при аудите 117 публичных серверов; включайте их только для серверов, на тестирование которых у вас есть разрешение.
- **Границы eval-корпуса:** `0.0%` FPR (`20/20`) измерен на встроенном наборе `evals/`; при наличии специфических внутренних скиллов или кастомных обёрток используйте `--baseline` или `--rules`.

---

## Экосистема Norma

`mcpsheriff` развивается командой [**Norma**](https://normahub.cc/?utm_source=github&utm_medium=readme_ru&utm_campaign=mcpsheriff) как открытый MIT-стандарт для безопасной работы с AI-агентами и MCP-инфраструктурой.

- **[Norma — единый AI API-шлюз](https://normahub.cc/?utm_source=github&utm_medium=readme_ru&utm_campaign=mcpsheriff)** — один API-ключ и унифицированный биллинг для Claude, GPT, Gemini и десятков других моделей.
- **[Документация Norma](https://normahub.cc/docs?utm_source=github&utm_medium=readme_ru&utm_campaign=mcpsheriff)** и **[каталог моделей](https://normahub.cc/models?utm_source=github&utm_medium=readme_ru&utm_campaign=mcpsheriff)** — быстрый старт для OpenAI-совместимых SDK, MCP и агентных фреймворков.
- **[`@normahub/mcp-server`](https://github.com/normahubcc/mcp-server-normahub)** — официальный MCP-сервер Norma (мульти-модельный чат, сравнение ответов, оценка стоимости и генерация изображений).
- **[Norma VS Code Extension](https://github.com/normahubcc/normahub-vscode-extension)** — интеграция моделей Norma и контроля затрат прямо в редакторе.

---

<div align="center">
  <br>
  <sub>Поддерживается командой <a href="https://normahub.cc/?utm_source=github&utm_medium=readme_ru&utm_campaign=mcpsheriff">Norma</a> (<a href="https://github.com/normahubcc">@normahubcc</a>) · Лицензия <a href="https://github.com/normahubcc/mcpsheriff/blob/main/LICENSE">MIT</a></sub>
</div>
