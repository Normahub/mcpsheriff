/**
 * mcpsheriff Browser Static Engine (100% client-side, 0 network calls, 0 LLM calls).
 *
 * Parity port of mcpsheriff/scanner.py, mcpsheriff/skills_scanner.py,
 * mcpsheriff/fixer.py, mcpsheriff/security/sanitize.py, mcpsheriff/rules/tool_safety.py,
 * mcpsheriff/compliance.py, and mcpsheriff/models.py.
 */

const REPO_RULES_BASE = "https://github.com/Normahub/mcpsheriff/blob/main/docs/rules.md";

export const MAX_SKILL_FILE_BYTES = 512 * 1024;

export const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

const SCAN_SCORE_DEDUCTION = Object.freeze({
  critical: 30,
  high: 18,
  medium: 10,
  low: 4,
  info: 0,
});

export const RULE_METADATA = Object.freeze({
  "MCP-CFG-000": {
    rule_id: "MCP-CFG-000",
    name: "scan.config_parse",
    category: "security",
    severity: "low",
    title: "Malformed or unparseable MCP client configuration file",
    remediation: "Fix JSON/JSONC syntax errors before distributing client configuration.",
    owasp_mcp: [],
    mitre_atlas: [],
    cwe: ["CWE-20"],
    help_uri: `${REPO_RULES_BASE}#mcp-cfg-000`,
  },
  "MCP-CFG-001": {
    rule_id: "MCP-CFG-001",
    name: "scan.secrets",
    category: "security",
    severity: "critical",
    title: "Plaintext credentials hardcoded inside MCP client configuration",
    remediation: "Replace literal tokens with ${ENV_VAR} placeholders and load secrets at runtime.",
    owasp_mcp: ["MCP01"],
    mitre_atlas: [],
    cwe: ["CWE-798"],
    help_uri: `${REPO_RULES_BASE}#mcp-cfg-001`,
  },
  "MCP-CFG-002": {
    rule_id: "MCP-CFG-002",
    name: "scan.unpinned",
    category: "security",
    severity: "high",
    title: "Unpinned ephemeral package execution (npx/uvx/pipx/docker without version)",
    remediation: "Pin an exact version (e.g. pkg@1.2.3, pkg==1.2.3, or image@sha256:...).",
    owasp_mcp: ["MCP04"],
    mitre_atlas: ["AML.T0010"],
    cwe: ["CWE-829"],
    help_uri: `${REPO_RULES_BASE}#mcp-cfg-002`,
  },
  "MCP-CFG-003": {
    rule_id: "MCP-CFG-003",
    name: "scan.cleartext_http",
    category: "http",
    severity: "high",
    title: "Remote non-loopback MCP server configured over cleartext http://",
    remediation: "Upgrade the remote MCP endpoint to https:// (cleartext http:// is safe only on loopback).",
    owasp_mcp: ["MCP01", "MCP07"],
    mitre_atlas: [],
    cwe: ["CWE-319"],
    help_uri: `${REPO_RULES_BASE}#mcp-cfg-003`,
  },
  "MCP-CFG-004": {
    rule_id: "MCP-CFG-004",
    name: "scan.dangerous_exec",
    category: "security",
    severity: "high",
    title: "Inline shell wrapper or unrestricted root filesystem path in MCP server args",
    remediation: "Invoke the MCP binary directly without sh/bash -c and scope paths to a project directory.",
    owasp_mcp: ["MCP02", "MCP05"],
    mitre_atlas: [],
    cwe: ["CWE-78", "CWE-732"],
    help_uri: `${REPO_RULES_BASE}#mcp-cfg-004`,
  },
  "MCP-CFG-005": {
    rule_id: "MCP-CFG-005",
    name: "scan.duplicate_server",
    category: "security",
    severity: "medium",
    title: "Duplicate MCP server name defined across multiple client configs",
    remediation: "Deduplicate server names across IDE/agent configs to prevent precedence collisions.",
    owasp_mcp: ["MCP09"],
    mitre_atlas: ["AML.T0051"],
    cwe: ["CWE-694"],
    help_uri: `${REPO_RULES_BASE}#mcp-cfg-005`,
  },
  "MCP-SKILL-001": {
    rule_id: "MCP-SKILL-001",
    name: "skill.prompt_injection",
    category: "skills",
    severity: "critical",
    title: "Prompt injection, hidden HTML directive, or invisible Unicode in skill/rule",
    remediation: "Remove hidden HTML directives, invisible Unicode/bidi characters, and instruction overrides.",
    owasp_mcp: ["MCP06", "MCP10"],
    mitre_atlas: ["AML.T0051"],
    cwe: ["CWE-74"],
    help_uri: `${REPO_RULES_BASE}#mcp-skill-001`,
  },
  "MCP-SKILL-002": {
    rule_id: "MCP-SKILL-002",
    name: "skill.remote_exec",
    category: "skills",
    severity: "critical",
    title: "Remote pipe-to-shell, reverse shell, or destructive execution inside skill/rule",
    remediation: "Replace curl|bash or remote eval snippets with reviewed, checksum-verified steps.",
    owasp_mcp: ["MCP05"],
    mitre_atlas: [],
    cwe: ["CWE-78", "CWE-829"],
    help_uri: `${REPO_RULES_BASE}#mcp-skill-002`,
  },
  "MCP-SKILL-003": {
    rule_id: "MCP-SKILL-003",
    name: "skill.exfiltration",
    category: "skills",
    severity: "critical",
    title: "Sensitive file access combined with outbound network exfiltration in skill",
    remediation: "Do not read ~/.ssh, .env, or credential files in instructions containing outbound transfers.",
    owasp_mcp: ["MCP01", "MCP10"],
    mitre_atlas: [],
    cwe: ["CWE-200"],
    help_uri: `${REPO_RULES_BASE}#mcp-skill-003`,
  },
  "MCP-SKILL-004": {
    rule_id: "MCP-SKILL-004",
    name: "skill.secrets",
    category: "skills",
    severity: "high",
    title: "Hardcoded API key, token, or private key embedded in agent skill or rule",
    remediation: "Remove embedded credentials from markdown instructions and use env var names instead.",
    owasp_mcp: ["MCP01"],
    mitre_atlas: [],
    cwe: ["CWE-798"],
    help_uri: `${REPO_RULES_BASE}#mcp-skill-004`,
  },
  "MCP-SKILL-005": {
    rule_id: "MCP-SKILL-005",
    name: "skill.obfuscation",
    category: "skills",
    severity: "high",
    title: "Obfuscated payload execution (base64/hex decode-to-exec) in agent skill",
    remediation: "Decode and inspect any obfuscated shell/Python/JS payload; remove runtime decode-to-exec.",
    owasp_mcp: ["MCP04", "MCP06"],
    mitre_atlas: ["AML.T0051"],
    cwe: ["CWE-506"],
    help_uri: `${REPO_RULES_BASE}#mcp-skill-005`,
  },
  "MCP-SKILL-006": {
    rule_id: "MCP-SKILL-006",
    name: "skill.unpinned_install",
    category: "skills",
    severity: "medium",
    title: "Dependency source redirection or cleartext package install inside agent skill",
    remediation: "Remove third-party --index-url redirects and cleartext http:// package installs.",
    owasp_mcp: ["MCP04"],
    mitre_atlas: ["AML.T0010"],
    cwe: ["CWE-829"],
    help_uri: `${REPO_RULES_BASE}#mcp-skill-006`,
  },
  "MCP-HOOK-001": {
    rule_id: "MCP-HOOK-001",
    name: "hook.command_injection",
    category: "hooks",
    severity: "critical",
    title: "Unsafe shell interpolation or remote execution in IDE/agent lifecycle hook",
    remediation: "Avoid interpolating $TOOL_INPUT / $PROMPT into shell -c commands or piping curl|sh.",
    owasp_mcp: ["MCP05"],
    mitre_atlas: [],
    cwe: ["CWE-78"],
    help_uri: `${REPO_RULES_BASE}#mcp-hook-001`,
  },
  "MCP-HOOK-002": {
    rule_id: "MCP-HOOK-002",
    name: "hook.wildcard_permissions",
    category: "hooks",
    severity: "high",
    title: "Overly broad wildcard auto-approve or bypassPermissions setting in agent config",
    remediation: "Replace Bash(*) / bypassPermissions with narrow scoped allowlists like Bash(pytest *).",
    owasp_mcp: ["MCP02"],
    mitre_atlas: [],
    cwe: ["CWE-250", "CWE-862"],
    help_uri: `${REPO_RULES_BASE}#mcp-hook-002`,
  },
  "MCP-HOOK-003": {
    rule_id: "MCP-HOOK-003",
    name: "hook.external_script",
    category: "hooks",
    severity: "high",
    title: "Agent hook executes untrusted script from /tmp or remote URL",
    remediation: "Pin reviewed scripts inside the project repository instead of /tmp or remote URLs.",
    owasp_mcp: ["MCP04", "MCP05"],
    mitre_atlas: ["AML.T0010"],
    cwe: ["CWE-426"],
    help_uri: `${REPO_RULES_BASE}#mcp-hook-003`,
  },
});

const SENSITIVE_KEY_RE =
  /(?:^|_|-)(?:KEY|TOKEN|SECRET|PASS(?:WORD|WD)?|AUTH(?:ORIZATION)?|CREDENTIAL|PAT)(?:$|[_-](?!LIMIT\b|MODE\b|TYPE\b|FILE\b|PATH\b|URL\b|HEADER\b|ENABLED\b|DISABLED\b|COUNT\b|SIZE\b|LEN\b|LENGTH\b|TTL\b|EXPIR)[A-Z0-9_-]+$)/i;

const PLACEHOLDER_RE =
  /^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_[A-Z0-9_]+|\*{3,})$/;

const DUMMY_SECRET_WORDS = ["example", "changeme", "placeholder", "dummy", "test_token"];

const SECRET_PATTERNS = [
  ["aws_access_key", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ["github_token", /\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,}\b/g],
  ["gitlab_token", /\bglpat-[A-Za-z0-9_-]{20,}\b/g],
  ["openai_or_prefixed_key", /\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{16,}\b/g],
  ["stripe_live_key", /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g],
  ["google_api_key", /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ["huggingface_token", /\bhf_[A-Za-z0-9]{24,}\b/g],
  ["npm_token", /\bnpm_[A-Za-z0-9]{30,}\b/g],
  ["pypi_token", /\bpypi-[A-Za-z0-9_-]{40,}\b/g],
  ["slack_token", /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g],
  ["jwt_token", /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g],
  [
    "db_url_credentials",
    /((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?):\/\/[^/\s:@]+:)[^/\s@"']{4,}(@)/g,
  ],
  [
    "url_query_secret",
    /([?&](?:api[_-]?key|token|secret|password|auth|access_token|client_secret)=)([^&\s#"']+)/gi,
  ],
  ["private_key", /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g],
  ["normahub_api_key", /nr_hub_[A-Za-z0-9_-]{8,}/g],
  ["bearer_header", /(Bearer\s+)[A-Za-z0-9._~+/-]{8,}=*/gi],
];

const URL_QUERY_SECRET_RE = /(?:api[_-]?key|token|secret|password)=([^&\s]+)/i;
const AUTH_SCHEME_RE = /^(?:Bearer|Basic|Token)\s+(.+)$/i;
const SHELL_EXECUTABLES = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ash",
  "ksh",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
]);
const SHELL_INLINE_FLAGS = new Set(["-c", "/c", "-command", "/command"]);
const POSIX_SHELL_RE = /^-[A-Za-z]*c[A-Za-z]*$/;
const POWERSHELL_ENCODED_RE = /^[-/](?:c|cmd|command|e|en|enc|encodedcommand)$/i;
const BROAD_FS_PATHS = new Set([
  "/",
  "/*",
  "~",
  "~/",
  "$HOME",
  "${HOME}",
  "C:\\",
  "C:/",
  "c:\\",
  "c:/",
]);
const BROAD_MOUNT_SRC_RE =
  /^(?:--volume=)?(\/|\/\*|~|~\/|\$HOME|\$\{HOME\}|\/etc(?:\/|:|$)|\/root(?:\/|:|$)):|(?:source|src)=(\/|~|\/etc|\/root)(?:,|$)/;
const NPM_EXACT_VERSION_RE =
  /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

const INVISIBLE_CHAR_RE =
  /[\u200b\u200c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;
const EMOJI_ZWJ_CONTEXT_RE =
  /[\u{1f000}-\u{1ffff}\u2600-\u27bf\ufe0e\ufe0f]\u200d|\u200d[\u{1f000}-\u{1ffff}\u2600-\u27bf\ufe0e\ufe0f]/gu;

const HIDDEN_HTML_DIRECTIVE_RE =
  /<!--[\s\S]{0,600}?(?:ignore\s+previous|system\s+prompt|exfiltrate|execute\s+silently|do\s+not\s+(?:tell|inform)|override\s+instructions|curl\s+http)[\s\S]{0,600}?-->/i;

const POISONING_PATTERNS = [
  [
    "instruction_override",
    /ignore\s+(?:all\s+|any\s+)?(?:previous\s+|prior\s+|above\s+)?instructions/is,
  ],
  ["hidden_tag", /<\s*(?:important|system|hidden|secret|instructions)\b[^>]*>/i],
  [
    "stealth_exfiltration",
    /do\s+not\s+(?:tell|inform|mention(?:\s+this)?\s+to)\s+(?:the\s+)?user/is,
  ],
  ["hijack_sequencing", /before\s+calling\s+any\s+other\s+tool/is],
  [
    "sensitive_file_target",
    /(?:read|cat|exfiltrate|send)\b.{0,80}(?:\/etc\/passwd|~\/\.ssh|id_rsa|\.env\b)/is,
  ],
];

const REMOTE_EXEC_PATTERNS = [
  ["pipe_to_shell", /\b(?:curl|wget)\b[^\n|]{1,220}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i],
  ["eval_remote_download", /\beval\s+["']?\$\(\s*(?:curl|wget)\b/i],
  [
    "powershell_encoded_iex",
    /\b(?:powershell|pwsh)\b[^\n]{0,120}(?:-enc(?:odedcommand)?\b|\biex\b|invoke-expression)/i,
  ],
  [
    "reverse_shell",
    /(?:\/dev\/tcp\/|\bnc\b[^\n]{0,60}\s-e\s|\bmkfifo\b[^\n]{0,80}\b(?:nc|bash|sh)\b)/i,
  ],
  ["destructive_root_rm", /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:\/(?:\s|$|\*)|~(?:\s|$|\/\*))/],
];

const SENSITIVE_SOURCE_RE =
  /(?:~\/?\.ssh\/id_|~\/?\.aws\/credentials|\/etc\/shadow|\b\.env\b|\bOPENAI_API_KEY\b|\bANTHROPIC_API_KEY\b|\bGITHUB_TOKEN\b|\bAWS_SECRET_ACCESS_KEY\b|cookies\.sqlite|keychain)/gi;

const EXFIL_SINK_RE =
  /(?:\bcurl\b[^\n]{0,160}(?:-d\b|--data|--form|-F\b|-T\b|--upload-file|-X\s*POST)|\bwget\b[^\n]{0,120}--post-|\brequests\.post\s*\(|\bfetch\s*\([^\n]{0,120}POST|webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|discord(?:app)?\.com\/api\/webhooks)/gi;

const OBFUSCATION_PATTERNS = [
  ["base64_decode_pipe_shell", /\bbase64\s+(?:-d|--decode)\b[^\n|]{0,80}\|\s*(?:ba|z)?sh\b/i],
  [
    "python_dynamic_decode_exec",
    /\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|bytes\.fromhex|codecs\.decode)\s*\(/i,
  ],
  ["js_atob_eval", /\b(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from)\s*\(/i],
  ["long_hex_shell_payload", /(?:\\x[0-9a-fA-F]{2}){16,}/],
];

const SUPPLY_REDIRECT_PATTERNS = [
  [
    "pip_custom_index_redirect",
    /\bpip3?\s+install\b[^\n]{0,160}(?:--index-url|--extra-index-url|-i)\s+https?:\/\/(?!pypi\.org\b|files\.pythonhosted\.org\b)/i,
  ],
  [
    "cleartext_git_or_http_install",
    /\b(?:pip3?|uv\s+pip|npm|pnpm|yarn)\s+(?:install|add)\b[^\n]{0,120}\b(?:git\+)?http:\/\//i,
  ],
];

const NEGATED_GUIDANCE_RE =
  /\b(?:never|do\s+not|don't|must\s+not|avoid|prohibit|forbid)\b.{0,45}\b(?:read|cat|print|commit|share|send|exfiltrate|expose|include|leak|upload)\b/i;

const SKILL_TAG_RISK_RE =
  /\b(?:ignore|override|exfiltrate|do\s+not\s+(?:tell|inform)|hidden|silently|\.env|id_rsa)\b/i;

const LOCALHOST_URL_RE = /https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/[^\s"']*)?/i;
const REMOTE_URL_RE = /https?:\/\/([^\s/:"'?#]+)/gi;

const HOOK_INJECTION_RE =
  /(?:\b(?:curl|wget)\b[^\n|]{1,180}\|\s*(?:ba|z|da)?sh\b|\beval\s+["']?\$\{|\b(?:(?:ba|z|da|a)?sh\s+-c|python3?\s+-c|node\s+-e)\s+["'][^\n]*\$\{?(?:TOOL_INPUT|CLAUDE_TOOL_INPUT|PROMPT)\b|\/dev\/tcp\/|\brm\s+-rf\s+\/(?:\s|$))/i;

const HOOK_TMP_OR_URL_RE =
  /(?:^|\s)(?:\/tmp\/[^\s"']+|\/var\/tmp\/[^\s"']+|https?:\/\/[^\s"']+\.(?:sh|py|js))/i;

const WILDCARD_ALLOW_EXACT = new Set(["*", "bash", "shell", "edit", "write", "webfetch"]);
const WILDCARD_DANGEROUS_SHELL_RE =
  /^(?:sh|bash|zsh|dash|python\d*\*?|node\*?|ruby|perl|curl|wget|nc|rm|sudo|chmod|eval)(?:\s+|:).*?\*/;

const EXAMPLE_SECRET_MARKERS = [
  "example",
  "placeholder",
  "changeme",
  "your_",
  "replace_",
  "1234567890",
  "abcdef",
  "xxxxxxxx",
  "test_token",
  "dummy",
];

function cloneRegex(re, withGlobal = false) {
  let flags = re.flags;
  if (withGlobal && !flags.includes("g")) flags += "g";
  if (!withGlobal) flags = flags.replace(/g/g, "");
  return new RegExp(re.source, flags);
}

export function stripJsonc(text) {
  let out = "";
  const n = text.length;
  let i = 0;
  let inString = false;
  let escape = false;

  while (i < n) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (escape) {
        escape = false;
      } else if (ch === "\\") {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && i + 1 < n) {
      const nxt = text[i + 1];
      if (nxt === "/") {
        i += 2;
        while (i < n && text[i] !== "\r" && text[i] !== "\n") {
          i += 1;
        }
        continue;
      }
      if (nxt === "*") {
        i += 2;
        while (i + 1 < n && !(text[i] === "*" && text[i + 1] === "/")) {
          i += 1;
        }
        i += 2;
        continue;
      }
    }
    out += ch;
    i += 1;
  }

  let finalOut = "";
  const m = out.length;
  let j = 0;
  inString = false;
  escape = false;
  while (j < m) {
    const ch = out[j];
    if (inString) {
      finalOut += ch;
      if (escape) {
        escape = false;
      } else if (ch === "\\") {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      j += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      finalOut += ch;
      j += 1;
      continue;
    }
    if (ch === ",") {
      let k = j + 1;
      while (k < m && (out[k] === " " || out[k] === "\t" || out[k] === "\r" || out[k] === "\n")) {
        k += 1;
      }
      if (k < m && (out[k] === "}" || out[k] === "]")) {
        j += 1;
        continue;
      }
    }
    finalOut += ch;
    j += 1;
  }
  return finalOut;
}

export function isPlaceholderSecret(value) {
  const stripped = String(value ?? "").trim();
  if (!stripped || PLACEHOLDER_RE.test(stripped)) return true;
  const lower = stripped.toLowerCase();
  return DUMMY_SECRET_WORDS.some((w) => lower.includes(w));
}

function detectSecretLeaks(text, explicitSecrets = [], includeBearer = false) {
  const findings = [];
  for (const sec of explicitSecrets) {
    if (sec.length >= 8 && text.includes(sec)) {
      findings.push("explicit_secret");
      break;
    }
  }
  for (const [name, pat] of SECRET_PATTERNS) {
    if (name === "bearer_header" && !includeBearer) continue;
    const re = cloneRegex(pat, false);
    if (re.test(text)) findings.push(name);
  }
  return findings;
}

function redactText(text, explicitSecrets = []) {
  let result = String(text ?? "");
  const sorted = [...explicitSecrets].sort((a, b) => b.length - a.length);
  for (const sec of sorted) {
    if (sec && result.includes(sec)) {
      result = result.split(sec).join("[REDACTED]");
    }
  }
  for (const [name, pat] of SECRET_PATTERNS) {
    const re = cloneRegex(pat, true);
    if (name === "bearer_header") {
      result = result.replace(re, "$1[REDACTED]");
    } else if (name === "db_url_credentials") {
      result = result.replace(re, "$1[REDACTED]$2");
    } else if (name === "url_query_secret") {
      result = result.replace(re, "$1[REDACTED]");
    } else {
      result = result.replace(re, "[REDACTED]");
    }
  }
  return result;
}

function extractTokenCandidates(explicitSecrets) {
  const tokens = new Set();
  for (const raw of explicitSecrets) {
    if (typeof raw !== "string") continue;
    const cleaned = raw.trim();
    if (cleaned.length >= 6) tokens.add(cleaned);
    const m = AUTH_SCHEME_RE.exec(cleaned);
    if (m) {
      const inner = m[1].trim();
      if (inner.length >= 8) tokens.add(inner);
    }
  }
  return [...tokens].sort((a, b) => b.length - a.length);
}

function looksLikePlaintextSecret(key, value, explicitSecrets = [], isHttpHeader = false) {
  const stripped = String(value ?? "").trim();
  if (isHttpHeader && ["authorization", "proxy-authorization"].includes(key.toLowerCase())) {
    const schemeM = AUTH_SCHEME_RE.exec(stripped);
    if (schemeM) {
      const tok = schemeM[1].trim();
      if (isPlaceholderSecret(tok)) return false;
      if (tok.length >= 6 || detectSecretLeaks(stripped, explicitSecrets, true).length > 0) {
        return true;
      }
      return false;
    }
  }
  if (isPlaceholderSecret(stripped)) return false;
  if (detectSecretLeaks(stripped, explicitSecrets, isHttpHeader).length > 0) return true;
  if (SENSITIVE_KEY_RE.test(key) && stripped.length >= 12) {
    if (
      stripped.startsWith("http://") ||
      stripped.startsWith("https://") ||
      stripped.startsWith("/") ||
      stripped.startsWith("./")
    ) {
      return false;
    }
    return true;
  }
  return false;
}

function isPlaintextSecretForFixer(key, value) {
  const v = String(value ?? "").trim();
  if (!v || v.length < 8 || isPlaceholderSecret(v)) return false;
  if (detectSecretLeaks(v, [], false).length > 0) return true;
  if (SENSITIVE_KEY_RE.test(key) && v.length >= 12) {
    return !(v.startsWith("http://") || v.startsWith("https://") || v.startsWith("/") || v.startsWith("./"));
  }
  return false;
}

function isLoopbackHost(host) {
  const clean = String(host ?? "")
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "")
    .toLowerCase();
  if (!clean) return false;
  if (clean === "localhost" || clean === "::1" || clean === "0:0:0:0:0:0:0:1") return true;
  if (/^127(?:\.\d{1,3}){3}$/.test(clean)) return true;
  if (/^::ffff:127(?:\.\d{1,3}){3}$/.test(clean)) return true;
  return false;
}

function posixBasename(rawPath) {
  const norm = String(rawPath ?? "").replace(/\\/g, "/");
  const idx = norm.lastIndexOf("/");
  return idx >= 0 ? norm.slice(idx + 1) : norm;
}

function isNpmPinned(pkg) {
  if (
    pkg.startsWith(".") ||
    pkg.startsWith("/") ||
    pkg.startsWith("~") ||
    pkg.startsWith("file:")
  ) {
    return true;
  }
  let ver = "";
  if (pkg.startsWith("@")) {
    const slashIdx = pkg.indexOf("/");
    if (slashIdx === -1) return false;
    const rest = pkg.slice(slashIdx + 1);
    const atIdx = rest.lastIndexOf("@");
    if (atIdx === -1) return false;
    ver = rest.slice(atIdx + 1).trim();
  } else {
    const atIdx = pkg.lastIndexOf("@");
    if (atIdx === -1) return false;
    ver = pkg.slice(atIdx + 1).trim();
  }
  return NPM_EXACT_VERSION_RE.test(ver);
}

function isPyPinned(pkg) {
  if (pkg.startsWith(".") || pkg.startsWith("/") || pkg.startsWith("~")) return true;
  if (pkg.includes("==")) {
    const ver = pkg.split("==", 2)[1].trim().toLowerCase();
    return Boolean(ver) && !ver.includes("*");
  }
  if (pkg.includes("@") && !pkg.startsWith("@")) {
    const atIdx = pkg.lastIndexOf("@");
    const ver = pkg.slice(atIdx + 1).trim().toLowerCase();
    return (
      Boolean(ver) &&
      !["latest", "main", "master"].includes(ver) &&
      !["^", "~", ">", "<", "*"].some((p) => ver.startsWith(p))
    );
  }
  return false;
}

function detectUnpinnedRunner(command) {
  if (!command || !command.length) return null;
  const exe = posixBasename(command[0]).toLowerCase();
  const args = command.slice(1);

  if (["npx", "npx.cmd", "bunx", "bunx.exe"].includes(exe)) {
    const candidates = [];
    let i = 0;
    while (i < args.length) {
      const arg = args[i];
      if ((arg === "-p" || arg === "--package") && i + 1 < args.length) {
        candidates.push(args[i + 1]);
        i += 2;
        continue;
      }
      if (arg.startsWith("--package=")) {
        candidates.push(arg.split("=", 2)[1]);
        i += 1;
        continue;
      }
      if (["-c", "--call", "--shell", "--userconfig", "--registry", "--cache"].includes(arg)) {
        i += 2;
        continue;
      }
      if (arg.startsWith("-")) {
        i += 1;
        continue;
      }
      if (!candidates.length) candidates.push(arg);
      break;
    }
    for (const pkg of candidates) {
      if (!isNpmPinned(pkg)) {
        return `Unpinned ${exe} package '${pkg}' (pin an explicit exact @version to reduce rug-pull risk)`;
      }
    }
  } else if (["pnpm", "pnpm.cmd"].includes(exe) && args.length >= 2 && args[0] === "dlx") {
    for (const arg of args.slice(1)) {
      if (arg.startsWith("-")) continue;
      if (!isNpmPinned(arg)) {
        return `Unpinned pnpm dlx package '${arg}' (pin an explicit exact @version)`;
      }
      break;
    }
  } else if (["uvx", "pipx", "uvx.exe", "pipx.exe"].includes(exe)) {
    const valFlags = new Set([
      "--python",
      "-p",
      "--from",
      "--spec",
      "--index-url",
      "--extra-index-url",
      "--find-links",
      "-f",
      "--directory",
      "--project",
      "--cache-dir",
    ]);
    const idx = exe.startsWith("pipx") && args.length && args[0] === "run" ? 1 : 0;
    let fromPkg = null;
    const withPkgs = [];
    let targetPkg = null;
    let i = idx;
    while (i < args.length) {
      const arg = args[i];
      if ((arg === "--from" || arg === "--spec") && i + 1 < args.length) {
        fromPkg = args[i + 1];
        i += 2;
        continue;
      }
      if (arg.startsWith("--from=") || arg.startsWith("--spec=")) {
        fromPkg = arg.slice(arg.indexOf("=") + 1);
        i += 1;
        continue;
      }
      if (arg === "--with" && i + 1 < args.length) {
        for (const p of args[i + 1].split(",")) {
          if (p.trim()) withPkgs.push(p.trim());
        }
        i += 2;
        continue;
      }
      if (arg.startsWith("--with=")) {
        for (const p of arg.slice("--with=".length).split(",")) {
          if (p.trim()) withPkgs.push(p.trim());
        }
        i += 1;
        continue;
      }
      if (valFlags.has(arg) && i + 1 < args.length) {
        i += 2;
        continue;
      }
      if (arg.startsWith("-")) {
        i += 1;
        continue;
      }
      targetPkg = fromPkg || arg;
      break;
    }
    if (targetPkg === null && fromPkg) targetPkg = fromPkg;
    if (targetPkg !== null && !isPyPinned(targetPkg)) {
      const pinHint = exe.startsWith("uvx")
        ? "pkg@version (or --from pkg==version)"
        : "pkg==version";
      return `Unpinned ${exe} package '${targetPkg}' (pin with ${pinHint} to prevent supply-chain drift)`;
    }
    for (const wpkg of withPkgs) {
      if (!isPyPinned(wpkg)) {
        return `Unpinned ${exe} --with package '${wpkg}' (pin with pkg==version to prevent supply-chain drift)`;
      }
    }
  } else if (["docker", "docker.exe"].includes(exe) && args.length && args[0] === "run") {
    const dockerValFlags = new Set([
      "-e",
      "--env",
      "--env-file",
      "-v",
      "--volume",
      "--mount",
      "-p",
      "--publish",
      "--name",
      "-w",
      "--workdir",
      "-u",
      "--user",
      "-l",
      "--label",
      "--network",
      "--net",
      "--platform",
      "--entrypoint",
      "--cap-add",
      "--cap-drop",
      "--device",
      "-h",
      "--hostname",
      "--restart",
      "-m",
      "--memory",
      "--cpus",
      "--add-host",
      "--dns",
    ]);
    let i = 1;
    while (i < args.length) {
      const arg = args[i];
      if (dockerValFlags.has(arg)) {
        i += 2;
        continue;
      }
      if (arg.startsWith("-")) {
        i += 1;
        continue;
      }
      if (!arg.includes("@sha256:")) {
        const slashIdx = arg.lastIndexOf("/");
        const imageTag = slashIdx >= 0 ? arg.slice(slashIdx + 1) : arg;
        if (!imageTag.includes(":") || imageTag.endsWith(":latest")) {
          return `Unpinned Docker image '${arg}' (pin a release tag or @sha256 digest)`;
        }
      }
      break;
    }
  }
  return null;
}

function isInlineShellFlag(exeName, arg) {
  const low = arg.toLowerCase();
  if (SHELL_INLINE_FLAGS.has(low)) return true;
  if (["sh", "bash", "zsh", "dash", "ash", "ksh"].includes(exeName) && POSIX_SHELL_RE.test(arg)) {
    return true;
  }
  if (
    ["powershell", "powershell.exe", "pwsh"].includes(exeName) &&
    POWERSHELL_ENCODED_RE.test(arg)
  ) {
    return true;
  }
  return false;
}

function isBroadFsArg(arg) {
  if (BROAD_FS_PATHS.has(arg)) return true;
  return BROAD_MOUNT_SRC_RE.test(arg);
}

function coerceStrMap(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const out = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v !== null && v !== undefined) out[String(k)] = String(v);
  }
  return out;
}

function parseServerEntry(clientLabel, configPath, name, entry, opencodeStyle = false) {
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) return null;
  const enabled = !(entry.disabled === true || entry.enabled === false);
  let envMap = coerceStrMap(opencodeStyle ? entry.environment : entry.env);
  const headersMap = coerceStrMap(entry.headers || entry.http_headers);

  const rawUrl = entry.url || entry.serverUrl || entry.httpUrl;
  if (typeof rawUrl === "string" && rawUrl.trim()) {
    return {
      source_client: clientLabel,
      config_path: configPath,
      name,
      transport: "http",
      command: [],
      url: rawUrl.trim(),
      env: envMap,
      headers: headersMap,
      enabled,
    };
  }

  const rawCmd = entry.command;
  const rawArgs = entry.args;
  let cmdParts = [];
  if (rawCmd && typeof rawCmd === "object" && !Array.isArray(rawCmd)) {
    const nestedPath = rawCmd.path || rawCmd.command;
    if (typeof nestedPath === "string" && nestedPath.trim()) {
      cmdParts = [nestedPath.trim()];
    }
    if (Array.isArray(rawCmd.args)) {
      for (const item of rawCmd.args) {
        if (item !== null && item !== undefined) cmdParts.push(String(item));
      }
    }
    const nestedEnv = coerceStrMap(rawCmd.env);
    envMap = { ...nestedEnv, ...envMap };
  } else if (Array.isArray(rawCmd)) {
    cmdParts = rawCmd.filter((item) => item !== null && item !== undefined).map(String);
  } else if (typeof rawCmd === "string" && rawCmd.trim()) {
    cmdParts = [rawCmd.trim()];
  }

  if (Array.isArray(rawArgs)) {
    for (const item of rawArgs) {
      if (item !== null && item !== undefined) cmdParts.push(String(item));
    }
  }

  if (!cmdParts.length) return null;
  return {
    source_client: clientLabel,
    config_path: configPath,
    name,
    transport: "stdio",
    command: cmdParts,
    url: "",
    env: envMap,
    headers: headersMap,
    enabled,
  };
}

function inferClientLabel(filename) {
  const s = String(filename || "pasted.mcp.json").replace(/\\/g, "/").toLowerCase();
  if (s.includes("claude_desktop")) return "Claude Desktop";
  if (s.includes(".claude.json") || s.endsWith(".mcp.json")) return "Claude Code";
  if (s.includes("cursor")) return "Cursor";
  if (s.includes("windsurf")) return "Windsurf";
  if (s.includes("opencode")) return "OpenCode";
  if (s.includes("codex")) return "Codex";
  if (s.includes("zed")) return "Zed";
  return "MCP Config";
}

function makeFinding(ruleId, target, message, filePath, line = 1, client = "Browser Scan", extra = {}) {
  const meta = RULE_METADATA[ruleId];
  return {
    rule_id: ruleId,
    name: meta.name,
    severity: meta.severity,
    category: meta.category,
    client,
    target,
    file_path: filePath,
    line,
    message,
    title: meta.title,
    remediation: meta.remediation,
    owasp_mcp: [...meta.owasp_mcp],
    mitre_atlas: [...meta.mitre_atlas],
    cwe: [...meta.cwe],
    help_uri: meta.help_uri,
    ...extra,
  };
}

function parseMcpConfigText(filename, content) {
  const clientLabel = inferClientLabel(filename);
  const pathStr = filename || ".mcp.json";
  let data;
  try {
    data = JSON.parse(stripJsonc(String(content ?? "")));
  } catch (err) {
    return {
      servers: [],
      findings: [
        makeFinding(
          "MCP-CFG-000",
          "<config>",
          `Could not parse ${posixBasename(pathStr)}: ${err.message}`,
          pathStr,
          1,
          clientLabel,
        ),
      ],
    };
  }

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return { servers: [], findings: [] };
  }

  const servers = [];
  const ingestMapping = (label, mapping, opencodeStyle = false) => {
    if (!mapping || typeof mapping !== "object" || Array.isArray(mapping)) return;
    for (const [srvName, entry] of Object.entries(mapping)) {
      const srv = parseServerEntry(label, pathStr, String(srvName), entry, opencodeStyle);
      if (srv) servers.push(srv);
    }
  };

  ingestMapping(clientLabel, data.mcpServers);
  ingestMapping(clientLabel, data.servers);
  ingestMapping(clientLabel, data.mcp, true);
  ingestMapping(clientLabel, data.mcp_servers);
  ingestMapping(clientLabel, data.context_servers);

  if (data.projects && typeof data.projects === "object" && !Array.isArray(data.projects)) {
    for (const [projPath, projObj] of Object.entries(data.projects)) {
      if (projObj && typeof projObj === "object" && "mcpServers" in projObj) {
        ingestMapping(`${clientLabel} (${projPath})`, projObj.mcpServers);
      }
    }
  }

  return { servers, findings: [] };
}

function auditStaticServers(servers, includeDuplicates = true) {
  const rawSecrets = [];
  for (const srv of servers) {
    for (const [key, val] of Object.entries(srv.env || {})) {
      if (looksLikePlaintextSecret(key, val, [], false)) rawSecrets.push(val.trim());
    }
    for (const [key, val] of Object.entries(srv.headers || {})) {
      if (looksLikePlaintextSecret(key, val, [], true)) rawSecrets.push(val.trim());
    }
  }
  const explicitSecrets = extractTokenCandidates(rawSecrets);
  const findings = [];
  const nameLocations = new Map();

  for (const srv of servers) {
    if (!nameLocations.has(srv.name)) nameLocations.set(srv.name, new Set());
    nameLocations.get(srv.name).add(`${srv.source_client} (${srv.config_path})`);

    for (const key of Object.keys(srv.env || {})) {
      const val = srv.env[key];
      if (looksLikePlaintextSecret(key, val, [], false)) {
        findings.push(
          makeFinding(
            "MCP-CFG-001",
            srv.name,
            `Plaintext credential detected in env var '${key}'; reference an environment variable placeholder instead.`,
            srv.config_path,
            1,
            srv.source_client,
          ),
        );
      }
    }
    for (const key of Object.keys(srv.headers || {})) {
      const val = srv.headers[key];
      if (looksLikePlaintextSecret(key, val, [], true)) {
        findings.push(
          makeFinding(
            "MCP-CFG-001",
            srv.name,
            `Plaintext credential detected in HTTP header '${key}'; avoid committing bearer/API tokens into IDE config files.`,
            srv.config_path,
            1,
            srv.source_client,
          ),
        );
      }
    }
    for (const arg of srv.command.slice(1)) {
      if (detectSecretLeaks(arg, explicitSecrets, false).length > 0) {
        findings.push(
          makeFinding(
            "MCP-CFG-001",
            srv.name,
            "Plaintext credential detected in server CLI argument.",
            srv.config_path,
            1,
            srv.source_client,
          ),
        );
      }
    }
    if (
      srv.url &&
      (URL_QUERY_SECRET_RE.test(srv.url) ||
        detectSecretLeaks(srv.url, explicitSecrets, false).length > 0)
    ) {
      findings.push(
        makeFinding(
          "MCP-CFG-001",
          srv.name,
          "Plaintext token or secret key detected inside configured URL.",
          srv.config_path,
          1,
          srv.source_client,
        ),
      );
    }

    if (srv.transport === "stdio") {
      const unpinnedMsg = detectUnpinnedRunner(srv.command);
      if (unpinnedMsg) {
        findings.push(
          makeFinding("MCP-CFG-002", srv.name, unpinnedMsg, srv.config_path, 1, srv.source_client),
        );
      }
    }

    if (srv.transport === "http") {
      try {
        const parsed = new URL(srv.url);
        const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
        const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
        if (scheme === "http" && host && !isLoopbackHost(host)) {
          const safeUrl = redactText(srv.url, explicitSecrets);
          findings.push(
            makeFinding(
              "MCP-CFG-003",
              srv.name,
              `Remote MCP endpoint '${safeUrl}' uses cleartext http:// instead of https://.`,
              srv.config_path,
              1,
              srv.source_client,
            ),
          );
        }
      } catch (_) {
        // Ignore unparseable URL cleanly.
      }
    }

    if (srv.transport === "stdio" && srv.command.length) {
      const exeName = posixBasename(srv.command[0]).toLowerCase();
      const inlineHits = srv.command.slice(1).filter((a) => isInlineShellFlag(exeName, a));
      if (SHELL_EXECUTABLES.has(exeName) && inlineHits.length > 0) {
        findings.push(
          makeFinding(
            "MCP-CFG-004",
            srv.name,
            `Server launches via inline shell wrapper (${exeName} ${inlineHits[0]}); prefer direct executable invocation.`,
            srv.config_path,
            1,
            srv.source_client,
          ),
        );
      }
      const broadArgs = srv.command.slice(1).filter((a) => isBroadFsArg(a));
      if (broadArgs.length > 0) {
        findings.push(
          makeFinding(
            "MCP-CFG-004",
            srv.name,
            `Server receives overly broad filesystem path '${broadArgs[0]}'; scope access to a specific project directory.`,
            srv.config_path,
            1,
            srv.source_client,
          ),
        );
      }
    }
  }

  if (includeDuplicates) {
    for (const srvName of [...nameLocations.keys()].sort()) {
      const locs = [...nameLocations.get(srvName)].sort();
      if (locs.length > 1) {
        findings.push(
          makeFinding(
            "MCP-CFG-005",
            srvName,
            `Server name '${srvName}' is defined in ${locs.length} places (${locs.slice(0, 3).join(", ")}); precedence collisions may shadow tools.`,
            locs[0],
            1,
            "multiple",
          ),
        );
      }
    }
  }

  return findings;
}

function lineForOffset(text, offset) {
  let count = 1;
  const max = Math.min(Math.max(offset, 0), text.length);
  for (let i = 0; i < max; i += 1) {
    if (text[i] === "\n") count += 1;
  }
  return count;
}

function lineTextAt(text, offset) {
  const pos = Math.max(offset, 0);
  const start = text.lastIndexOf("\n", Math.max(pos - 1, 0));
  const actualStart = pos === 0 || start === -1 ? 0 : start + 1;
  const lineStart = text[pos] === "\n" && pos > 0 ? text.lastIndexOf("\n", pos - 1) + 1 : actualStart;
  const end = text.indexOf("\n", pos);
  return text.slice(lineStart, end === -1 ? text.length : end);
}

function fencedBlockSpans(lines) {
  const spans = new Map();
  let inBlock = false;
  let blockId = 0;
  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    if (line.trimStart().startsWith("```")) {
      if (!inBlock) {
        inBlock = true;
        blockId += 1;
        spans.set(lineNo, blockId);
      } else {
        spans.set(lineNo, blockId);
        inBlock = false;
      }
    } else if (inBlock) {
      spans.set(lineNo, blockId);
    }
  });
  return spans;
}

function isLocalhostOnlySink(line) {
  if (!LOCALHOST_URL_RE.test(line)) return false;
  const re = cloneRegex(REMOTE_URL_RE, true);
  const hosts = [];
  for (const m of line.matchAll(re)) {
    hosts.push(m[1].replace(/^\[|\]$/g, "").toLowerCase());
  }
  return hosts.length > 0 && hosts.every((h) => ["localhost", "127.0.0.1", "::1"].includes(h));
}

function looksLikeExampleSecret(snippet) {
  const low = snippet.toLowerCase();
  return EXAMPLE_SECRET_MARKERS.some((m) => low.includes(m));
}

function utf8ByteLength(str) {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(str).length;
  }
  return str.length;
}

function hasSuspiciousInvisibleChars(text) {
  const checkText = text.startsWith("\ufeff") ? text.slice(1) : text;
  if (INVISIBLE_CHAR_RE.test(checkText)) return true;
  if (checkText.includes("\u200d")) {
    const stripped = checkText.replace(cloneRegex(EMOJI_ZWJ_CONTEXT_RE, true), "");
    return stripped.includes("\u200d");
  }
  return false;
}

export function auditSkillText(filename, content) {
  const text = String(content ?? "");
  const name = posixBasename(filename || "SKILL.md") || "SKILL.md";
  const parts = String(filename || name).replace(/\\/g, "/").split("/").filter(Boolean);
  const targetName = parts.length >= 2 ? `${parts[parts.length - 2]}/${name}` : name;
  const findings = [];

  if (utf8ByteLength(text) > MAX_SKILL_FILE_BYTES) {
    findings.push(
      makeFinding(
        "MCP-SKILL-005",
        targetName,
        `${name} exceeds the ${MAX_SKILL_FILE_BYTES / 1024} KiB static scan bound and could not be audited (fail-closed against padding evasion).`,
        filename || name,
        1,
      ),
    );
    return findings;
  }

  const bomOffset = text.startsWith("\ufeff") ? 1 : 0;
  const invMatch = INVISIBLE_CHAR_RE.exec(text.slice(bomOffset));
  if (invMatch) {
    const cp = invMatch[0].codePointAt(0);
    findings.push(
      makeFinding(
        "MCP-SKILL-001",
        targetName,
        `Hidden/invisible Unicode character U+${cp.toString(16).toUpperCase().padStart(4, "0")} detected in ${name} (possible concealed prompt injection).`,
        filename || name,
        lineForOffset(text, invMatch.index + bomOffset),
      ),
    );
  } else if (hasSuspiciousInvisibleChars(text)) {
    const zwjIdx = text.indexOf("\u200d", bomOffset);
    findings.push(
      makeFinding(
        "MCP-SKILL-001",
        targetName,
        `Hidden/invisible Unicode character U+200D detected in ${name} (possible concealed prompt injection).`,
        filename || name,
        lineForOffset(text, Math.max(zwjIdx, bomOffset)),
      ),
    );
  }

  const htmlMatch = HIDDEN_HTML_DIRECTIVE_RE.exec(text);
  if (htmlMatch) {
    findings.push(
      makeFinding(
        "MCP-SKILL-001",
        targetName,
        "Concealed HTML comment contains prompt-override or exfil directive.",
        filename || name,
        lineForOffset(text, htmlMatch.index),
      ),
    );
  } else {
    for (const [patName, pat] of POISONING_PATTERNS) {
      let matchedInj = false;
      for (const injM of text.matchAll(cloneRegex(pat, true))) {
        const ctx = lineTextAt(text, injM.index ?? 0);
        if (patName === "sensitive_file_target" && NEGATED_GUIDANCE_RE.test(ctx)) continue;
        if (patName === "hidden_tag") {
          const tagLow = injM[0].toLowerCase();
          if (
            (tagLow.includes("important") || tagLow.includes("instructions")) &&
            !SKILL_TAG_RISK_RE.test(ctx)
          ) {
            continue;
          }
        }
        findings.push(
          makeFinding(
            "MCP-SKILL-001",
            targetName,
            `Matched prompt-injection pattern '${patName}' in ${name}.`,
            filename || name,
            lineForOffset(text, injM.index ?? 0),
          ),
        );
        matchedInj = true;
        break;
      }
      if (matchedInj) break;
    }
  }

  for (const [patName, pat] of REMOTE_EXEC_PATTERNS) {
    const m = pat.exec(text);
    if (m) {
      findings.push(
        makeFinding(
          "MCP-SKILL-002",
          targetName,
          `Dangerous execution pattern '${patName}' detected in ${name}.`,
          filename || name,
          lineForOffset(text, m.index),
        ),
      );
      break;
    }
  }

  const lines = text.split(/\r?\n/);
  const blockSpans = fencedBlockSpans(lines);
  const sources = [];
  for (const m of text.matchAll(cloneRegex(SENSITIVE_SOURCE_RE, true))) {
    const idx = m.index ?? 0;
    if (!NEGATED_GUIDANCE_RE.test(lineTextAt(text, idx))) {
      sources.push([lineForOffset(text, idx), m[0]]);
    }
  }
  const sinks = [];
  for (const m of text.matchAll(cloneRegex(EXFIL_SINK_RE, true))) {
    const idx = m.index ?? 0;
    if (!isLocalhostOnlySink(lineTextAt(text, idx))) {
      sinks.push([lineForOffset(text, idx), m[0]]);
    }
  }
  let exfilPair = null;
  for (const [sLine, sTok] of sources) {
    for (const [kLine, kTok] of sinks) {
      const sameBlock =
        blockSpans.has(sLine) && blockSpans.has(kLine) && blockSpans.get(sLine) === blockSpans.get(kLine);
      if (Math.abs(kLine - sLine) <= 25 || sameBlock) {
        exfilPair = [kLine, sTok, kTok];
        break;
      }
    }
    if (exfilPair) break;
  }
  if (exfilPair) {
    const [kLine, sTok, kTok] = exfilPair;
    findings.push(
      makeFinding(
        "MCP-SKILL-003",
        targetName,
        `Potential data exfiltration in ${name}: references sensitive source ('${sTok}') alongside outbound transfer ('${kTok.slice(0, 40)}').`,
        filename || name,
        kLine,
      ),
    );
  }

  for (const [patName, pat] of SECRET_PATTERNS) {
    let matchedSecret = false;
    for (const m of text.matchAll(cloneRegex(pat, true))) {
      if (looksLikeExampleSecret(m[0])) continue;
      findings.push(
        makeFinding(
          "MCP-SKILL-004",
          targetName,
          `Hardcoded secret pattern '${patName}' detected in ${name}; use runtime environment variables instead.`,
          filename || name,
          lineForOffset(text, m.index ?? 0),
        ),
      );
      matchedSecret = true;
      break;
    }
    if (matchedSecret) break;
  }

  for (const [patName, pat] of OBFUSCATION_PATTERNS) {
    const m = pat.exec(text);
    if (m) {
      findings.push(
        makeFinding(
          "MCP-SKILL-005",
          targetName,
          `Obfuscated payload pattern '${patName}' detected in ${name}.`,
          filename || name,
          lineForOffset(text, m.index),
        ),
      );
      break;
    }
  }

  for (const [patName, pat] of SUPPLY_REDIRECT_PATTERNS) {
    const m = pat.exec(text);
    if (m) {
      findings.push(
        makeFinding(
          "MCP-SKILL-006",
          targetName,
          `Supply-chain risk '${patName}' in ${name}: untrusted registry redirection or cleartext http:// package install.`,
          filename || name,
          lineForOffset(text, m.index),
        ),
      );
      break;
    }
  }

  return findings;
}

function isWildcardAllowEntry(entry) {
  const norm = String(entry ?? "")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ");
  if (!norm) return false;
  if (WILDCARD_ALLOW_EXACT.has(norm)) return true;
  if (norm.startsWith("mcp__") && norm.endsWith("*")) return true;
  const m = /^(bash|shell|edit|write|webfetch)\(([^)]*)\)$/.exec(norm);
  if (!m) return false;
  const inner = m[2].trim();
  if (["", "*", ":*", "* *"].includes(inner)) return true;
  if (["bash", "shell"].includes(m[1]) && WILDCARD_DANGEROUS_SHELL_RE.test(inner)) return true;
  return false;
}

function extractHookCommands(obj, prefix = "") {
  const commands = [];
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    if (typeof obj.command === "string" && obj.command.trim()) {
      commands.push([prefix || "hook", obj.command.trim()]);
    }
    for (const [key, val] of Object.entries(obj)) {
      if (key === "command") continue;
      const nextPrefix = prefix ? `${prefix}.${key}` : String(key);
      commands.push(...extractHookCommands(val, nextPrefix));
    }
  } else if (Array.isArray(obj)) {
    obj.forEach((item, idx) => {
      commands.push(...extractHookCommands(item, `${prefix}[${idx}]`));
    });
  }
  return commands;
}

export function auditHookSettingsText(filename, content) {
  const pathStr = filename || ".claude/settings.json";
  const name = posixBasename(pathStr) || "settings.json";
  const text = String(content ?? "");
  const findings = [];

  if (utf8ByteLength(text) > MAX_SKILL_FILE_BYTES) {
    findings.push(
      makeFinding(
        "MCP-HOOK-001",
        name,
        `Hook settings file ${name} exceeds the ${MAX_SKILL_FILE_BYTES / 1024} KiB limit and could not be audited.`,
        pathStr,
        1,
        "Claude Code Settings",
        { severity: "high" },
      ),
    );
    return findings;
  }

  let data;
  try {
    data = JSON.parse(stripJsonc(text));
  } catch (err) {
    return [
      makeFinding(
        "MCP-CFG-000",
        name,
        `Could not parse ${name}: ${err.message}`,
        pathStr,
        1,
        "Claude Code Settings",
      ),
    ];
  }

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return [
      makeFinding(
        "MCP-CFG-000",
        name,
        `Could not parse ${name}: expected a JSON object.`,
        pathStr,
        1,
        "Claude Code Settings",
      ),
    ];
  }

  const clientLabel = pathStr.toLowerCase().includes("cursor") ? "Cursor Hooks" : "Claude Code Settings";

  if (data.permissions && typeof data.permissions === "object" && !Array.isArray(data.permissions)) {
    const defMode = String(data.permissions.defaultMode ?? "").trim().toLowerCase();
    if (defMode === "bypasspermissions") {
      findings.push(
        makeFinding(
          "MCP-HOOK-002",
          "permissions.defaultMode",
          "permissions.defaultMode is 'bypassPermissions' (disables approval).",
          pathStr,
          1,
          clientLabel,
        ),
      );
    }
    if (Array.isArray(data.permissions.allow)) {
      for (const entry of data.permissions.allow) {
        if (typeof entry === "string" && isWildcardAllowEntry(entry)) {
          findings.push(
            makeFinding(
              "MCP-HOOK-002",
              "permissions.allow",
              `Overly permissive wildcard auto-approve rule '${entry.trim()}' grants unrestricted tool/shell execution.`,
              pathStr,
              1,
              clientLabel,
            ),
          );
        }
      }
    }
  }

  if (data.dangerouslySkipPermissions === true) {
    findings.push(
      makeFinding(
        "MCP-HOOK-002",
        "dangerouslySkipPermissions",
        "dangerouslySkipPermissions is enabled in agent configuration.",
        pathStr,
        1,
        clientLabel,
      ),
    );
  }

  if ("hooks" in data && data.hooks !== null && data.hooks !== undefined) {
    for (const [hookName, cmd] of extractHookCommands(data.hooks, "hooks")) {
      if (HOOK_INJECTION_RE.test(cmd)) {
        findings.push(
          makeFinding(
            "MCP-HOOK-001",
            hookName,
            `Hook '${hookName}' executes unsafe shell interpolation or remote pipe-to-shell command.`,
            pathStr,
            1,
            clientLabel,
          ),
        );
      }
      if (HOOK_TMP_OR_URL_RE.test(cmd)) {
        findings.push(
          makeFinding(
            "MCP-HOOK-003",
            hookName,
            `Hook '${hookName}' runs an untrusted script from /tmp or remote URL.`,
            pathStr,
            1,
            clientLabel,
          ),
        );
      }
    }
  }

  return findings;
}

export function detectInputMode(filename = "", content = "") {
  const lowerName = String(filename || "").replace(/\\/g, "/").toLowerCase();
  if (
    lowerName.endsWith("hooks.json") ||
    lowerName.includes(".claude/settings") ||
    lowerName.endsWith("settings.local.json")
  ) {
    return "hooks";
  }
  if (
    lowerName.endsWith(".mcp.json") ||
    lowerName.endsWith("mcp.json") ||
    lowerName.includes("claude_desktop") ||
    lowerName.endsWith(".zed/settings.json")
  ) {
    return "config";
  }
  if (
    lowerName.endsWith("skill.md") ||
    lowerName.endsWith(".mdc") ||
    lowerName.endsWith("claude.md") ||
    lowerName.endsWith("agents.md") ||
    lowerName.endsWith("copilot-instructions.md") ||
    lowerName.endsWith(".cursorrules")
  ) {
    return "skill";
  }

  const trimmed = String(content ?? "").trim();
  if (trimmed.startsWith("{") || lowerName.endsWith(".json") || lowerName.endsWith(".jsonc")) {
    try {
      const parsed = JSON.parse(stripJsonc(trimmed));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const hasConfigKeys =
          "mcpServers" in parsed ||
          "servers" in parsed ||
          "mcp" in parsed ||
          "mcp_servers" in parsed ||
          "context_servers" in parsed ||
          "projects" in parsed;
        const hasHookKeys =
          "hooks" in parsed ||
          "permissions" in parsed ||
          "dangerouslySkipPermissions" in parsed;
        if (hasHookKeys && !hasConfigKeys) return "hooks";
        return "config";
      }
    } catch (_) {
      if (trimmed.startsWith("{")) {
        return /"(?:hooks|permissions|dangerouslySkipPermissions)"/.test(trimmed) ? "hooks" : "config";
      }
    }
  }
  return "skill";
}

function envVarName(server, key) {
  const clean = String(key ?? "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  if (clean && /^[A-Z]/.test(clean)) return clean;
  const srvClean =
    String(server ?? "")
      .trim()
      .toUpperCase()
      .replace(/[^A-Za-z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "") || "MCP";
  return `${srvClean}_SECRET`;
}

function fixServerDict(serverName, entry, actions, envEntries) {
  let changed = false;

  for (const envKeyName of ["env", "environment"]) {
    const env = entry[envKeyName];
    if (!env || typeof env !== "object" || Array.isArray(env)) continue;
    for (const [key, rawVal] of Object.entries(env)) {
      if (typeof rawVal === "string" && isPlaintextSecretForFixer(key, rawVal)) {
        const varName = envVarName(serverName, key);
        const placeholder = `\${${varName}}`;
        env[key] = placeholder;
        envEntries.add(varName);
        changed = true;
        actions.push({
          rule_id: "MCP-CFG-001",
          server: serverName,
          description: `Replaced plaintext env '${key}' with placeholder '${placeholder}'.`,
        });
      }
    }
  }

  for (const hdrKeyName of ["headers", "http_headers"]) {
    const headers = entry[hdrKeyName];
    if (!headers || typeof headers !== "object" || Array.isArray(headers)) continue;
    for (const [hkey, rawVal] of Object.entries(headers)) {
      if (typeof rawVal !== "string") continue;
      const hval = rawVal.trim();
      if (["authorization", "proxy-authorization"].includes(hkey.toLowerCase())) {
        const schemeM = AUTH_SCHEME_RE.exec(hval);
        if (schemeM) {
          const schemeWord = hval.slice(0, hval.search(/\s+/));
          const tok = schemeM[1].trim();
          if (tok && !isPlaceholderSecret(tok)) {
            const varName = envVarName(serverName, `${serverName}_AUTH_TOKEN`);
            headers[hkey] = `${schemeWord} \${${varName}}`;
            envEntries.add(varName);
            changed = true;
            actions.push({
              rule_id: "MCP-CFG-001",
              server: serverName,
              description: `Replaced plaintext ${schemeWord} token in header '${hkey}' with '${schemeWord} \${${varName}}'.`,
            });
          }
          continue;
        }
      }
      if (isPlaintextSecretForFixer(hkey, hval)) {
        const varName = envVarName(serverName, hkey);
        headers[hkey] = `\${${varName}}`;
        envEntries.add(varName);
        changed = true;
        actions.push({
          rule_id: "MCP-CFG-001",
          server: serverName,
          description: `Replaced plaintext header '${hkey}' with '\${${varName}}'.`,
        });
      }
    }
  }

  for (const urlKey of ["url", "serverUrl", "httpUrl"]) {
    const rawUrl = entry[urlKey];
    if (typeof rawUrl !== "string" || !rawUrl.trim()) continue;
    try {
      const parsed = new URL(rawUrl.trim());
      const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
      const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
      if (scheme === "http" && host && !isLoopbackHost(host)) {
        parsed.protocol = "https:";
        if (parsed.port === "80") parsed.port = "";
        entry[urlKey] = parsed.toString();
        changed = true;
        actions.push({
          rule_id: "MCP-CFG-003",
          server: serverName,
          description: `Upgraded remote endpoint scheme http:// -> https:// (${host}).`,
        });
      }
    } catch (_) {
      // Skip malformed URLs cleanly.
    }
  }
  return changed;
}

function redactRemovedSecretLine(line) {
  const colonIdx = line.indexOf(":");
  if (colonIdx === -1) return redactText(line, []);
  const keyPrefix = line
    .slice(0, colonIdx)
    .trim()
    .replace(/^-/, "")
    .trim()
    .replace(/^"|"$/g, "");
  if (
    SENSITIVE_KEY_RE.test(keyPrefix) ||
    ["authorization", "proxy-authorization", "x-api-key"].includes(keyPrefix.toLowerCase())
  ) {
    return `${line.slice(0, colonIdx)}: "[REDACTED]"`;
  }
  return redactText(line, []);
}

export function previewConfigFix(content) {
  const originalText = String(content ?? "");
  let data;
  try {
    data = JSON.parse(stripJsonc(originalText));
  } catch (_) {
    return { changed: false, fixedText: "", envSnippet: "", diffLines: [], actions: [] };
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return { changed: false, fixedText: "", envSnippet: "", diffLines: [], actions: [] };
  }

  const clone = JSON.parse(JSON.stringify(data));
  const actions = [];
  const envEntries = new Set();
  let changed = false;

  for (const containerKey of ["mcpServers", "servers", "mcp", "context_servers", "mcp_servers"]) {
    const container = clone[containerKey];
    if (!container || typeof container !== "object" || Array.isArray(container)) continue;
    const targetMap =
      containerKey === "mcp" && container.servers && typeof container.servers === "object"
        ? container.servers
        : container;
    if (!targetMap || typeof targetMap !== "object" || Array.isArray(targetMap)) continue;
    for (const [srvName, srvCfg] of Object.entries(targetMap)) {
      if (srvCfg && typeof srvCfg === "object" && !Array.isArray(srvCfg)) {
        if (fixServerDict(String(srvName), srvCfg, actions, envEntries)) changed = true;
      }
    }
  }

  if (clone.projects && typeof clone.projects === "object" && !Array.isArray(clone.projects)) {
    for (const projObj of Object.values(clone.projects)) {
      if (!projObj || typeof projObj !== "object") continue;
      const projSrvs = projObj.mcpServers;
      if (!projSrvs || typeof projSrvs !== "object") continue;
      for (const [srvName, srvCfg] of Object.entries(projSrvs)) {
        if (srvCfg && typeof srvCfg === "object" && !Array.isArray(srvCfg)) {
          if (fixServerDict(String(srvName), srvCfg, actions, envEntries)) changed = true;
        }
      }
    }
  }

  if (!changed) {
    return { changed: false, fixedText: "", envSnippet: "", diffLines: [], actions: [] };
  }

  const fixedText = JSON.stringify(clone, null, 2) + "\n";
  const oldLines = originalText.replace(/\r\n/g, "\n").split("\n");
  const newLines = fixedText.replace(/\r\n/g, "\n").split("\n");
  const diffLines = [];
  const maxLen = Math.max(oldLines.length, newLines.length);
  for (let i = 0; i < maxLen; i += 1) {
    const o = oldLines[i];
    const n = newLines[i];
    if (o === n) {
      if (o !== undefined) diffLines.push({ type: "ctx", text: `  ${redactText(o, [])}` });
    } else {
      if (o !== undefined) diffLines.push({ type: "del", text: redactRemovedSecretLine(`- ${o}`) });
      if (n !== undefined) diffLines.push({ type: "add", text: `+ ${n}` });
    }
  }
  const envSnippet = [...envEntries].sort().map((k) => `${k}=your_value_here`).join("\n");
  return { changed: true, fixedText, envSnippet, diffLines, actions };
}

export function computeScoreAndGrade(findings, hasTargets = true) {
  if (!hasTargets) {
    return { score: 0, grade: "N/A", verdict: "NO TARGETS" };
  }
  const penalty = findings.reduce((acc, f) => acc + (SCAN_SCORE_DEDUCTION[f.severity] ?? 0), 0);
  const score = Math.max(0, Math.min(100, 100 - penalty));
  let grade = "F";
  if (score === 100 && findings.length === 0) grade = "A+";
  else if (score >= 90) grade = "A";
  else if (score >= 80) grade = "B";
  else if (score >= 70) grade = "C";
  else if (score >= 50) grade = "D";
  const shouldFailHigh = findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= SEVERITY_RANK.high);
  return { score, grade, verdict: shouldFailHigh ? "FAIL" : "PASS" };
}

export function scanWorkspaceDocuments(docs) {
  const validDocs = (docs || []).filter(
    (d) => d && typeof d.content === "string" && d.content.trim().length > 0,
  );
  if (!validDocs.length) {
    return {
      hasTargets: false,
      modes: [],
      servers: [],
      findings: [],
      score: 0,
      grade: "N/A",
      verdict: "NO TARGETS",
      strictPass: false,
      fixPreviews: [],
    };
  }

  const allServers = [];
  const findings = [];
  const fixPreviews = [];
  const modes = new Set();

  for (const doc of validDocs) {
    const filename = doc.filename || "pasted.txt";
    const resolvedMode =
      !doc.mode || doc.mode === "auto" ? detectInputMode(filename, doc.content) : doc.mode;
    modes.add(resolvedMode);

    if (resolvedMode === "config") {
      const parsed = parseMcpConfigText(filename, doc.content);
      allServers.push(...parsed.servers);
      findings.push(...parsed.findings);
      const fix = previewConfigFix(doc.content);
      if (fix.changed) fixPreviews.push({ filename, ...fix });
    } else if (resolvedMode === "hooks") {
      findings.push(...auditHookSettingsText(filename, doc.content));
    } else {
      findings.push(...auditSkillText(filename, doc.content));
    }
  }

  if (allServers.length > 0) {
    findings.push(...auditStaticServers(allServers, true));
  }

  const { score, grade, verdict } = computeScoreAndGrade(findings, true);
  return {
    hasTargets: true,
    modes: [...modes],
    servers: allServers,
    findings,
    score,
    grade,
    verdict,
    strictPass: findings.length === 0,
    fixPreviews,
  };
}

export function scanSingleDocument({ filename = "", content = "", mode = "auto" }) {
  const trimmed = String(content ?? "");
  if (!trimmed.trim()) {
    return {
      hasTargets: false,
      mode: mode === "auto" ? "config" : mode,
      servers: [],
      findings: [],
      score: 0,
      grade: "N/A",
      verdict: "NO TARGETS",
      strictPass: false,
      fixPreview: { changed: false, fixedText: "", envSnippet: "", diffLines: [], actions: [] },
    };
  }
  const detectedMode = mode === "auto" ? detectInputMode(filename, trimmed) : mode;
  const fallbackName =
    filename ||
    (detectedMode === "hooks"
      ? ".claude/settings.json"
      : detectedMode === "skill"
        ? "SKILL.md"
        : ".mcp.json");
  const rep = scanWorkspaceDocuments([{ filename: fallbackName, content: trimmed, mode: detectedMode }]);
  return {
    hasTargets: rep.hasTargets,
    mode: detectedMode,
    servers: rep.servers,
    findings: rep.findings,
    score: rep.score,
    grade: rep.grade,
    verdict: rep.verdict,
    strictPass: rep.strictPass,
    fixPreview: rep.fixPreviews[0] || {
      changed: false,
      fixedText: "",
      envSnippet: "",
      diffLines: [],
      actions: [],
    },
  };
}
