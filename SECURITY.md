# Security Policy

## Supported Versions

Only the latest `1.x` minor release line of `mcpsheriff` receives security
fixes and rule updates.

## Security Model of `mcpsheriff`

- **Static-first config scanning:** `mcpsheriff scan` never spawns child
  processes or sends network requests unless you explicitly pass `--live`.
- **Sanitized child environments:** `mcpsheriff run` passes only a minimal
  safe environment variable allowlist to stdio child servers unless you pass
  `--pass-env` or `--inherit-env`.
- **Passive by default:** active traversal probes (`MCP-SEC-003`) require an
  explicit `--active-security` opt-in flag.
- **Zero telemetry:** `mcpsheriff` sends no analytics, usage metrics, or local
  configurations to any external service.

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public GitHub issues.

1. Use [GitHub Private Vulnerability Reporting][pvr] if enabled on this
   repository, or email [security@normahub.cc](mailto:security@normahub.cc).
2. Include the `mcpsheriff --version`, operating system, Python version, and a
   minimal local reproduction script.
3. We acknowledge reports within 48 hours and coordinate disclosure once a
   patch release is available on PyPI and GitHub Releases.

[pvr]: https://github.com/normahubcc/mcpsheriff/security/advisories/new
