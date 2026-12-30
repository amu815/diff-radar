# Security Policy

## Reporting a Vulnerability

Please report security issues — such as command injection via crafted git refs, HTML XSS in `--html` reports, or parser DoS on malformed unified diffs — privately using GitHub **Security Advisories** under the Security tab of this repository.

## Security Design Principles

- **Zero Network Calls & Zero API Keys**: Diffs never leave your machine.
- **No Shell Interpolation**: Git invocations use `execFileSync` / `spawnSync` with explicit argument arrays (`shell: false`) and `--` separators.
- **Zero Runtime Dependencies**: Eliminates third-party npm supply-chain risk.
- **XSS-Escaped HTML Reports**: All diff hunks, file names, and evidence lines rendered into `--html` reports are strictly HTML-escaped.
