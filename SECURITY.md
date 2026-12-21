# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in GraphNinja (for example, CPGQL injection, path traversal, or credential leakage), please report it privately via GitHub Security Advisories on this repository rather than opening a public issue.

## Data Handling & Privacy

- **External LLM API:** GraphNinja sends PR unified diff hunks, taint slice traces, and bounded source code snippets read via tool calls to the configured Google Gemini API endpoint. Do not run GraphNinja on repositories whose source code cannot be shared with your configured Gemini API tier.
- **Local Joern Server:** The Joern CPGQL server binds exclusively to `127.0.0.1` by default and uses a randomly generated per-session HTTP Basic Auth password.
- **Credentials:** Pass `GEMINI_API_KEY` and `GITHUB_TOKEN` only via GitHub Actions secrets or local environment variables—never commit them to workflow files.
