# routez

API route fuzzer with an AI orchestration layer — **Zwanski Mission Control**.

Single-file Go tool: a concurrent HTTP route/method fuzzer with an embedded web GUI,
a deterministic recon **playbook engine**, and **Claude Code** wired in as the
orchestrator ("head") that reads the engagement context, runs/verifies with its own
tools, and writes a validated plan.

## Features

- **Program intake** — paste a bug-bounty program (text + scope screenshots); routez
  parses in/out scope, prioritises targets, detects the tech stack, and extracts
  program metadata (platform, rewards, private/public).
- **Playbook engine** — ranked arsenal of tools + ready-to-run commands tailored to
  the detected stack (subfinder/httpx/katana/nuclei/ffuf/Burp/Turbo Intruder/Interactsh),
  plus a Tier-S vector checklist and duplicate-avoidance notes.
- **Mission Control** — one-click missions (OAuth chains, HTTP desync, SSRF, race,
  prompt injection, IDOR, GraphQL abuse, adversarial review, report drafting, CVSS…),
  each dispatched to Claude Code against the active target.
- **Fuzzer** — concurrent method-tampering route fuzzer with UMS-header bypass detection,
  rate limiting, jitter, proxy, retries, SSE-streamed results.
- **AI assist** — OpenRouter-backed analysis/report tabs with model fallback chain.

## Build & run

```bash
go build -o routez main.go
cp .env.example .env   # add your OpenRouter key
claude login           # one-time, for the orchestrator (Max subscription)
./routez               # launches the GUI
```

CLI fuzz mode:

```bash
./routez -u https://api.target.tld/ -w wordlist.txt -m GET,POST,PUT,PATCH,DELETE -c 40 -ds 401,403
```
<img width="1920" height="1080" alt="image" src="https://github.com/user-attachments/assets/03c7c537-386d-471c-ac3a-e9a8b90d1fd0" />
<img width="1920" height="1080" alt="image" src="https://github.com/user-attachments/assets/74633243-4d95-4057-8e98-f82aa935507e" />
<img width="1920" height="1080" alt="image" src="https://github.com/user-attachments/assets/be7b43fe-9e50-41ff-8a18-cf75a81dcf3d" />


## Configuration

See `.env.example`. The orchestrator authenticates through the `claude` CLI
(Anthropic Max subscription) — there is no Anthropic API key in `.env`.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).

> Authorised security testing only. Use against targets you have explicit permission
> to test (e.g. an in-scope bug-bounty program).

## Mission execution and traffic controls

The orchestration panel defaults to **AUTO (`acceptEdits`)**. Click **Run Claude Code** to start orchestration; do not confuse it with the separate sidebar **Run** button, which starts the fuzzer workflow. AUTO is not a plan-only preview and may accept file edits. Use **PLAN (`MANUAL`)** when you want Claude Code to propose a plan before changes. PLAN passes `--permission-mode plan`; Claude Code can still read files and run some read-only shell commands, so PLAN is not a no-execution safeguard. **YOLO** passes `--dangerously-skip-permissions` and disables Claude Code permission checks; avoid it for ordinary engagements. Review the selected mode and exact in-scope target before every run.

The `-rate` setting is applied independently inside each worker, not as a global request-per-second ceiling. With `-c N`, aggregate request throughput can approach `N × rate` before jitter and server/network effects. Retries are performed inside the request probe after the worker's rate-limit wait, so retry attempts are not independently rate-limited. The displayed `Sent` and `Errors` counters count completed request outcomes, not every network attempt; a successful retry can hide a prior failed attempt, and redirect hops are not counted separately. Do not use these counters to enforce engagement limits. The default CLI configuration uses 20 workers and one retry. Use a low worker count, conservative rate, and minimal retries; monitor actual traffic independently and stop if it exceeds the engagement's written limits. Do not interpret `-rate` as a hard aggregate cap.

## Engagement safety

routez is a research assistant, not an authorization system. Before running any mission, verify the current program policy and exact asset scope yourself. Review generated playbooks and AI-suggested actions before execution; do not treat a parsed scope screenshot, model response, or cached program description as authoritative. Use low request rates, honor program restrictions, and stop when scope or authorization is ambiguous.

Do not run destructive tests, denial-of-service checks, credential attacks, or tests against third-party infrastructure unless the written authorization explicitly covers them. Keep API keys in local environment files, never commit .env, and review tool output before sharing reports.

## Limitations

AI-generated analysis and playbooks can be incomplete or incorrect. Route discovery does not establish a vulnerability, and a fuzzer response difference is only a lead for manual validation. Verify findings independently and redact sensitive response data.

## Contributing

Contributions are welcome. Please include a concise problem statement, reproduction steps against a local fixture or authorized target, expected behavior, and relevant tests. Avoid committing secrets, live target data, or exploit artifacts from private engagements.

## Project discovery

**Suggested GitHub topics:** api-security, bug-bounty, recon, golang, security-research, application-security

For bug reports and feature requests, open a GitHub issue with a minimal reproduction and sanitized evidence. Contributions should include tests or a clear validation procedure. Please read the license before reusing or redistributing this project.
