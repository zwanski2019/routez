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
