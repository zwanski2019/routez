<p align="center"><img src="assets/banner.svg" alt="routez: API route and method fuzzer with a recon playbook engine and Claude Code orchestration" width="820"></p>

# routez

**Concurrent API route and method fuzzer with a web GUI, a recon playbook engine and Claude Code as the orchestrator ("Zwanski Mission Control"), for bug bounty hunters working an authorised program.** One Go file, one binary.

[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/zwanski2019/routez)](go.mod)
[![Go CI](https://github.com/zwanski2019/routez/actions/workflows/go.yml/badge.svg)](https://github.com/zwanski2019/routez/actions/workflows/go.yml)
[![Last commit](https://img.shields.io/github/last-commit/zwanski2019/routez)](https://github.com/zwanski2019/routez/commits/main)
[![Stars](https://img.shields.io/github/stars/zwanski2019/routez?style=social)](https://github.com/zwanski2019/routez/stargazers)

[Features](#features) • [Install](#install) • [Usage](#usage) • [How it works](#how-it-works) • [Contributing](#contributing)

![routez fuzzing a local test server](assets/demo.svg)

<sub>Real output from `routez` against a local `python3 -m http.server` with a six-line wordlist. 404 and 501 are dropped with `-ds`.</sub>

<details>
<summary><b>GUI screenshots</b></summary>

<img width="1920" height="1080" alt="routez GUI" src="https://github.com/user-attachments/assets/03c7c537-386d-471c-ac3a-e9a8b90d1fd0" />
<img width="1920" height="1080" alt="routez GUI" src="https://github.com/user-attachments/assets/74633243-4d95-4057-8e98-f82aa935507e" />
<img width="1920" height="1080" alt="routez GUI" src="https://github.com/user-attachments/assets/be7b43fe-9e50-41ff-8a18-cf75a81dcf3d" />

</details>

## Features

- **Method-tampering route fuzzer.** Every path in the wordlist is sent with every method you list (`-m GET,POST,PUT,PATCH,DELETE`). POST, PUT and PATCH carry a `{}` JSON body.
- **Envoy upstream bypass signal (UMS).** A 401 or 403 you asked to drop is still shown when the response carries `X-Envoy-Upstream-Service-Time`, because that means the request reached the upstream service behind the proxy.
- **Filtering that matches how you triage:** drop status codes (`-ds`), match only some (`-ms`), drop body sizes (`-fs`).
- **Traffic controls:** workers (`-c`), per-worker rate (`-rate`), jitter, retries, timeout, proxy (`-proxy http://127.0.0.1:8080` for Burp or Caido), extra headers, bearer token.
- **Web GUI** (the default when you give no target): live results over server-sent events, and a stop button that cancels in-flight requests.
- **Program intake:** paste a program's text and scope screenshots. routez parses in and out of scope, ranks targets, detects the stack and extracts platform, reward and visibility metadata.
- **Playbook engine:** a ranked tool arsenal (subfinder, httpx, katana, nuclei, ffuf, Burp, Turbo Intruder, Interactsh) with ready-to-run commands for the detected stack, a vector checklist and duplicate-avoidance notes.
- **Mission Control:** one-click missions (OAuth chains, HTTP desync, SSRF, race conditions, prompt injection, IDOR, GraphQL abuse, adversarial review, report drafting, CVSS) handed to Claude Code against the active target. Each engagement lives in `~/.routez/engagements/<slug>/` with its own `CLAUDE.md`.
- **AI assist tabs** (optional): hit analysis, WAF detection, payload ideas, ranking and report drafts through OpenRouter, with a model fallback chain.

## Install

**One-liner** (Go 1.21+ fetches the Go 1.26 toolchain that `go.mod` asks for):

```bash
go install github.com/zwanski2019/routez@latest
```

**From source**

```bash
git clone https://github.com/zwanski2019/routez
cd routez
go build -o routez .
./routez -h
```

**Optional extras**

```bash
cp .env.example .env   # OpenRouter key for the AI assist tabs; .env is gitignored
claude login           # Claude Code CLI, only needed for Mission Control
```

routez finds `claude` on your `PATH`, or at `CLAUDE_BIN` if you set it in `.env`. There is no Anthropic API key in `.env`.

## Usage

```bash
# Web GUI on 127.0.0.1:7070 (also the default when no -u/-w is given)
routez -gui

# Method tampering on an API base; 401/403 are dropped unless the UMS header shows
routez -u https://api.target.tld/ -w wordlist.txt -m GET,POST,PUT,PATCH,DELETE -c 40 -ds 401,403

# Gentle run through Burp: 5 workers, 2 req/s per worker, 300 ms jitter, no retries
routez -u https://api.target.tld/ -w routes.txt -c 5 -rate 2 -jitter 300 -retry 0 -proxy http://127.0.0.1:8080

# Authenticated, with the program's required header, hits saved to a file
routez -u https://api.target.tld/v2/ -w routes.txt -t "$TOKEN" -H "X-Bug-Bounty:yourhandle" -o hits.txt

# Show only interesting codes
routez -u https://target.tld/ -w words.txt -ms 200,204,301,302,500
```

| Flag | Default | What it does |
|---|---|---|
| `-u` | | Target base URL |
| `-w` | | Wordlist path |
| `-m` | `GET,POST,OPTIONS` | HTTP methods |
| `-c` | `20` | Concurrent workers |
| `-ds` | `401,403` | Drop status codes (kept if the UMS header is present) |
| `-ms` | | Match-only status codes (overrides `-ds` and `-fs`) |
| `-fs` | | Filter body sizes (comma-separated) |
| `-rate` | `0` | Max req/s per worker (0 = unlimited) |
| `-jitter` | `0` | Jitter in ms |
| `-retry` / `-retry-delay` | `1` / `200ms` | Retries per request and delay between them |
| `-timeout` | `8s` | Per-request timeout |
| `-proxy` | | HTTP proxy |
| `-follow` | `false` | Follow redirects |
| `-H` | | Extra headers, `key:val;key:val` |
| `-t` | | Bearer token |
| `-o` | | Output hits file |
| `-drain` / `-maxbody` | `true` / `1048576` | Read the body (up to maxbody bytes) for an accurate size |
| `-gui` / `-port` | `false` / `7070` | Launch the web GUI on 127.0.0.1 |
| `-v` | `false` | Verbose errors |

### Rate limits: read this before a real program

`-rate` is applied inside each worker, not as a global ceiling. With `-c N`, total throughput can approach `N × rate`. Retries happen after the worker's rate wait, so they are not separately limited. The `Sent` and `Errors` counters count completed outcomes, not every network attempt, and redirect hops are not counted. Use a low worker count, a conservative rate and few retries, watch real traffic yourself, and stop if it goes over the program's written limits.

### Mission Control modes

The orchestration panel defaults to **AUTO (`acceptEdits`)**. **Run Claude Code** starts orchestration; the sidebar **Run** button starts the fuzzer. They are different buttons. AUTO is not a preview and may accept file edits. **PLAN** passes `--permission-mode plan`; Claude Code can still read files and run some read-only commands, so it is not a no-execution safeguard. **YOLO** passes `--dangerously-skip-permissions`; avoid it on ordinary engagements. Check the mode and the exact in-scope target before every run.

## How it works

1. Paths from the wordlist go into a queue; `-c` workers pull from it and send one request per method.
2. Each response is read (up to `-maxbody`) for its size, content type, `Location` and `X-Envoy-Upstream-Service-Time`.
3. `-ms` wins if set; otherwise sizes in `-fs` and codes in `-ds` are dropped, except a dropped code that carries the upstream header.
4. In GUI mode the same runner streams results to the browser over SSE. Intake and the playbook engine are deterministic Go code; only Mission Control and the AI tabs call out to Claude Code or OpenRouter.

A response difference is a lead, not a finding. AI-generated analysis and playbooks can be wrong. Verify by hand before you report.

## Engagement safety

routez is a research assistant, not an authorisation system. Check the current program policy and exact asset scope yourself; don't treat a parsed screenshot, model output or cached program text as authoritative. No destructive, denial-of-service, credential or third-party tests unless the written authorisation covers them. Keep keys in `.env`, never commit it, and redact sensitive response data before sharing.

## Legal

Authorised testing only: use routez on targets you have explicit permission to test, such as an in-scope bug bounty asset.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the dev setup and [SECURITY.md](SECURITY.md) to report a vulnerability in routez itself. Reproduce against a local fixture, never with live target data.

## License

[GPL-3.0-or-later](LICENSE) © Mohamed Zwanski

## More tools by [@zwanski2019](https://github.com/zwanski2019)

- [huntleash](https://github.com/zwanski2019/huntleash): scope firewall for AI hacking agents
- [forkgap](https://github.com/zwanski2019/forkgap): finds every fork, branch and vendored copy a security fix never reached
- [patchsiblings](https://github.com/zwanski2019/patchsiblings): variant analysis from a repository's own security fixes
- [racepwn](https://github.com/zwanski2019/racepwn): HTTP/2 single-packet race condition harness
- [ssrfmap](https://github.com/zwanski2019/ssrfmap): blind SSRF detection with Interactsh callback correlation
- [subtak](https://github.com/zwanski2019/subtak): subdomain takeover verification
- [routez](https://github.com/zwanski2019/routez): API route fuzzer with Claude Code orchestration
