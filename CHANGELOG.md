# Changelog

All notable changes to routez. Dates are commit dates on `main`.

## Unreleased (2026-12-21)

- Fix: the GUI run handler passed one argument too few to `runCLI`, so `main.go` on `main` (e721597) did not compile. Restored.
- Module path is now `github.com/zwanski2019/routez`, so `go install github.com/zwanski2019/routez@latest` works.
- `gofmt` applied to `main.go` so the CI format check passes.
- CI also builds the binary and smoke-tests `-h`.
- New README with a real demo, flag table and install one-liner; CONTRIBUTING, SECURITY, issue and PR templates.

## 2026-12-17

- Fix: the GUI stop button now cancels workers and in-flight requests (#3), with a test.
- Fix: scan workers are cleaned up when the wordlist can't be opened.
- CI: Go formatting, test and vet checks.
- Docs: Mission Control modes, per-worker rate semantics, engagement safety and limitations (#1, #2).

## 2.2.0 (2026-06-05)

- Mission Control: program intake, deterministic playbook engine and Claude Code orchestrator.

## 2026-06-05

- Initial commit.
