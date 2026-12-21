# Contributing to routez

Thanks for helping. Bug reports, fixes and new playbook entries are all welcome.

## Dev setup

```bash
git clone https://github.com/zwanski2019/routez
cd routez
go build -o routez .      # Go 1.21+ downloads the toolchain go.mod asks for
go test ./...
go vet ./...
gofmt -l .                # must print nothing; CI fails otherwise
```

Run against a local server, never a live target:

```bash
mkdir -p /tmp/site/api && echo ok > /tmp/site/api/health
(cd /tmp/site && python3 -m http.server 8099 --bind 127.0.0.1) &
printf 'api/health\nadmin/\n' > /tmp/words.txt
./routez -u http://127.0.0.1:8099/ -w /tmp/words.txt -m GET,POST -ds 404,501
```

## Pull requests

- One change per PR, with a short problem statement and how you tested it.
- Add or update a test in `main_test.go` when you touch the fuzzer, filters or cancellation.
- Keep it one file and stdlib-only unless there's a strong reason.
- Update `README.md` and `CHANGELOG.md` when flags or behaviour change.
- No secrets, `.env` files, live target data or private program details in commits, issues or screenshots.

By contributing you agree your work is released under GPL-3.0-or-later, the project's license.
