# Contributing

Use Go 1.23.3+, Node.js 22.12+ and Python 3. The repository includes the generated dashboard so a normal Go build needs no Node installation.

```sh
npm ci --prefix web
npm --prefix web run build
go vet ./...
go test ./...
go build -o keyper .
```

Install Chromium from the web directory with `npx playwright install chromium`, then run `node web/test.mjs` from the repository root. Set `CHROME_CHANNEL=chrome` to use installed Chrome. The browser test creates a disposable database. Pass `--screenshots` only to refresh the README image.

Include regenerated `web/dist` with UI changes. Use fictitious values and a temporary `KEYPER_HOME` in development. Never commit live credentials, personal settings or local databases.
