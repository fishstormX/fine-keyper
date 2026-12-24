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

## Where to make a change

Keep the root `main.go` small. Both installers build the module root. Run `go test ./...` from there to include every package.

| Concern | Location |
| --- | --- |
| CLI parsing, secure prompts and commands | `internal/keyper/cli*.go` |
| Local service, browser session and client transport | `internal/keyper/service.go`, `dashboard.go`, `ipc.go` |
| Owner and delegated operations | `internal/keyper/dispatch.go` |
| Vault data, access rules, setup and approvals | `internal/keyper/{vault,access,setup,tickets,approval,policy}.go` |
| YAML parsing, fingerprinting, HTTP rendering and child processes | `internal/action/` |
| Name validation and OS-authenticated socket peers | `internal/identity/` |
| Native dialogs, browser launch and locale selection | `native/`, `i18n/` |
| Embedded templates, Python bootstrap, Skill installation and dashboard files | `providers/`, `sdk/`, `skills/`, `web/` |

For a new operation, follow the request from the CLI or dashboard into the dispatcher. Check the caller’s permissions before collecting values. Keep snapshot checks at approval and execution, even when the original submission has already been validated. The action engine receives only the fields for the selected credential and has no access to vault storage.

Keep the Go embed declarations next to their resources. Changes to the Python bootstrap affect action fingerprints. Run the browser integration test after moving the dashboard fixture or its package.
