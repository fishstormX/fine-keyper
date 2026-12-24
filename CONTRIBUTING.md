# Contributing

Fine Keyper runs on Node.js 22.13+ with npm. Use Python 3 for Python actions and the script integration tests. The dashboard is already built in `web/dist`.

```sh
npm ci
npm test
node scripts/check-package.mjs
node dist/cli.js --help
```

Use a disposable private directory for `KEYPER_HOME` and initialize with `--manual` to avoid the real OS keyring. Never commit live credentials, personal settings or databases. Tests must not prompt on the operator's desktop.

## Dashboard and packaging

```sh
npm ci --prefix web
npm --prefix web run build
npm run test:web
npm pack
```

Install Chromium with `npx playwright install chromium` from the web directory, or set `CHROME_CHANNEL=chrome` to use Chrome. The browser test starts an isolated service. Pass `--screenshots` only to refresh the README image. Include regenerated `web/dist` with frontend changes. The package smoke test installs the tarball in a temporary directory without development dependencies. Only publish on explicit authorization.

## Where to make a change

| Concern | Location |
| --- | --- |
| CLI, management and Skill installation | `src/cli.ts`, `src/owner.ts`, `src/help.ts`, `src/skills.ts` |
| Encrypted state, transactions and offline inbox | `src/vault.ts`, `src/model.ts` |
| Authorization, catalog, policies and ticket decisions | `src/access.ts`, `src/catalog.ts`, `src/tickets.ts`, `src/engine.ts` |
| YAML validation, HTTPS, HMAC and trusted children | `src/action.ts`, `src/runner.ts`, `sdk/python/` |
| Browser session, CLI transport and OS peer verification | `src/service.ts`, `src/transport.ts`, `native/pipe.ps1` |
| Desktop dialogs and localization | `src/desktop.ts`, `src/common.ts`, `native/`, `i18n/` |
| Regression tests | `test/`, `web/test.mjs` |

Keep owner authority separate from wire data. Verify permissions before collecting values, and check the exact snapshot at review and execution. Commit single-use authorization consumption before external I/O. The action engine receives only the selected fields and never opens the vault. Python bootstrap changes invalidate prior Python approvals.
