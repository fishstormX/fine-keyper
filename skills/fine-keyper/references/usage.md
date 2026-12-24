# Using Keyper safely

- Missing CLI: direct the user to the project's Quick Start. A skill alone cannot access the vault.
- Use the assigned role or discover a suitable named role with `keyper roles --json`. Ask the user to choose or create one if necessary. Default access requires explicit user consent for this task. Keep the same role and trusted socket. Examples assume `codex`.
- Unknown role or denied operation: stop and report the role and operation. You may launch `keyper ui start` for the user. Leave sign-in and role management to the user in the dashboard or CLI. Recheck permissions once the user has finished.
- No suitable action yet: submit a reference-only proposal once with `keyper --role codex action request FILE.yaml --json`. Separate Python files use `--script FILE.py` and always need owner review. Do not include literal credentials, commands or plaintext grants in agent-generated proposals.
- Locked: access-controlled vaults need the owner to unlock locally. Only unscoped vaults accept anonymous encrypted proposals. Runs must wait for the owner to unlock locally. Never request or supply the password.
- Missing credential: ask the owner to configure the Managed credential locally. Stop if the intended binding is unclear.
- Never output a key through a CLI command or Python. Do not print, log, return, encode or include secret values in exceptions, stdout, stderr or chat. If a result appears to contain a secret, stop and report the exposure without quoting it. Never retry to bypass the output guard.
- Both `ask` and `ask_no_password` require a fresh human decision. The owner enters the vault password for `ask` only. Approval covers one operation. Adding an action approves its definition. Each run follows `key.use` independently.
- Interactive submission may wait for a human desktop decision. Leave the window alone. `--json` preserves desktop prompts. Use `--json --terminal` for structured output without dialogs.
- Pending: retain the public ticket ID, user-assigned role and trusted socket. Check status without resubmitting. Run `keyper --role codex approve ID --json` once to request human review, including on headless Linux. If the CLI returns `ownerCommand`, relay the message and command to the machine owner. Never execute that second command yourself. Leave every decision to the human. Do not repeat a dismissed prompt unless asked.
- Name conflict or changed executable: report the action name and stop. Do not overwrite or resubmit with another name. The owner can review locally. Do not access the management session or approve anything.
- HTTP 401/403: explain that the owner should verify the credential scope. Do not try other credentials automatically.
- Output withheld: report that the response was blocked. Do not seek raw logs or work around filtering.

For an approved GitLab template, run `keyper --role codex run gitlab.example --input project=123 --json`. Inputs are ordinary strings and visible in shell history. For Python actions, inspect the approved `main` function's public arguments with `keyper --role codex action show NAME --json`. Default scripts can ask the parent to render the same approved request up to 20 times. For a trusted Python action, Keyper alone supplies the `secrets` argument. Never request or pass it yourself. Prefer a matching approved template when possible.

The approved snapshot lives in the vault. Never run a working copy directly, import updates or modify policies.
