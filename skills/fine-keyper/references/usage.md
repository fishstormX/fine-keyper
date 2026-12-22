# Using Keyper safely

- Missing CLI: direct the user to the project's Quick Start. A skill alone cannot access the vault.
- Locked: have the owner run `keyper unlock` locally or sign in at the address printed by `keyper ui`. Never ask them to paste the password.
- Missing credential: ask the owner to create a Managed credential in the local dashboard, bind the relevant template and review the destination. An owner can also import YAML with `keyper action import FILE`, check it with `keyper action test NAME` and approve it locally.
- Changed executable or unapproved draft: report the affected action name. Never bypass approval. Test does not make a network call.
- HTTP 401/403: explain that the owner should verify the credential scope. Do not try other credentials automatically.
- Output withheld: report that the response was blocked. Do not seek raw logs or work around filtering.

For an approved GitLab template, run `keyper run gitlab.example --input project=123 --json`. Inputs are ordinary strings and visible in shell history. For Python actions, inspect the approved `main` function's public arguments with `keyper action show NAME --json`. Default scripts can ask the parent to render the same approved request up to 20 times. For a trusted Python action, Keyper alone supplies the `secrets` argument. Never request or pass it yourself. Prefer a matching approved template when possible.

Owners can import a separate Python file with `keyper action import FILE.yaml --script FILE.py`. The approved copy lives in the vault. Never execute a working copy directly or re-import it on behalf of an agent. Ask the owner to review and approve any update locally.
