# Action cookbook

See [中文](actions.zh-CN.md). Start from a [template](../providers). Edit it in a trusted editor or use the dashboard. YAML is visible to local callers. **Use references, never literal credentials.**

## A complete binding

```yaml
name: work.open-mrs
description: "List open merge requests for a GitLab project."
credential: work
type: http
method: GET
url: https://gitlab.com/api/v4/projects/{{input.project}}/merge_requests
headers:
  PRIVATE-TOKEN: "{{secret.token}}"
query:
  state: opened
output: [iid, title, web_url]
```

The optional `description` is public text shown on action cards and in `keyper action list --json`. Templates copy it to new drafts. Editing it changes the approved YAML snapshot. Review the actual destination and parameters even when the description looks familiar.

Save as `mrs.yaml`. Execute these steps locally. The vault must be unlocked for runs.

```sh
keyper add work --fields token --group work
keyper action import mrs.yaml
keyper action test work.open-mrs
keyper action approve work.open-mrs
keyper run work.open-mrs --input project=123 --json
```

`keyper action create NAME --template gitlab --credential work` opens an editor. `edit NAME` edits the draft, `show NAME` or `export NAME` prints the YAML, `disable NAME` revokes approval, and `delete NAME` removes it. Each import replaces the same-name draft. Authorize using `approve NAME`. Inputs are strings, public, and supplied separately with repeated `--input key=value`.

## Requests and policies

**Owner approval.** Use `keyper action import mrs.yaml --approve` for one password prompt and one review. Add `--script FILE.py` for a separate script. Import without this switch saves a draft. The combined command checks the managed credential, referenced fields and fingerprint, then commits the reviewed snapshot and approval together. Failure or cancellation preserves the previous state. Edit and reimport to change the stored copy. Press Enter or y for HTTP. Type the exact name in the terminal for commands and all Python actions. Injected Python also requires `--allow-plaintext`. See [desktop review and terminal fallback](access.md#ask-and-wait) for submitted tickets.

**Owner policy.** Choose an unused rule name, authenticate and type the rule name to confirm. Prefer a fixed path. This example grants one GitLab endpoint with a fixed project ID. Replace the path placeholder in the YAML with `123` before requesting.

```sh
keyper policy add gitlab-read --credential work --host gitlab.com --method GET --path /api/v4/projects/123/merge_requests --header PRIVATE-TOKEN
keyper policy list --json
```

**Agent.** Submit `keyper action request mrs.yaml --json` for a new action. An exit code of zero acknowledges submission. Run only on `status: approved`. Stop on `pending`. Requests never replace existing content. Repeating identical content returns its current status. Review an existing draft with `keyper action approve work.open-mrs` as owner, or use **Actions → Review**. A rule applies to new requests only.

- No rules means no automatic approval. A rule matches the exact HTTPS host including explicit port, method, managed credential and one credential field (`--field token` by default). `--header Authorization` requires `Bearer {{secret.token}}`. `PRIVATE-TOKEN` and `X-API-Key` require the field alone. The only additional allowed headers are Accept, Content-Type and User-Agent. Other credential placements, Basic, signing, Python and commands always need a human.
- Omitting `--path` allows **every path** on that host. A fixed path matches a literal, not a pattern. Rules do not constrain public query parameters, bodies or returned fields. Trust the whole granted scope. Use dedicated least-privilege credentials and avoid endpoints that echo authentication or issue new credentials.
- Without [access controls](access.md), up to 32 proposals can be sealed while locked for human review after unlock. With user permissions configured, unlock before submitting. Unlock once after upgrading an existing vault to initialize the inbox. A delayed name conflict produces `action.request.rejected`. The owner can recheck with `keyper audit list --json`.
- `action.request.pending`, `action.approved.manual` and `action.approved.policy` distinguish outcomes. The last 500 events are retained. Automatic approvals include the rule name, action, digest and UTC time. If several rules match, the first by name wins. `keyper policy disable gitlab-read` revokes its grants without switching to another rule. Disabling, replacing or deleting a credential revokes approvals and disables its rules. Re-enabling the credential does not restore them. Choose a fresh name for a new rule.

## HTTP and signatures

- Fixed HTTPS origin, no redirects. GET (default), POST, PUT, PATCH or DELETE. Path inputs are escaped single segments. Put query parameters in `query`. Avoid secrets in URLs because upstream infrastructure may log them.
- Use string maps for `headers`, `query` and `form`. Choose either `form` or `json`. The JSON body supports nested objects, arrays, numbers, booleans and nulls. Quote values that must stay strings. For Basic Auth use `basic: ["{{secret.username}}", "{{secret.password}}"]`. Create the credential with `--fields username,password`.
- [HMAC example](../providers/hmac.yaml): replace the reserved example host first. `sign.message` specifies the exact UTF-8 bytes, after public input substitution. Use `sha256` or `sha512`, `hex` (default) or `base64`. Use `{{signature}}` in a header or body. It does not implement a vendor-specific canonicalization scheme.
- `output` selects top-level JSON fields on an object or each item in an array. Omit it only for trusted responses. A request times out after 25 seconds. Responses are limited to 2 MiB. Failed upstream bodies are not returned.

## Python

### Chat requests with nested JSON

For a single message, even a `type: http` action can use this request body.

```yaml
json:
  model: replace-with-your-model
  messages:
    - role: user
      content: "{{input.prompt}}"
  stream: false
```

For dynamic history, see [chat.py](../examples/python/chat.py) and [chat.yaml](../examples/python/chat.yaml). Python builds a list and calls `client.request(messages=messages)`. The exact value `messages: "{{input.messages}}"` preserves its JSON type. To build the whole body in Python, use `json: "{{input.body}}"` with `client.request(body=payload)`. This lets the script set every body field. Prefer a narrower template to keep the model or other options fixed. Caller data is never reinterpreted as template source. CLI inputs are still public strings.

Replace the placeholder endpoint and model with a trusted non-streaming chat service that returns `choices[0].message.content`. The prompt is visible in shell history and sent to the service. Skip credential creation if `model` already has a `key` field.

```sh
keyper add model --mode managed --fields key
keyper action import examples/python/chat.yaml --script examples/python/chat.py
keyper action test model.chat
keyper action approve model.chat
keyper run model.chat --input "prompt=Say hello" --json
```

### Explicit plaintext access

Only use this for reviewed code that must operate on a raw field. [trusted-sign.yaml](../examples/python/trusted-sign.yaml) declares `inject: [key]`, so [trusted-sign.py](../examples/python/trusted-sign.py) receives `def main(build, *, secrets)` and can use `secrets["key"]`. Use a separate test key for this demo. For ordinary signing, prefer the built-in HMAC template.

```sh
keyper add signing --mode managed --fields key
keyper action import examples/python/trusted-sign.yaml --script examples/python/trusted-sign.py
keyper action test local.sign
keyper action approve local.sign --allow-plaintext
keyper run local.sign --input build=17 --json
```

> [!WARNING]
> This is a standing grant to the approved script. Each run passes only the named fields through stdin as data, outside the source, arguments and environment. The script may store or transmit them anywhere. Review the entire script and confirm the fields in a terminal with `--allow-plaintext`. Do not combine `inject` with HTTP or command fields. Standalone scripts cannot use `client.request`. Never pass `secrets` via `--input`. Revoke access with `keyper action disable local.sign`.

**Upgrading** changes the embedded SDK fingerprint. Restart any running Keyper service with the new binary and re-approve Python actions. Recheck older HTTP actions that used unquoted JSON numbers or booleans. Migrate any credential references in command `env` to `stdin` and reapprove.

### Import a separate script

In `keyper ui`, choose **Actions → New action**. Load [chat.yaml](../examples/python/chat.yaml), then **Attach Python script** and select [chat.py](../examples/python/chat.py). You can edit the two fields separately. Saving creates a draft. Approve Python in a private terminal. Standard inline scripts also open in separate fields when Keyper can safely split them. Other YAML remains editable as written.

Use a UTF-8 `.py` file and a block-style YAML mapping with `type: python` and no `script` field. Keep secrets out of both files. The combined action must fit in 256 KiB. Import saves the code in the action. The original path is never opened at run time. Review the copy with `keyper action show NAME` in a private terminal. Review the destination, method, inputs, response fields and Python code before approving. The approval covers the action source, SDK and selected interpreter. Re-importing revokes approval even if the name stays the same.

From the repository root, choose an example below. Each uses a Managed credential with one field named `token`. Skip `keyper add` if it already exists. Enter values only at the hidden prompts.

**GitHub repositories.** Use a token with [repository metadata read access](https://docs.github.com/en/rest/repos/repos#list-repositories-for-the-authenticated-user). The [script](../examples/python/github-repos.py) checks up to five pages of 30 repositories, returning at most `limit` names (1–50, default 5).

```sh
keyper action import examples/python/github-repos.yaml --script examples/python/github-repos.py
keyper action test github.repos
keyper action approve github.repos
keyper run github.repos --input limit=3 --json
```

**GitLab review queue.** Use a token that can [list project merge requests](https://docs.gitlab.com/api/merge_requests/#list-project-merge-requests). Replace `123` with a numeric project ID. The [script](../examples/python/gitlab-review.py) separates drafts from the 100 most recently updated open merge requests. To restrict callers to one project, replace `{{input.project}}` in the URL with that project's ID before approval.

```sh
keyper add gitlab --mode managed --fields token
keyper action import examples/python/gitlab-review.yaml --script examples/python/gitlab-review.py
keyper action test gitlab.review
keyper action approve gitlab.review
keyper run gitlab.review --input project=123 --json
```

**Signed build notification.** This action sends a POST. First change `https://example.invalid/events` in the [template](../examples/python/signed-event.yaml) to a trusted test endpoint. The [script](../examples/python/signed-event.py) accepts a numeric build ID and `passed` or `failed`. The receiver must parse the JSON body, verify `X-Signature` as the hex HMAC-SHA256 of the decoded `message` string's exact UTF-8 bytes, and return JSON such as `{"accepted":true}`. The signature excludes the outer JSON wrapper. Only use a receiver with this contract.

```sh
keyper add hooks --mode managed --fields token
keyper action import examples/python/signed-event.yaml --script examples/python/signed-event.py
keyper action test hooks.notify
keyper action approve hooks.notify
keyper run hooks.notify --input build=17 --input status=passed --json
```

`action test` checks the binding and fingerprint without executing the script. Exercise the examples locally with fictional credentials using `go test -v -count=1 -run 'TestPythonExamples|TestPythonChat|TestTrustedPython' ./...` with Python 3 on PATH.

### Inline scripts and runtime

[Python example](../providers/python.yaml) embeds the script in the action itself. Change its credential to an existing GitHub binding. Use a trusted Python 3 executable on PATH. The runner starts it in isolated mode without site packages, in a temporary directory. Use the standard library and the [bundled helper](../sdk/python/keyper.py).

```python
from keyper import client

def main(project):
    rows = client.request(project=project)
    return [row["title"] for row in rows]
```

For this example change the GitLab YAML above to `type: python` and indent the code under `script: |`. The function receives public inputs. Each call uses the same fixed request template. Return a JSON value. The runner accepts up to 20 requests and a 60-second overall timeout. There is no Python package to install. Python isolation flags do **not** sandbox code.

## Trusted commands

[Command example](../providers/command.yaml) uses a fixed absolute executable and static arguments. Choose a native binary you trust. Keep `env` static and public. Supply secret fields with `stdin: "{{secret.token}}"`. Use a YAML block scalar if a trailing newline is required. Runtime arguments are rejected. There is no shell interpolation. The child receives plaintext and may retain it. Only the executable itself is fingerprinted, not its dependent files. Do not authorize a general interpreter, shell, plugin loader or a program with untrusted configuration.
