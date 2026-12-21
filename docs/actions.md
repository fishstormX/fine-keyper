# Action cookbook

See [中文](actions.zh-CN.md). Start from a [template](../providers). Edit it in a trusted editor or use the dashboard. YAML is visible to local callers. **Use references, never literal credentials.**

## A complete binding

```yaml
name: work.open-mrs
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

Save as `mrs.yaml`. Execute these steps locally. The vault must be unlocked for runs.

```sh
keyper add work --fields token --group work
keyper action import mrs.yaml
keyper action test work.open-mrs
keyper action approve work.open-mrs
keyper run work.open-mrs --input project=123 --json
```

`keyper action create NAME --template gitlab --credential work` opens an editor. `edit NAME` edits the draft, `show NAME` or `export NAME` prints the YAML, `disable NAME` revokes approval, and `delete NAME` removes it. Each import replaces the same-name draft. Authorize using `approve NAME`. Inputs are strings, public, and supplied separately with repeated `--input key=value`.

## HTTP and signatures

- Fixed HTTPS origin, no redirects. GET (default), POST, PUT, PATCH or DELETE. Path inputs are escaped single segments. Put query parameters in `query`. Avoid secrets in URLs because upstream infrastructure may log them.
- Supply string maps for `headers`, `query` and either `json` or `form`. For Basic Auth use `basic: ["{{secret.username}}", "{{secret.password}}"]`. Create the credential with `--fields username,password`.
- [HMAC example](../providers/hmac.yaml): replace the reserved example host first. `sign.message` specifies the exact UTF-8 bytes, after public input substitution. Use `sha256` or `sha512`, `hex` (default) or `base64`. Use `{{signature}}` in a header or body. It does not implement a vendor-specific canonicalization scheme.
- `output` selects top-level JSON fields on an object or each item in an array. Omit it only for trusted responses. A request times out after 25 seconds. Responses are limited to 2 MiB. Failed upstream bodies are not returned.

## Python

[Python example](../providers/python.yaml) embeds the script in the action itself. Change its credential to an existing GitHub binding. Use a trusted Python 3 executable on PATH. The runner starts it in isolated mode without site packages, in a temporary directory. Use the standard library and the [bundled helper](../sdk/python/keyper.py).

```python
from keyper import client

def main(project):
    rows = client.request(project=project)
    return [row["title"] for row in rows]
```

For this example change the GitLab YAML above to `type: python` and indent the code under `script: |`. The function receives public inputs. Each call uses the same fixed request template. Return a JSON value. The runner accepts up to 20 requests and a 60-second overall timeout. There is no Python package to install. Python isolation flags do **not** sandbox code.

## Trusted commands

[Command example](../providers/command.yaml) uses a fixed absolute executable and static arguments. Choose a native binary you trust. Map secret fields in `env` or supply `stdin: "{{secret.token}}"`. Use a YAML block scalar if a trailing newline is required. Runtime arguments are rejected. There is no shell interpolation. The child receives plaintext and may retain it. Only the executable itself is fingerprinted, not its dependent files. Do not authorize a general interpreter, shell, plugin loader or a program with untrusted configuration.
