"""Fine Keyper's line-based SDK. The parent owns credentials and HTTP policy."""
import json
import sys
import contextlib

_wire = sys.stdout


def _send(message):
    _wire.write(json.dumps(message, allow_nan=False) + "\n")
    _wire.flush()


class Client:
    def request(self, **inputs):
        """Call this action's fixed HTTP template with named string inputs."""
        _send({"request": {k: str(v) for k, v in inputs.items()}})
        return json.loads(sys.stdin.readline())["result"]


client = Client()
sys.modules["keyper"] = sys.modules[__name__]
if __name__ == "__main__":
    job = json.loads(sys.stdin.readline())
    with contextlib.redirect_stdout(sys.stderr):
        scope = {"__name__": "action"}
        exec(compile(job["source"], "<approved-action>", "exec"), scope)
        _send({"result": scope["main"](**job["inputs"])})
