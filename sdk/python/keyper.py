"""Fine Keyper action runner. Only explicitly trusted scripts receive secrets."""
import json
import sys
import contextlib

_wire = sys.stdout


def _send(message):
    _wire.write(json.dumps(message, allow_nan=False) + "\n")
    _wire.flush()


class Client:
    def request(self, **inputs):
        """Fill the approved template. Whole JSON values retain their types."""
        if "secrets" in job:
            raise RuntimeError("Standalone scripts have no HTTP template")
        _send({"request": inputs})
        return json.loads(sys.stdin.readline())["result"]


client = Client()
sys.modules["keyper"] = sys.modules[__name__]
if __name__ == "__main__":
    job = json.loads(sys.stdin.readline())
    with contextlib.redirect_stdout(sys.stderr):
        scope = {"__name__": "action"}
        if "secrets" in job:
            job["inputs"]["secrets"] = job["secrets"]
        exec(compile(job["source"], "<approved-action>", "exec"), scope)
        _send({"result": scope["main"](**job["inputs"])})
