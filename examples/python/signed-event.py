"""Send a build event. The receiver verifies the decoded message field."""

import json

from keyper import client


def main(build, status):
    if not build.isascii() or not build.isdecimal():
        return {"error": "Provide a numeric build ID"}
    if status not in ("passed", "failed"):
        return {"error": "Expected passed or failed"}

    message = json.dumps({"build": build, "status": status}, separators=(",", ":"))
    response = client.request(message=message)
    return {"accepted": response["accepted"]}
