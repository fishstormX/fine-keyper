"""Trusted example. Use a dedicated demo key for this local signing action."""

import hashlib
import hmac


def main(build, *, secrets):
    if not build.isascii() or not build.isdecimal():
        return {"error": "Provide a numeric build ID"}
    payload = ("keyper-demo:build:" + build).encode("utf-8")
    signature = hmac.new(secrets["key"].encode("utf-8"), payload, hashlib.sha256)
    return {"build": build, "signature": signature.hexdigest()}
