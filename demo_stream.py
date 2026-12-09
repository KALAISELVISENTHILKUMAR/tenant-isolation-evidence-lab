"""Exercise the local intake over a long-lived pipe using only synthetic fixtures."""
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def receive(proc, request_id, model):
    payload = json.dumps({"request_id": request_id, "model": model}).encode()
    proc.stdin.write(payload + b"\n")
    proc.stdin.flush()
    if not select.select([proc.stdout], [], [], 3)[0]:
        raise RuntimeError("did not receive a live decision")
    result = json.loads(proc.stdout.readline())
    if result["request_id"] != request_id:
        raise RuntimeError("mis-correlated response")
    return result


def run(args, checker):
    with subprocess.Popen([sys.executable, "-B", "stream.py", *args], cwd=HERE,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            result = checker(proc)
            proc.stdin.close()
            if proc.wait(timeout=3) != 2:
                raise RuntimeError("invalid input must be reflected in the EOF status")
            return result
        finally:
            if proc.poll() is None:
                proc.kill()


import hashlib


def demo():
    evidence = json.loads((HERE / "aligned.json").read_text())
    pin = hashlib.sha256(json.dumps(evidence, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=True).encode("ascii")).hexdigest()

    def check(proc):
        first = receive(proc, "first", evidence)
        bad = receive(proc, "wrong-pin", json.loads((HERE / "needs-review.json").read_text()))
        last = receive(proc, "last", evidence)
        return [first["decision"], bad["decision"], last["decision"]]

    return run(["--expected-model-sha256", pin], check)


if __name__ == "__main__":
    print(json.dumps(demo()))
