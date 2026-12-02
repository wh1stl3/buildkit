import hashlib
import json
import sys
from pathlib import Path

name, output, *inputs = sys.argv[1:]
contents = [Path(path).read_bytes() for path in inputs]
if contents[0] == b"FAIL\n":
    print("fixture requested failure", file=sys.stderr)
    raise SystemExit(7)
if name == "definition":
    kernel = json.loads(contents[0])
    if set(kernel) != {"format", "payload"} or kernel["format"] != "fixture-kernel-v1":
        raise ValueError("invalid fixture kernel")
result = {"node": name, "inputs": [hashlib.sha256(x).hexdigest() for x in contents]}
Path(output).write_text(json.dumps(result, sort_keys=True), encoding="utf-8")
