"""Download the unchanged, pinned Microsoft sample; fail on HTTP/hash errors."""

import hashlib
import json
import sys
import urllib.request
from pathlib import Path

if __name__ == "__main__":
    pin = json.loads(Path(__file__).with_name("upstream.json").read_text())
    url = f"https://raw.githubusercontent.com/{pin['repository']}/{pin['commit']}/{pin['path']}"
    with urllib.request.urlopen(url, timeout=30) as response:
        source = response.read()
    digest = hashlib.sha256(source).hexdigest()
    if digest != pin["sha256"]:
        raise SystemExit(
            f"Sample SHA-256 mismatch: expected {pin['sha256']}, got {digest}"
        )
    Path(sys.argv[1]).write_bytes(source)
    print(f"Verified sample: {url} (sha256={digest})")
