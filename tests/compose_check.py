"""Check the default loopback-only Compose deployment without external dependencies."""

import time
import urllib.error
import urllib.request
from pathlib import Path


def check():
    token = next(
        line.partition("=")[2]
        for line in Path(".env").read_text().splitlines()
        if line.startswith("ADMIN_TOKEN=")
    )
    base = "http://127.0.0.1:8180"
    with urllib.request.urlopen("http://127.0.0.1:8090/", timeout=5) as response:
        assert response.read() == b"Turing Wall test origin"
    try:
        urllib.request.urlopen(base + "/", timeout=5)
    except urllib.error.HTTPError as exc:
        assert exc.code == 401
    else:
        raise AssertionError("console was not protected")
    request = urllib.request.Request(base + "/", headers={"Authorization": "Bearer " + token})
    for _ in range(24):
        with urllib.request.urlopen(request, timeout=5) as response:
            html = response.read().decode()
            if "网关已同步" in html:
                print("Origin, authorization and gateway sync passed.")
                return
        time.sleep(2)
    raise AssertionError("gateway did not acknowledge the control plane")


if __name__ == "__main__":
    check()
