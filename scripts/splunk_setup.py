#!/usr/bin/env python3
"""Configure local Splunk for the gateway (PROJECT_SPEC.md P8.3, P8.5, P8.6). Idempotent.

Creates index `aigw`, sourcetypes `aigw:decision` and `aigw:ava` (KV_MODE=json), an HEC token
limited to that index, the D1-D7 saved searches from splunk/detections.spl, and the
dashboard from splunk/dashboard.xml. The HEC token is written to splunk/.env.

  python scripts/splunk_setup.py
"""

import base64
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPLUNK_DIR = ROOT / "splunk"
ENV_FILE = SPLUNK_DIR / ".env"
MGMT = "https://127.0.0.1:8089"
INDEX, SOURCETYPE, HEC_NAME, VIEW = "aigw", "aigw:decision", "aigw-forwarder", "aigw_overview"
AVA_SOURCETYPE = "aigw:ava"  # Verified Access access logs (OCSF), emails hashed by the forwarder

# Local Splunk uses a self-signed certificate; only ever talk to 127.0.0.1.
_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE


def read_env() -> dict[str, str]:
    if not ENV_FILE.exists():
        sys.exit("splunk/.env not found: copy splunk/.env.example and set SPLUNK_PASSWORD")
    out = {}
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def write_env_value(key: str, value: str) -> None:
    lines = ENV_FILE.read_text(encoding="utf-8").splitlines()
    lines = [ln for ln in lines if not ln.startswith(f"{key}=")] + [f"{key}={value}"]
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


class Splunk:
    def __init__(self, password: str):
        token = base64.b64encode(f"admin:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}"}

    def request(self, method: str, path: str, data: dict | None = None) -> tuple[int, dict]:
        url = f"{MGMT}{path}{'&' if '?' in path else '?'}output_mode=json"
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=body, headers=self.headers, method=method)  # noqa: S310
        try:
            with urllib.request.urlopen(req, context=_CTX, timeout=30) as resp:  # noqa: S310  # nosec B310
                raw = resp.read()
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as err:
            raw = err.read()
            try:
                return err.code, json.loads(raw)
            except json.JSONDecodeError:
                return err.code, {"raw": raw[:300].decode(errors="replace")}

    def upsert(self, collection: str, name: str, fields: dict) -> str:
        """Create `name` in a REST collection, or update it if it already exists."""
        status, body = self.request("POST", collection, {"name": name, **fields})
        if status in (200, 201):
            return "created"
        if status == 409 or "already exists" in json.dumps(body):
            item = f"{collection}/{urllib.parse.quote(name, safe='')}"
            status, body = self.request("POST", item, fields)
            if status in (200, 201):
                return "updated"
        raise RuntimeError(f"{collection} {name}: HTTP {status} {body}")


def wait_until_up(splunk: Splunk, timeout_s: int = 300) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            status, _ = splunk.request("GET", "/services/server/info")
            if status == 200:
                return
            if status == 401:
                sys.exit("Splunk rejected the admin password in splunk/.env")
        except (urllib.error.URLError, ConnectionError, TimeoutError, ssl.SSLError):
            pass
        print("waiting for Splunk to start...")
        time.sleep(10)
    sys.exit("Splunk did not come up on 127.0.0.1:8089")


def parse_detections() -> list[tuple[str, str, str]]:
    """Return (id, title, search) for each '# Dn: title' block in detections.spl."""
    text = (SPLUNK_DIR / "detections.spl").read_text(encoding="utf-8")
    blocks = []
    for m in re.finditer(r"^# (D\d+): (.+)$", text, re.MULTILINE):
        rest = text[m.end() :]
        nxt = re.search(r"^# D\d+: ", rest, re.MULTILINE)
        body = rest[: nxt.start()] if nxt else rest
        lines = [ln for ln in body.splitlines() if ln.strip() and not ln.startswith("#")]
        blocks.append((m.group(1), m.group(2).strip(), "\n".join(lines)))
    return blocks


def main() -> int:
    env = read_env()
    splunk = Splunk(env["SPLUNK_PASSWORD"])
    wait_until_up(splunk)

    # Match the CloudWatch retention (30 days) and cap disk use on the laptop.
    index_settings = {"frozenTimePeriodInSecs": str(30 * 86400), "maxTotalDataSizeMB": "2048"}
    print("index:", splunk.upsert("/services/data/indexes", INDEX, index_settings))
    for sourcetype in (SOURCETYPE, AVA_SOURCETYPE):
        print(
            f"sourcetype {sourcetype}:",
            splunk.upsert(
                "/servicesNS/nobody/search/configs/conf-props",
                sourcetype,
                {"KV_MODE": "json", "SHOULD_LINEMERGE": "false", "category": "Custom"},
            ),
        )

    # Enable HEC globally, then a token that can only write to the aigw index.
    status, body = splunk.request(
        "POST", "/servicesNS/nobody/splunk_httpinput/data/inputs/http/http", {"disabled": "0"}
    )
    if status not in (200, 201):
        raise RuntimeError(f"enable HEC: HTTP {status} {body}")
    print(
        "hec token:",
        splunk.upsert(
            "/servicesNS/nobody/splunk_httpinput/data/inputs/http",
            HEC_NAME,
            {"index": INDEX, "indexes": INDEX, "sourcetype": SOURCETYPE},
        ),
    )
    status, body = splunk.request(
        "GET", f"/servicesNS/nobody/splunk_httpinput/data/inputs/http/{HEC_NAME}"
    )
    write_env_value("SPLUNK_HEC_TOKEN", body["entry"][0]["content"]["token"])
    print("hec token written to splunk/.env (not printed)")

    for det_id, title, search in parse_detections():
        name = f"AIGW {det_id} - {title}"
        result = splunk.upsert(
            "/servicesNS/nobody/search/saved/searches",
            name,
            {"search": search, "dispatch.earliest_time": "-24h", "dispatch.latest_time": "now"},
        )
        print(f"saved search {name!r}: {result}")

    xml = (SPLUNK_DIR / "dashboard.xml").read_text(encoding="utf-8")
    print(
        "dashboard:",
        splunk.upsert("/servicesNS/nobody/search/data/ui/views", VIEW, {"eai:data": xml}),
    )
    print(f"\nDone. Dashboard: http://127.0.0.1:8000/en-US/app/search/{VIEW}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
