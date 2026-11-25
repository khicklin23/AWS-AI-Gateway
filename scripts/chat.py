#!/usr/bin/env python3
"""Tiny CLI client: python scripts/chat.py "How many PTO days do new employees get?"

Reads AIGW_API_URL and AIGW_API_KEY from the environment or the local, git-ignored
.env file. Never prints the API key.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"


def load_env() -> dict[str, str]:
    values = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip()
    values.update({k: v for k, v in os.environ.items() if k.startswith("AIGW_")})
    return values


def send(prompt: str, user: str | None = None, api_key: str | None = None, url: str | None = None):
    env = load_env()
    url = url or env.get("AIGW_API_URL")
    api_key = env.get("AIGW_API_KEY") if api_key is None else api_key
    if not url:
        sys.exit("AIGW_API_URL is not set (see .env)")
    body = {"prompt": prompt}
    if user:
        body["user"] = user
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["x-api-key"] = api_key
    req = urllib.request.Request(  # noqa: S310 - URL comes from our own config
        url, data=json.dumps(body).encode(), headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310  # nosec B310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("prompt")
    parser.add_argument("--user", default="demo")
    args = parser.parse_args()
    status, raw = send(args.prompt, args.user)
    try:
        print(status, json.dumps(json.loads(raw), indent=2))
    except json.JSONDecodeError:
        print(status, raw)
    return 0 if status == 200 else 1


if __name__ == "__main__":
    sys.exit(main())
