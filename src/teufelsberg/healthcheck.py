# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The container's health check: ``/healthz`` on this machine, over HTTPS or HTTP.

seetact serves one or the other depending on ``server.tls.mode`` (ADR 0046), so this
tries HTTPS first and then HTTP. Over HTTPS the certificate is not checked: the
request goes to 127.0.0.1, inside the container, to the server's own certificate.
"""

from __future__ import annotations

import os
import ssl
import sys
import urllib.request


def _port() -> int:
    if os.environ.get("SEETACT_WATCHER_CONFIG"):  # the watcher (ADR 0065)
        try:
            from teufelsberg.sentinel.config import load_watcher

            return load_watcher().listen_port
        except Exception:
            return 8091
    if os.environ.get("SEETACT_SENTINEL_CONFIG"):  # the sentinel (ADR 0065): its own port
        try:
            from teufelsberg.sentinel.config import load

            return load().listen_port
        except Exception:  # an unreadable configuration: the service does not run either
            return 8090
    for name in ("SEETACT_SERVER__PORT", "TEUFELSBERG_SERVER__PORT"):
        value = os.environ.get(name, "")
        if value.isdigit():
            return int(value)
    return 8080


def healthy(port: int, timeout: float = 4.0) -> bool:
    local = ssl.create_default_context()
    local.check_hostname = False
    local.verify_mode = ssl.CERT_NONE  # 127.0.0.1: the server's own certificate
    for scheme, context in (("https", local), ("http", None)):
        try:
            with urllib.request.urlopen(  # noqa: S310 - a fixed local URL
                f"{scheme}://127.0.0.1:{port}/healthz", timeout=timeout, context=context
            ) as response:
                return bool(response.status == 200)
        except OSError:
            continue
    return False


if __name__ == "__main__":
    sys.exit(0 if healthy(_port()) else 1)
