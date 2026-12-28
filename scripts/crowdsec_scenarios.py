# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Build the CrowdSec scenario extract shipped in the package (ADR 0056).

CrowdSec's hub is MIT-licensed (https://github.com/crowdsecurity/hub, LICENSE). The
extract keeps only what an explanation shows: label, description, ATT&CK tactics and
CVEs of each scenario. Run it by hand when refreshing the copy in the package:

    curl -sSfo /tmp/scenarios.json https://hub-cdn.crowdsec.net/master/taxonomy/scenarios.json
    python -I scripts/crowdsec_scenarios.py /tmp/scenarios.json \
        src/teufelsberg/data/crowdsec_scenarios.json.gz

The downloaded file is untrusted input: run with ``python -I`` from outside its folder.
"""

from __future__ import annotations

import gzip
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from teufelsberg.scenarios import URL, extract, parse


def main(source: str, target: str) -> None:
    scenarios = parse(Path(source).read_bytes())
    document = {
        "source": URL,
        "licence": "MIT, CrowdSecurity (github.com/crowdsecurity/hub)",
        "extracted_at": datetime.now(UTC).date().isoformat(),
        "scenarios": extract(scenarios),
    }
    body = json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    Path(target).write_bytes(gzip.compress(body.encode("utf-8"), mtime=0))
    print(f"{len(scenarios)} scenarios -> {target}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
