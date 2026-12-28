# Third-party programs in the image

The container image ships the Debian packages of its base image. The programs below are used by seetact as separate processes under [ADR 0036](docs/adr/0036-copyleft-binaries-as-separate-processes.md); seetact does not link to them or include their code.

| Program | Debian package | Licence | Source |
|---|---|---|---|
| sqv (Sequoia PGP) | `sqv` | GPL-2.0-or-later; its library sequoia-openpgp is LGPL-2.0-or-later | The Debian source package `rust-sequoia-sqv` for the image's Debian release (`apt-get source sqv`), upstream https://gitlab.com/sequoia-pgp/sequoia-sqv |

Full licence texts are in the image under `/usr/share/doc/sqv/copyright` and `/usr/share/common-licenses/`.

# Python packages of the `ml` extra

The image installs seetact with its `ml` extra, the runtime of the local helper model ([ADR 0064](docs/adr/0064-local-helper-models.md)). Each package carries its own licence files in its installed metadata.

| Package | Licence | Notes |
|---|---|---|
| onnxruntime | MIT | Its binary includes Eigen, under MPL-2.0 (file-level copyleft; source at https://gitlab.com/libeigen/eigen), and Mbed TLS, used under Apache-2.0 (dual-licensed Apache-2.0 or GPL-2.0-or-later); the full list is in the package's `ThirdPartyNotices.txt`. https://github.com/microsoft/onnxruntime |
| numpy | BSD-3-Clause, with parts under 0BSD, MIT, Zlib and CC0-1.0 | https://github.com/numpy/numpy |
| protobuf | BSD-3-Clause | dependency of onnxruntime |
| flatbuffers | Apache-2.0 | dependency of onnxruntime |
| packaging | Apache-2.0 or BSD-2-Clause | dependency of onnxruntime |

# Third-party data in the package

| Data | Used for | Licence | Source |
|---|---|---|---|
| CrowdSec hub, scenario taxonomy | `teufelsberg/data/crowdsec_scenarios.json.gz`: explaining CrowdSec events on the event page (ADR 0056) | MIT, full text in `teufelsberg/data/CROWDSEC-HUB-LICENSE` | https://hub-cdn.crowdsec.net/master/taxonomy/scenarios.json, read on 2026-12-09; licence of https://github.com/crowdsecurity/hub |
| LOLRMM, remote monitoring and management tools catalogue | `teufelsberg/plugins/data/rmm.json`: recognising remote-access tools installed as Windows services (Wazuh collector, `corr.remote_access_after_outside_signin`) | Apache-2.0, full text in `teufelsberg/plugins/data/LOLRMM-LICENSE` | https://github.com/magicsword-io/LOLRMM, commit 0c2d56639673a232ff9d2548e16c6d045d3a1217 (2026-11-03) |
| MITRE ATT&CK®, Enterprise techniques and software | `teufelsberg/plugins/data/transfer_tools.json`: the technique ids and tool names of the data-transfer tools seetact recognises (Wazuh collector, `corr.transfer_tool_after_intrusion`) | ATT&CK Terms of Use: royalty-free licence to reproduce and distribute, with this notice | https://attack.mitre.org |
| Natural Earth, Admin 0 countries 1:50m | `teufelsberg/data/country_centroids.json`: where the live display marks a country (ADR 0041) | Public domain | https://github.com/nvkelso/natural-earth-vector, `geojson/ne_50m_admin_0_countries.geojson`, commit ca96624a56bd078437bca8184e78163e5039ad19 (2026-11-27) |
| Natural Earth, Admin 0 countries 1:110m | `teufelsberg/web/static/world.svg`: the live display's world map (ADR 0041), projected (Equal Earth), Antarctica left out | Public domain | https://github.com/nvkelso/natural-earth-vector, `geojson/ne_110m_admin_0_countries.geojson`, commit ca96624a56bd078437bca8184e78163e5039ad19 (2026-11-27), via `scripts/world_map.py` |

`country_centroids.json` holds only each country's code, English name and label point, extracted with `scripts/country_centroids.py`.

`transfer_tools.json` is written for seetact. Its entries reference ATT&CK technique ids, ATT&CK software (S1040 Rclone, S0095 ftp) and the procedure examples of techniques T1567.002, T1537 and T1048; one entry (restic) cites public incident reports instead. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK® is a registered trademark of The MITRE Corporation.

`crowdsec_scenarios.json.gz` is a **modified, derived extract**: only each scenario's label, description, ATT&CK tactics and CVEs, built with `scripts/crowdsec_scenarios.py`. It is not endorsed by CrowdSec.

`rmm.json` is a **modified, derived extract**: only tool names, executable names and Windows service names, lower-cased, with generic or very short names removed (`scripts/lolrmm.py` documents the filters). It is not the LOLRMM data set and is not endorsed by its authors.

# Third-party data downloaded at run time

| Data | Used for | Licence | Source |
|---|---|---|---|
| CrowdSec hub, scenario taxonomy | Explaining CrowdSec events (ADR 0056). Downloaded once a day into the data directory while a CrowdSec source exists, replacing the copy in the package. | MIT | https://hub-cdn.crowdsec.net/master/taxonomy/scenarios.json |
| BAAI/bge-small-en-v1.5, `onnx/model.onnx` and `vocab.txt` | Suggesting the names vulnerability catalogues use for a product (ADR 0064). Downloaded only when a person turns the local model on, from one pinned revision, checked by SHA-256, into the data directory; not shipped in the package or the image. | MIT (model card) | https://huggingface.co/BAAI/bge-small-en-v1.5, revision 5c38ec7c405ec4b44b94cc5a9bb96e735b38267a |
| DB-IP Lite (IP to City Lite, IP to Country Lite) | Locating hostile addresses on the live display (`geoip`, ADR 0041). Downloaded monthly into the data directory, not shipped in the package or the image. | CC BY 4.0. Every page that shows a location links to https://db-ip.com ("IP geolocation by DB-IP"). | https://db-ip.com/db/lite.php |
| DB-IP Lite (IP to ASN Lite) | The organisation that announces an address, on the event and episode pages (`geoip.organisation`, ADR 0070). Downloaded monthly into the data directory, not shipped in the package or the image. | CC BY 4.0 (checked 2026-12-13). Every page that shows an organisation links to https://db-ip.com ("IP geolocation by DB-IP"). | https://db-ip.com/db/download/ip-to-asn-lite |

A user who sets `geoip.file` to a MaxMind GeoLite2 file uses it under their own MaxMind account and licence; seetact never downloads or redistributes it.
