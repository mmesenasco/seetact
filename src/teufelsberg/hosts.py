# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Host names a requester chose (ADR 0022, "Entities", amended 2026-11-26).

A reverse proxy or a web detection engine reports the host name the client sent
(an HTTP Host header, a TLS SNI). That name is attacker-controlled: a scanner can
invent any number of them. Only a name under one of the site's ``domains``, or a
host name the inventory knows, is a target of ours. The proxy's default host,
which answers requests to its bare address or with an unknown name, never is.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Iterable

# Nginx Proxy Manager's catch-all host: requests to the proxy's address or with an
# unknown host name, not to one of the sites behind it.
DEFAULT_HOSTS = frozenset({"localhost-nginx-proxy-manager"})

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
DOMAIN = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")


def normalize_host(value: str) -> str:
    return value.strip().lower().rstrip(".")


def normalize_domain(value: str) -> str:
    """A configured domain: lower case, no trailing dot, Unicode names in their ASCII
    (IDNA) form. Refuses addresses, schemes, wildcards and a top-level domain alone,
    which would cover the whole internet."""
    domain = normalize_host(value)
    invalid = f"{value!r} is not a domain name (e.g. example.com; no address, scheme or *)"
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError(invalid)
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError(invalid) from None
    if not domain or len(domain) > 253 or not DOMAIN.match(domain):
        raise ValueError(invalid)
    if "." not in domain:
        raise ValueError(f"{value!r} is a top-level domain alone; name your own (e.g. example.com)")
    return domain


MAX_DOMAINS = 50


def normalize_domains(values: Iterable[str]) -> list[str]:
    """A site's domains: each normalized, duplicates removed, sorted; at most 50."""
    domains = sorted({normalize_domain(v) for v in values if v.strip()})
    if len(domains) > MAX_DOMAINS:
        raise ValueError(f"at most {MAX_DOMAINS} domains per site")
    return domains


def redundant(domains: Iterable[str]) -> dict[str, str]:
    """Domains already covered by another one in the list (subdomains are included):
    kept, but worth pointing out. Maps each to the domain that covers it."""
    listed = sorted(set(domains), key=len)
    out: dict[str, str] = {}
    for d in listed:
        for parent in listed:
            if parent != d and d.endswith("." + parent):
                out[d] = parent
                break
    return out


def recognised(host: str, domains: Iterable[str], hostnames: Collection[str]) -> bool:
    """Whether a requested host name is one of ours."""
    name = normalize_host(host)
    if not name or name in DEFAULT_HOSTS:
        return False
    if any(name == d or name.endswith("." + d) for d in domains):
        return True
    return name in hostnames


MAX_PUBLIC_ADDRESSES = 16
WIDEST = {4: 24, 6: 48}  # a block wider than this is not one organisation's addresses


def normalize_public_addresses(values: Iterable[str]) -> list[str]:
    """A site's own public addresses (ADR 0057): addresses or small blocks routed on the
    internet, as networks in their canonical form, sorted; at most 16. Private,
    documentation, loopback, link-local, multicast and reserved ranges are refused."""
    out: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    for value in values:
        text = str(value).strip()
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise ValueError(f"{text!r} is not an address or a block of addresses") from None
        if not net.is_global or net.is_multicast:
            raise ValueError(f"{text!r} is not a public address on the internet")
        if net.prefixlen < WIDEST[net.version]:
            raise ValueError(
                f"{text!r} is wider than /{WIDEST[net.version]}: list your own addresses"
            )
        out.add(net)
    if len(out) > MAX_PUBLIC_ADDRESSES:
        raise ValueError(f"at most {MAX_PUBLIC_ADDRESSES} public addresses")
    return [str(n) for n in sorted(out, key=lambda n: (n.version, n))]


# --- names that look like the site's domains (level 0, PR B) ---------------------------
#
# A requested name that is not ours but resembles one of the site's domains may be
# phishing being prepared, or a test of what the server answers. Deterministic, a closed
# set of kinds, and bounded: the name is the attacker's.

LOOKALIKE_KINDS = ("homoglyph", "typo", "tld", "embedded")
# second-level labels under a two-letter country code that are part of the suffix
_SECOND_LEVEL = frozenset({"co", "com", "net", "org", "gov", "ac", "edu", "ne", "or", "go"})
# words added to a brand in phishing names: a short fixed list
LOOKALIKE_WORDS = frozenset(
    {"login", "secure", "account", "support", "verify", "mail", "portal", "sso", "auth"}
)
# characters that look like Latin ones; Cyrillic and Greek kept to the obvious ones
_SKELETON = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "\u0430": "a",  # cyrillic small letter a
        "\u0435": "e",  # cyrillic small letter ie
        "\u043e": "o",  # cyrillic small letter o
        "\u0440": "p",  # cyrillic small letter er
        "\u0441": "c",  # cyrillic small letter es
        "\u0443": "y",  # cyrillic small letter u
        "\u0445": "x",  # cyrillic small letter ha
        "\u0456": "i",  # cyrillic small letter byelorussian-ukrainian i
        "\u0458": "j",  # cyrillic small letter je
        "\u0455": "s",  # cyrillic small letter dze
        "\u0501": "d",  # cyrillic small letter komi de
        "\u03bf": "o",  # greek small letter omicron
        "\u03bd": "v",  # greek small letter nu
        "\u03b1": "a",  # greek small letter alpha
        "\u03b5": "e",  # greek small letter epsilon
        "\u03b9": "i",  # greek small letter iota
        "\u03ba": "k",  # greek small letter kappa
        "\u03c1": "p",  # greek small letter rho
        "\u03c4": "t",  # greek small letter tau
        "\u03c5": "u",  # greek small letter upsilon
    }
)
_MIN_TYPO = 5  # shorter labels differ by one letter from too many real names
_MAX_LOOKALIKE = 255


def _unicode_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return label
    return label


def _split(name: str) -> tuple[str, str] | None:
    """(registrable label, suffix) of a name, without a public suffix list: the last
    label is the suffix, or the last two when the second is a known second level under
    a country code ("example.co.uk" is ("example", "co.uk"))."""
    labels = [label for label in name.split(".") if label]
    if len(labels) < 2:
        return None
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return labels[-3], ".".join(labels[-2:])
    return labels[-2], labels[-1]


def _skeleton(label: str) -> str:
    return label.translate(_SKELETON).replace("rn", "m").replace("vv", "w")


def _distance(a: str, b: str, bound: int) -> int:
    """Optimal string alignment distance (Damerau-Levenshtein with adjacent swaps),
    stopping early above ``bound``."""
    if abs(len(a) - len(b)) > bound:
        return bound + 1
    previous2: list[int] = []
    previous = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        current = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            current[j] = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                current[j] = min(current[j], previous2[j - 2] + 1)
        if min(current) > bound:
            return bound + 1
        previous2, previous = previous, current
    return previous[-1]


def lookalike(host: str, domains: Iterable[str]) -> tuple[str, str] | None:
    """The site's domain a requested name imitates, and how (``LOOKALIKE_KINDS``), or
    None. Only for names that are not ours: call it after ``recognised``.

    - ``homoglyph``: the same once look-alike characters are mapped ("examp1e.com",
      "example.com" with a Cyrillic e for the first letter, "exarnple.com");
    - ``typo``: one letter changed, added, removed or swapped (two from 10 letters on);
      never for labels under 5 letters;
    - ``tld``: the same label under another ending ("example.co");
    - ``embedded``: the domain inside a longer name ("example.com.attacker.net",
      "login-example-com.attacker.net"), or the label with a common word
      ("example-login.com", "secure-example.net").
    """
    name = normalize_host(host)[:_MAX_LOOKALIKE]
    if not name or name in DEFAULT_HOSTS:
        return None
    try:
        ipaddress.ip_address(name.strip("[]"))
        return None
    except ValueError:
        pass
    split = _split(name)
    if split is None:
        return None
    label, suffix = _unicode_label(split[0]), split[1]
    whole = ".".join(_unicode_label(part) for part in name.split("."))
    for domain in domains:
        own = _split(domain)
        if own is None:
            continue
        own_label, own_suffix = own
        if label == own_label and suffix != own_suffix:
            return domain, "tld"
        if label != own_label and _skeleton(label) == _skeleton(own_label):
            return domain, "homoglyph"
        if len(own_label) >= _MIN_TYPO and label != own_label:
            bound = 1 if len(own_label) < 10 else 2
            if _distance(label, own_label, bound) <= bound:
                return domain, "typo"
        registrable = f"{own_label}.{own_suffix}"
        if (
            whole.startswith(registrable + ".")
            or registrable.replace(".", "-") in whole
            or any(
                part in (f"{own_label}-{word}", f"{word}-{own_label}")
                for part in whole.split(".")
                for word in LOOKALIKE_WORDS
            )
        ):
            return domain, "embedded"
    return None
