"""Reading CPE names for the inventory (ADR 0051)."""

from __future__ import annotations

import pytest

from teufelsberg.cpe import Cpe, CpeError, parse, product_cpe


@pytest.mark.parametrize(
    ("text", "key", "version"),
    [
        ("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "o:fortinet:fortios", "*"),
        ("cpe:2.3:o:fortinet:fortios", "o:fortinet:fortios", "*"),
        ("CPE:2.3:O:Fortinet:FortiOS:7.4.3", "o:fortinet:fortios", "7.4.3"),
        ("cpe:/o:redhat:enterprise_linux:10.3", "o:redhat:enterprise_linux", "10.3"),
        ("cpe:/a:redhat:acm:2.15::el9", "a:redhat:acm", "2.15"),
        ("cpe:2.3:a:jc21:nginx_proxy_manager:-", "a:jc21:nginx_proxy_manager", "-"),
        (
            "cpe:2.3:a:ssh_\\&_web_terminal_project:ssh_\\&_web_terminal",
            "a:ssh_\\&_web_terminal_project:ssh_\\&_web_terminal",
            "*",
        ),
        ("cpe:2.3:a:vendor:prod\\:uct:1.0", "a:vendor:prod\\:uct", "1.0"),
    ],
)
def test_both_forms_are_read(text: str, key: str, version: str) -> None:
    cpe = parse(text)
    assert cpe.key == key
    assert cpe.version == version


@pytest.mark.parametrize(
    "text",
    [
        "",
        "fortinet:fortios",
        "cpe:2.3:x:fortinet:fortios",
        "cpe:2.3:o:fortinet",
        "cpe:2.3:o:*:fortios",
        "cpe:2.3:o:fortinet:-",
        "cpe:2.3:o:fortinet:forti os",
        "cpe:2.3:o:fortinet:fortios\\",
        "cpe:2.3:o:" + "a" * 300 + ":x",
    ],
)
def test_wrong_cpes_are_refused(text: str) -> None:
    with pytest.raises(CpeError):
        parse(text)


def test_a_product_cpe_has_no_version() -> None:
    assert product_cpe("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*") == Cpe(
        "o", "fortinet", "fortios"
    )
    assert product_cpe("cpe:/o:fortinet:fortios").formatted() == (
        "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"
    )
    assert product_cpe("cpe:2.3:o:fortinet:fortios").short() == "cpe:2.3:o:fortinet:fortios"
    with pytest.raises(CpeError, match="version in its own field"):
        product_cpe("cpe:2.3:o:fortinet:fortios:7.4.3")
