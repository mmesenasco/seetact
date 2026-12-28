"""What an event means, in words (problem 24 of the lab notes, ADR 0055).

The explanation is composed from what the event already carries; it never breaks:
missing, malformed or hostile data falls back to the sentence of the event's category.
"""

from __future__ import annotations

from typing import Any

import pytest

from teufelsberg.collectors.m365 import mapping as m365
from teufelsberg.collectors.opencanary.mapping import LOGTYPES
from teufelsberg.explain import CATEGORY_TEXT, OPENCANARY_ACTIONS, explain
from teufelsberg.plugins.api import CORE_CATEGORIES


def _event(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "category": "network",
        "type": "suricata.attempted_recon",
        "source": "ids",
        "actor": "203.0.113.9",
        "actor_internal": False,
        "target": "app.example.org",
        "attributes": {},
    }
    base.update(over)
    return base


def _text(x: dict[str, Any]) -> str:
    return " ".join(p["text"] for p in x["what"]) + " " + x["means"]


def test_every_category_has_its_sentence() -> None:
    assert CATEGORY_TEXT.keys() >= CORE_CATEGORIES
    for category in CORE_CATEGORIES:
        x = explain(_event(category=category, type="x.y"))
        assert x["what"]
        assert x["means"]


def test_every_opencanary_action_has_its_sentence() -> None:
    actions = {action for service, action, _sev in LOGTYPES.values() if service != "user"}
    assert actions <= OPENCANARY_ACTIONS.keys()


def test_every_nextcloud_type_has_its_sentence() -> None:
    from teufelsberg.explain import NEXTCLOUD_TEXT, explain

    from . import test_nextcloud as nc

    messages = [
        (nc.LOGIN_FAILED, "admin_audit"),
        (nc.LOGIN_OK, "admin_audit"),
        (nc.TWO_FACTOR, "admin_audit"),
        ('User created: "newhire"', "admin_audit"),
        ('Password of user "a" has been changed', "admin_audit"),
        ('User "a" added to group "admin"', "admin_audit"),
        ('App "files_external" enabled', "admin_audit"),
        ('The file "x" with ID "1" has been shared via link with permissions "1"', "admin_audit"),
        ('Bruteforce attempt from "203.0.113.7" detected for action "login".', "core"),
    ]
    kinds = set()
    for message, app in messages:
        (event,) = nc.parse(nc.rfc5424(nc.entry(message, app=app)))
        kinds.add(event.type)
    assert kinds == set(NEXTCLOUD_TEXT)
    x = explain(_event(category="authentication", type="nextcloud.signin.failure"))
    assert "A sign-in to Nextcloud failed." in str(x["what"])


def test_every_opencloud_type_has_its_sentence() -> None:
    from teufelsberg.explain import OPENCLOUD_TEXT

    from . import test_opencloud as oc

    bodies = [
        oc.LOGIN_FAILED,
        oc.LOGIN_OK,
        oc.record("user.create"),
        oc.record("user.password.change"),
        oc.record("app_role.assign", **{"change.after": {"app_role": oc.ADMIN_ROLE}}),
        oc.record("public_link.create", **{"actor.id": oc.ALICE}),
        oc.record("app_role.assign", "denied", **{"actor.id": oc.ALICE}),
    ]
    kinds = {oc.one(b).type for b in bodies}
    assert kinds == set(OPENCLOUD_TEXT)


def test_every_m365_type_has_its_sentence() -> None:
    from teufelsberg.explain import M365_TEXT

    types = {
        "m365.signin.success",
        "m365.signin.failure",
        "m365.signin.mfa_required",
        "m365.signin.mfa_denied",
        "m365.mail.mailbox_forwarding",
        "m365.directory.mfa_method_changed",
    }
    types |= {"m365.directory." + change for change, _sev in m365.ENTRA_CHANGES.values()}
    types |= {
        "m365.mail." + c
        for c in ("mail_forwarding_created", "mail_rule_hiding", "mail_forward_and_hide")
    }
    assert types <= M365_TEXT.keys()


def test_a_suricata_rule_is_read_in_words() -> None:
    x = explain(
        _event(
            attributes={
                "signature": "ET SCAN Sqlmap SQL Injection Scan",
                "category": "Attempted Information Leak",
                "attack_tactic": "reconnaissance",
                "blocked": True,
            }
        )
    )
    text = _text(x)
    assert "ET SCAN Sqlmap SQL Injection Scan" in text
    assert "Attempted Information Leak" in text
    assert "Reconnaissance" in text
    assert "blocked" in text
    assert any(p["by"] for p in x["what"])  # says where the words come from


def test_a_fortigate_link_is_kept_only_when_it_is_the_vendors() -> None:
    good = explain(
        _event(
            type="fortigate.ips",
            attributes={
                "attack": "Apache.Log4j.Error.Log.Remote.Code.Execution",
                "attackid": 51006,
                "ref": "https://www.fortiguard.com/encyclopedia/ips/51006",
            },
        )
    )
    assert [p["link"] for p in good["what"] if p["link"]] == [
        "https://www.fortiguard.com/encyclopedia/ips/51006"
    ]
    for ref in (
        "http://www.fortiguard.com/encyclopedia/ips/51006",  # not https
        "https://fortiguard.com.evil.example/x",
        "javascript:alert(1)",
        "https://user@www.fortiguard.com/x",
        "https://www.fortiguard.com/" + "a" * 400,
        42,
        None,
    ):
        x = explain(_event(type="fortigate.ips", attributes={"attack": "X", "ref": ref}))
        assert not [p for p in x["what"] if p["link"]], ref


def test_opencanary_inside_and_outside() -> None:
    x = explain(
        _event(
            category="honeypot",
            type="opencanary.ssh.login_attempt",
            attributes={"logtype": 4002},
        )
    )
    assert "decoy" in _text(x)
    assert "SSH" in _text(x)
    inside = explain(
        _event(
            category="honeypot",
            type="opencanary.smb.file_open",
            actor_internal=True,
            attributes={"logtype": 5000},
        )
    )
    assert "inside your network" in inside["means"]


@pytest.mark.parametrize(
    "attributes",
    [
        {},
        None,
        "not a mapping",
        {"signature": None, "category": 12, "attack_tactic": "not-a-tactic"},
        {"signature": ["a", "b"], "category": {"x": 1}},
        {"signature": "\x00\x1b[31m" + "x" * 5000},
        {"blocked": "yes", "decisions": "nope", "ioc_feeds": 7},
        {"logtype": "4002", "logdata": None},
        {"description": None, "rule_id": {"a": 1}},
    ],
)
def test_missing_or_malformed_data_never_breaks(attributes: Any) -> None:
    for kind in (
        "suricata.x",
        "fortigate.ips",
        "wazuh.5710",
        "opencanary.ssh.login_attempt",
        "opencanary.nothing.unknown",
        "m365.signin.failure",
        "m365.unknown.type",
        "crowdsecurity/ssh-bf",
        "",
    ):
        x = explain(_event(type=kind, attributes=attributes))
        assert x["what"], kind
        assert x["means"], kind
        assert all(len(p["text"]) <= 600 for p in x["what"])
        assert "\x00" not in _text(x)
        assert "\x1b" not in _text(x)


def test_an_unknown_category_or_a_bare_event_still_says_something() -> None:
    assert explain({})["what"]
    assert explain({"category": "invented"})["means"]
    assert explain(None)["what"]  # type: ignore[arg-type]


def test_whether_it_was_blocked_is_said_even_when_unknown() -> None:
    unknown = _text(explain(_event()))
    assert "not known whether" in unknown  # silence is not safety
    blocked = _text(explain(_event(attributes={"blocked": True})))
    assert "was blocked" in blocked
    allowed = _text(explain(_event(attributes={"action": "allowed"})))
    assert "was not blocked" in allowed


def test_a_listed_address_is_named_with_its_list() -> None:
    x = explain(_event(attributes={"ioc_match": True, "ioc_feeds": ["ipsum"], "ioc_on": "actor"}))
    assert "ipsum" in _text(x)
    c2 = explain(
        _event(
            attributes={
                "ioc_match": True,
                "ioc_feeds": ["threatfox"],
                "ioc_on": "peer",
                "c2_connection": True,
            }
        )
    )
    assert "command-and-control" in _text(c2)


def test_a_composer_that_fails_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    from teufelsberg import explain as module

    def broken(event: Any, attributes: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(module, "COMPOSERS", (broken,))
    x = module.explain(_event(category="network"))
    assert x["what"]
    assert x["means"]
    assert x["basis"] == "category"


def test_no_personal_names_in_the_words() -> None:
    x = explain(
        _event(
            category="authentication",
            type="m365.signin.failure",
            attributes={"operation": "UserLoginFailed", "username_ref": "vault:abc"},
        )
    )
    assert "vault:" not in _text(x)
    assert "203.0.113.9" not in _text(x)  # the page shows the address next to it already


# --- PR 2: what seetact knows about the CVE an event names -----------------------------

from teufelsberg.explain_facts import CveFacts  # noqa: E402


def _cve_event() -> dict[str, Any]:
    return _event(
        type="crowdsecurity/CVE-2019-18935",
        attributes={"scenario": "crowdsecurity/CVE-2019-18935", "cve": "CVE-2019-18935"},
    )


def _facts(**over: Any) -> CveFacts:
    base: dict[str, Any] = {
        "cve": "CVE-2019-18935",
        "kev": "listed",
        "kev_name": "Progress Telerik UI for ASP.NET AJAX Deserialization Vulnerability",
        "kev_product": "Progress Telerik UI for ASP.NET AJAX",
        "ransomware": False,
        "affected": [],
        "inventory_size": 4,
        "epss": None,
    }
    base.update(over)
    return CveFacts(**base)


def test_a_cve_in_kev_that_touches_no_product_of_yours() -> None:
    text = _text(explain(_cve_event(), cve=_facts()))
    assert "Telerik" in text
    assert "exploited in the wild" in text
    assert "No product in your inventory is known to be affected" in text


def test_a_cve_that_touches_a_product_of_yours() -> None:
    text = _text(explain(_cve_event(), cve=_facts(affected=["Progress Telerik UI 2019.3"])))
    assert "Progress Telerik UI 2019.3 in your inventory is affected" in text
    assert "No product" not in text


def test_without_an_inventory_seetact_says_it_cannot_tell() -> None:
    text = _text(explain(_cve_event(), cve=_facts(inventory_size=0)))
    assert "cannot tell whether you run" in text
    assert "No product" not in text


def test_a_cve_no_catalogue_knows_claims_nothing_about_the_inventory() -> None:
    for kev in ("absent", "unknown"):
        text = _text(explain(_cve_event(), cve=_facts(kev=kev, kev_name=None, kev_product=None)))
        assert "No product" not in text
        assert "exploited in the wild" not in text
        assert "CVE-2019-18935" in text


def test_epss_and_ransomware_when_known() -> None:
    text = _text(explain(_cve_event(), cve=_facts(epss=0.9412, ransomware=True)))
    assert "94%" in text
    assert "ransomware" in text


def test_facts_of_another_cve_or_of_the_wrong_shape_are_ignored() -> None:
    other = _text(explain(_cve_event(), cve=_facts(cve="CVE-2020-0001")))
    assert "Telerik" not in other  # facts must be about the CVE the event names
    for bad in ("nonsense", 42, {"cve": "CVE-2019-18935"}):
        x = explain(_cve_event(), cve=bad)  # type: ignore[arg-type]
        assert "CVE-2019-18935" in _text(x)
    broken = _facts(kev_name="\x1b[31m" + "x" * 900, affected=[None, 3, "A" * 900])  # type: ignore[list-item]
    text = _text(explain(_cve_event(), cve=broken))
    assert "\x1b" not in text
    assert all(len(p["text"]) <= 600 for p in explain(_cve_event(), cve=broken)["what"])


def test_a_name_like_ours_is_said_in_words() -> None:
    x = explain(
        _event(
            target=None,
            attributes={
                "requested_host": "examp1e.com",
                "target_unverified": True,
                "lookalike_of": "example.com",
                "lookalike_kind": "homoglyph",
            },
        )
    )
    assert "looks like your domain example.com (look-alike characters)" in _text(x)
    odd = explain(_event(attributes={"lookalike_of": "example.com", "lookalike_kind": "other"}))
    assert "looks like your domain" not in _text(odd)  # only the closed set of kinds


def test_an_opnsense_lockout_in_words() -> None:
    event = {
        "type": "opnsense.lockout",
        "category": "authentication",
        "source": "opnsense",
        "attributes": {"attempts": 6, "table": "sshlockout"},
    }
    said = explain(event)
    assert said["what"][0]["text"] == "OPNsense blocked this address after 6 failed sign-ins."
    assert "web interface and SSH" in said["means"]
    assert "from the internet" in said["means"]
    inside = explain({**event, "actor_internal": True})
    assert "inside your network" in inside["means"]
    unsaid = explain({**event, "attributes": {"attempts": "many"}})
    assert unsaid["what"][0]["text"].endswith("after repeated failed sign-ins.")
