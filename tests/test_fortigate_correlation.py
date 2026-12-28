"""FortiGate sign-in events, as the collector parses them, fire the sign-in rules."""

from __future__ import annotations

from teufelsberg.plugins.api import EventIn

from .collector_rules import fired
from .test_fortigate import SSLVPN, default, parse


def _vpn_failure(address: str) -> EventIn:
    (e,) = parse(default(SSLVPN.replace("remip=203.0.113.66", f"remip={address}")))
    return e


def test_one_address_failing_twenty_times_is_a_burst() -> None:
    steps = [(_vpn_failure("198.51.100.20"), "firewall") for _ in range(20)]
    assert "corr.authentication_failure_burst" in fired(steps)


def test_ten_addresses_failing_on_the_vpn_are_spraying() -> None:
    steps = [(_vpn_failure(f"198.51.100.{30 + i}"), "firewall") for i in range(10)]
    assert "corr.distributed_failures_on_target" in fired(steps)
    assert "corr.distributed_failures_on_target" not in fired(steps[:9])


def _admin(raw: str, address: str) -> EventIn:
    (e,) = parse(default(raw.replace("198.51.100.7", address).replace("192.0.2.99", address)))
    return e


def test_a_configuration_change_from_outside() -> None:
    from .test_fortigate import CONFIG_EDIT

    assert "corr.firewall_changed_from_outside" in fired(
        [(_admin(CONFIG_EDIT, "198.51.100.7"), "firewall")]
    )
    inside = fired([(_admin(CONFIG_EDIT, "192.0.2.10"), "firewall")])
    assert "corr.firewall_changed_from_outside" not in inside


def test_admin_failures_then_a_change_from_the_same_address() -> None:
    from .test_fortigate import ADMIN_FAIL, CONFIG_EDIT

    steps = [
        (_admin(ADMIN_FAIL, "198.51.100.7"), "firewall"),
        (_admin(CONFIG_EDIT, "198.51.100.7"), "firewall"),
    ]
    assert "corr.admin_failures_then_change" in fired(steps)
    other = [
        (_admin(ADMIN_FAIL, "198.51.100.8"), "firewall"),
        (_admin(CONFIG_EDIT, "198.51.100.7"), "firewall"),
    ]
    assert "corr.admin_failures_then_change" not in fired(other)


def test_a_burst_then_an_admin_login_with_a_fortigate_alone() -> None:
    from .test_fortigate import ADMIN_OK

    burst = [(_vpn_failure("198.51.100.7"), "firewall") for _ in range(20)]
    assert "corr.burst_then_success" in fired(
        [*burst, (_admin(ADMIN_OK, "198.51.100.7"), "firewall")]
    )
