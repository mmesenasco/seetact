# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What an event means, in words (ADR 0055).

The explanation is composed from what the event already carries: the category, the
source's own words (rule names, signatures, descriptions) and seetact's own facts
(outcome, indicator lists). Nothing is written per signature: the repository holds
one sentence per category, per OpenCanary action and per Microsoft 365 event type,
and per Cloudflare event type, closed sets that tests keep complete.

It never breaks. Every part is optional: a composer that finds nothing, finds data of
the wrong shape or raises is skipped, and the category's sentence is always there.
Text from a source is third-party input: control characters are removed, it is cut to
a short length and escaped by the template; a link is kept only when it is https and
on the vendor's own host. The explanation does not name people or addresses (the page
shows them next to it, under their own rules) and never changes the level.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Mapping
from typing import Any, TypedDict
from urllib.parse import urlsplit

from teufelsberg.explain_facts import CveFacts
from teufelsberg.i18n import N_, _, ngettext
from teufelsberg.outcome import outcome
from teufelsberg.plugins.api import ATTACK_TACTICS
from teufelsberg.scenarios import Scenario

log = logging.getLogger(__name__)

MAX_TEXT = 160  # one value from a source, in a sentence
MAX_LINK = 300
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_SPACE = re.compile(r"\s+")


class Part(TypedDict):
    text: str
    by: str | None  # whose words: "the Suricata rule", "Wazuh"; None for seetact's own
    link: str | None


class Explanation(TypedDict):
    what: list[Part]
    means: str
    basis: str  # "source" when the source's words were used, else "category"


# --- what each category means: the base when nothing else is known ----------------------

CATEGORY_TEXT: dict[str, tuple[str, str]] = {
    "network": (
        N_("{source} reported network activity it considers hostile."),
        N_(
            "Most of it is scans and probes that the internet sends to every exposed "
            "address. It matters when it was not blocked, when it aims at a service you "
            "really run, or when it keeps coming from the same address."
        ),
    ),
    "authentication": (
        N_("{source} reported a sign-in event."),
        N_(
            "Failed sign-ins from outside are common. A successful sign-in from an unusual "
            "place, or many failures followed by a success, needs a look from whoever "
            "manages the account."
        ),
    ),
    "malware": (
        N_("{source} detected malicious software."),
        N_(
            "Check that the tool removed or blocked it. If it did not, disconnect the "
            "device from the network and follow the response guide."
        ),
    ),
    "vulnerability": (
        N_("{source} reported a known weakness."),
        N_("Plan the update. Weaknesses that are exploited in the wild come first."),
    ),
    "honeypot": (
        N_("Someone touched a decoy that nothing legitimate uses."),
        N_(
            "Contacts from outside are usually scans. From inside your network they "
            "deserve attention: a device may be exploring the network."
        ),
    ),
    "system": (
        N_("{source} reported a change or a state of its own."),
        N_("Usually informational: look at it when it was not expected."),
    ),
    "self": (
        N_("seetact noticed an action on itself."),
        N_(
            "An attack on seetact aims at what it protects: the level, the evidence and the "
            "keys its sources use. If nobody you know did this, follow the response guide."
        ),
    ),
}
OTHER_TEXT = (
    N_("{source} reported this event."),
    N_("Its severity and the response guide say how much it matters."),
)

# --- OpenCanary: one sentence per action (a closed set, mapping.LOGTYPES) ----------------

DECOY_INTRO = N_("Nothing real runs on this decoy, so any contact is suspicious.")
_SIGN_IN = N_(
    "Someone tried to sign in to the decoy {service} service. Attackers try common "
    "passwords on the services they find."
)
_CONNECT = N_(
    "Someone connected to the decoy {service} service. This is how scanners and attackers "
    "look for services to attack."
)
_WEB = N_("Someone requested a page from the decoy web server.")
_SCAN = N_(
    "Someone scanned the decoy's ports. A scan maps which services a machine offers; from "
    "inside your network it often comes before an attack."
)
_COMMAND = N_(
    "Someone sent commands to the decoy {service} service. These services are probed for "
    "settings that give access or that can be abused to attack others."
)
_DATA = N_("Someone sent data to a decoy service.")
OPENCANARY_ACTIONS: dict[str, str] = {
    "login_attempt": _SIGN_IN,
    "login_sqlauth": _SIGN_IN,
    "login_winauth": _SIGN_IN,
    "auth_initiated": _CONNECT,
    "new_connection": _CONNECT,
    "connection": _CONNECT,
    "remote_version_sent": _CONNECT,
    "keepalive_connection": _CONNECT,
    "get": _WEB,
    "redirect": _WEB,
    "unimplemented_method": _WEB,
    "syn": _SCAN,
    "nmap_os": _SCAN,
    "nmap_null": _SCAN,
    "nmap_xmas": _SCAN,
    "nmap_fin": _SCAN,
    "file_open": N_(
        "Someone opened a file on the decoy file share. Reading files on a share nobody "
        "uses is typical of an intruder looking for data."
    ),
    "clone": N_("Someone tried to copy the decoy code repository."),
    "command": _COMMAND,
    "request": _COMMAND,
    "monlist": _COMMAND,
    "keepalive_secret": N_(
        "Someone sent a decoy service the secret it was set to recognise: they found it "
        "where it was planted."
    ),
    "keepalive_data": _DATA,
    "data": _DATA,
    "query_response": N_(
        "A device answered a name query that only the decoy asks. This is how "
        "name-poisoning attacks steal passwords inside a network: find which device "
        "answered."
    ),
    "error": N_("The decoy reported an error of its own."),
}
SERVICE_NAMES = {
    "ftp": "FTP",
    "http": "web",
    "ssh": "SSH",
    "smb": "file sharing (SMB)",
    "telnet": "Telnet",
    "httpproxy": "web proxy",
    "mysql": "MySQL",
    "mssql": "SQL Server",
    "tftp": "TFTP",
    "ntp": "NTP",
    "vnc": "VNC",
    "snmp": "SNMP",
    "rdp": "remote desktop (RDP)",
    "sip": "SIP",
    "git": "Git",
    "redis": "Redis",
    "tcpbanner": "TCP",
    "llmnr": "LLMNR",
    "mongodb": "MongoDB",
}
DECOY_INSIDE = N_(
    "It came from inside your network: a device there is exploring it. Find out which "
    "device it is and whether someone was testing."
)
DECOY_OUTSIDE = N_(
    "It came from outside: decoys reachable from the internet are found by scanners every "
    "day. It matters more if the same address shows up elsewhere."
)
DECOY_CREDENTIAL = N_(
    "A decoy password was used. It exists only where it was planted, so whoever used it "
    "found it there: treat it as an intrusion."
)

# --- Microsoft 365: one sentence per event type of the plugin (a closed set) ----------

_MFA_ASKED = N_("If the person did not try to sign in, someone else knows the password: change it.")
_FORWARD = N_("Forwarding mail to outside addresses is a common way to steal mail.")
M365_TEXT: dict[str, tuple[str, str]] = {
    "m365.signin.success": (
        N_("An account signed in to Microsoft 365."),
        N_("It matters when the place or the time is unusual for that person."),
    ),
    "m365.signin.failure": (
        N_("A sign-in to Microsoft 365 failed."),
        N_("Many failures in a short time are someone guessing passwords."),
    ),
    "m365.signin.mfa_required": (
        N_("The password was right, and Microsoft 365 asked for the second factor."),
        _MFA_ASKED,
    ),
    "m365.signin.mfa_denied": (N_("The second factor was refused."), _MFA_ASKED),
    "m365.directory.role_assigned": (
        N_("An account received an administrative role."),
        N_("Check that the change was planned."),
    ),
    "m365.directory.account_created": (
        N_("A new account was created."),
        N_("Check that it was expected."),
    ),
    "m365.directory.app_consent": (
        N_("An account allowed an application to read its data."),
        N_("Attackers use such consents to keep access to a mailbox."),
    ),
    "m365.directory.mfa_disabled": (
        N_("Two-factor sign-in was turned off for an account."),
        N_("Check that the change was planned: without it a stolen password is enough."),
    ),
    "m365.directory.mfa_method_changed": (
        N_("The two-factor sign-in methods of an account were changed."),
        N_("If the person did not do it, someone may be taking over the account."),
    ),
    "m365.mail.mail_forwarding_created": (
        N_("A mailbox rule now forwards mail."),
        _FORWARD,
    ),
    "m365.mail.mailbox_forwarding": (N_("A mailbox now forwards its mail."), _FORWARD),
    "m365.mail.mail_rule_hiding": (
        N_("A mailbox rule moves messages into a folder the owner does not look at."),
        N_("Attackers use this to hide replies from the victim."),
    ),
    "m365.mail.mail_forward_and_hide": (
        N_("A mailbox rule forwards mail and hides it."),
        N_("This is typical of an account in an attacker's hands: act on it now."),
    ),
}

# --- Nextcloud: one sentence per event type of the plugin (a closed set) ---------------

NEXTCLOUD_TEXT: dict[str, tuple[str, str]] = {
    "nextcloud.signin.success": (
        N_("An account signed in to Nextcloud."),
        N_("It matters when the place or the time is unusual for that person."),
    ),
    "nextcloud.signin.failure": (
        N_("A sign-in to Nextcloud failed."),
        N_("Many failures in a short time are someone guessing passwords."),
    ),
    "nextcloud.signin.mfa_denied": (
        N_("The password was right, and the second factor failed."),
        _MFA_ASKED,
    ),
    "nextcloud.directory.account_created": (
        N_("A new Nextcloud account was created."),
        N_("Check that it was expected."),
    ),
    "nextcloud.directory.password_changed": (
        N_("The password of a Nextcloud account was changed."),
        N_("If the person did not do it, someone may be taking over the account."),
    ),
    "nextcloud.directory.role_assigned": (
        N_("An account was added to Nextcloud's administrators."),
        N_("Check that the change was planned."),
    ),
    "nextcloud.sharing.external_share": (
        N_("A file or folder was shared outside the organisation."),
        N_("Public links and shares to outside addresses are a way to take data out."),
    ),
    "nextcloud.app_enabled": (
        N_("An app was enabled in Nextcloud."),
        N_("Apps run with Nextcloud's rights: check that it was planned."),
    ),
    "nextcloud.bruteforce_detected": (
        N_("Nextcloud's brute-force protection noticed repeated attempts from an address."),
        N_("Nextcloud slows that address down; many such notices mean a sustained attack."),
    ),
}
# --- OpenCloud: one sentence per event type of the plugin (a closed set) ---------------

OPENCLOUD_TEXT: dict[str, tuple[str, str]] = {
    "opencloud.signin.success": (
        N_("An account signed in to OpenCloud."),
        N_("It matters when the place or the time is unusual for that person."),
    ),
    "opencloud.signin.failure": (
        N_("A sign-in to OpenCloud failed."),
        N_("Many failures in a short time are someone guessing passwords."),
    ),
    "opencloud.directory.account_created": (
        N_("A new OpenCloud account was created."),
        N_("Check that it was expected."),
    ),
    "opencloud.directory.password_changed": (
        N_("The password of an OpenCloud account was changed or reset."),
        N_("If the person or an admin did not do it, someone may be taking over the account."),
    ),
    "opencloud.directory.role_assigned": (
        N_("An account received an administrative role in OpenCloud."),
        N_("Check that the change was planned."),
    ),
    "opencloud.sharing.external_share": (
        N_("A file or folder was made reachable from outside the organisation."),
        N_("Public links and shares to other servers are a way to take data out."),
    ),
    "opencloud.admin_action_denied": (
        N_("OpenCloud refused an administrative action to an account."),
        N_(
            "An account trying what it may not, such as giving itself the admin role, needs a look."
        ),
    ),
}
# --- Cloudflare: one sentence per event type of the plugin (a closed set) --------------

_EDGE = N_(
    "Cloudflare acted before the request reached your server. It matters when it was not "
    "blocked, or when the same address also reaches your server directly."
)
CLOUDFLARE_TEXT: dict[str, tuple[str, str]] = {
    "cloudflare.waf_managed": (
        N_("A rule of Cloudflare's managed WAF recognised an attack in a web request."),
        _EDGE,
    ),
    "cloudflare.waf_custom": (
        N_("A rule you set in Cloudflare matched a web request."),
        _EDGE,
    ),
    "cloudflare.rate_limit": (
        N_("Cloudflare's rate limit stopped an address sending too many requests."),
        N_("Many requests in a short time are scans, password guessing or scraping."),
    ),
    "cloudflare.bot": (
        N_("Cloudflare's bot protection checked a request it thought automated."),
        N_("Most of it is scanners and scrapers; it matters when it was not blocked."),
    ),
    "cloudflare.ddos": (
        N_("Cloudflare's DDoS protection acted on a request."),
        N_("A flood aimed at making your site unavailable; Cloudflare absorbs most of it."),
    ),
    "cloudflare.api_shield": (
        N_("Cloudflare's API protection refused a request to your API."),
        _EDGE,
    ),
    "cloudflare.other": (N_("A Cloudflare security product acted on a request."), _EDGE),
}

SUITE_TEXT: dict[str, tuple[str, str]] = {
    **M365_TEXT,
    **NEXTCLOUD_TEXT,
    **OPENCLOUD_TEXT,
    **CLOUDFLARE_TEXT,
}

# --- seetact itself (ADR 0065): one sentence per type, a closed set (self_signals.TYPES) ---

SELF_TEXT: dict[str, tuple[str, str]] = {
    "seetact.signin.failures": (
        N_("Someone failed to sign in to seetact several times in a few minutes."),
        N_(
            "A wrong password now and then is normal. Many in a row, from one address or on "
            "one account, is someone guessing. Check that the account has a second factor "
            "and that the management page is not reachable from the internet."
        ),
    ),
    "seetact.signin.new_place": (
        N_("A person signed in to seetact from a network they have not used in 90 days."),
        N_(
            "Travel, a new connection or a phone explain most of these. Ask the person; if "
            "it was not them, end their sessions and change their password."
        ),
    ),
    "seetact.admin.created": (
        N_("A person became an administrator of seetact."),
        N_(
            "Administrators can change sources, channels and keys. Check that someone you "
            "know made this change, and why."
        ),
    ),
    "seetact.token.admin_created": (
        N_("An API token with the admin scope was created in seetact."),
        N_(
            "A token works without a password or a second factor. Check who created it and "
            "for what; revoke it if nobody needs it."
        ),
    ),
    "seetact.break_glass.used": (
        N_("An emergency account was used to sign in to seetact."),
        N_(
            "Emergency accounts are for when single sign-on does not work. Check that the "
            "person who used it had a reason, then review the account."
        ),
    ),
    "seetact.second_factor.removed": (
        N_("A person's second factor was turned off in seetact."),
        N_(
            "Without it, a stolen password is enough to sign in. Check that it was asked "
            "for, and that the person sets up a new one."
        ),
    ),
    "seetact.access.changed": (
        N_("How people sign in to seetact was changed."),
        N_(
            "Turning sign-in with a password on, or changing single sign-on, changes who can "
            "get in. Check that it was planned."
        ),
    ),
    "seetact.credential.changed": (
        N_("A key seetact uses to read another tool, or an AI connection, was changed."),
        N_(
            "A replaced key can send data to the wrong place or stop a source quietly. "
            "Check that someone you know made the change."
        ),
    ),
    "seetact.vault.key_changed": (
        N_("The key that protects seetact's personal data and credentials was changed."),
        N_(
            "This happens when the key is rotated, recovered or split in shares. If nobody "
            "did it, someone has control of the server seetact runs on."
        ),
    ),
    "seetact.vault.recovery_used": (
        N_("seetact was started with the recovery share of its vault key."),
        N_(
            "The recovery share is kept offline for when the sentinel cannot give its "
            "share. If nobody planned this start, someone has that share: keep the sentinel "
            "running, and split the key again with a new recovery share."
        ),
    ),
    "seetact.backup.restored": (
        N_("seetact was restored from a backup."),
        N_(
            "A restore brings back an earlier state, evidence included. If nobody planned "
            "it, check who has access to the server and to the backups."
        ),
    ),
    "seetact.decoy.used": (
        N_("Someone used a decoy of seetact: a token or an account that nothing real uses."),
        N_(
            "Nobody has a reason to use a decoy. Whoever did found it where it was left, on "
            "a server, in a file or in a backup: treat that place as compromised, and the "
            "keys and passwords kept there as known to someone else."
        ),
    ),
    "seetact.responder.armed": (
        N_(
            "A responder can now act for real on another system: it was enabled, or its "
            "dry run turned off."
        ),
        N_(
            "From now on, approved actions change the system it acts on, such as banning "
            "addresses. Check that someone you know did it, and that it was planned."
        ),
    ),
    "seetact.autonomy.widened": (
        N_("seetact may now do more on its own, without a person."),
        N_(
            "An action can now run sooner, from a lower level, for longer or more often. "
            "Check that someone you know widened it: they own what runs inside it."
        ),
    ),
    "seetact.actions.resumed": (
        N_("Approved actions run again: the kill switch was turned back on."),
        N_(
            "Actions that were held may now run on other systems. Check that someone you "
            "know turned it back on, and why it was stopped."
        ),
    ),
    "seetact.responder.changed": (
        N_("A responder that carries out approved actions was added, changed or deleted."),
        N_(
            "A responder acts on another system, such as banning addresses. Check that "
            "the change was planned, who made it, and whether it is enabled or a dry run."
        ),
    ),
    "seetact.autonomy.changed": (
        N_("What seetact may do on its own was changed."),
        N_(
            "Autonomy lets seetact act without a person, inside limits set in advance. "
            "Check that the change was planned and who made it: they own what runs inside it."
        ),
    ),
    "seetact.actions.switch_changed": (
        N_("The kill switch of approved actions was turned on or off."),
        N_(
            "Off, approved actions do not run; on, they run again. Check that the change "
            "was planned and who made it."
        ),
    ),
    "seetact.notify.channel_changed": (
        N_("A notification channel was changed or removed in seetact."),
        N_(
            "Without a working channel, nobody is told when the level rises. Check that the "
            "change was planned and send a test notification."
        ),
    ),
}

OPNSENSE_LOCKOUT = "opnsense.lockout"
# One table serves both sign-ins (lockout_handler and filter.lib.inc in OPNsense's
# sources), so the event cannot say which of the two was tried.
LOCKOUT_OUTSIDE = N_(
    "The block covers the firewall's web interface and SSH, not the rest of your network. "
    "If the firewall's sign-in can be reached from the internet, close it."
)
LOCKOUT_INSIDE = N_(
    "The block covers the firewall's web interface and SSH, not the rest of your network. "
    "The address is inside your network: a person or a program with an old password is the "
    "usual reason. If nobody recognises it, find out what that device was doing."
)

FORTIGUARD_HOSTS = ("fortiguard.com",)

EXPOSED = N_(
    "Lists name an address when traffic from it looked hostile: a device of yours may be "
    "infected, or someone may be using your connection. Find which device sends unusual "
    "traffic, starting from the response guide; a shared or guest network counts too."
)


EXPOSURE_TEXT = {
    "exposure.baseline": N_(
        "This is the starting point: from now on seetact tells you when a service or a "
        "weakness appears on these addresses. Check that each service the provider sees is "
        "meant to be reachable from the internet."
    ),
    "exposure.service_new": N_(
        "Anything reachable from the internet gets probed within hours. If this service is "
        "not meant to be public, close the port on the router or firewall; if it is, keep it "
        "updated and behind strong sign-in."
    ),
    "exposure.service_gone": N_(
        "Usually good news: a service was closed or moved. If nobody changed anything, check "
        "that the service still works."
    ),
    "exposure.cve_new": N_(
        "A known weakness on a service reachable from the internet is a common way in. Update "
        "the service, or stop exposing it until it is. The provider infers weaknesses from "
        "the version it sees, so it can be wrong about a patched system."
    ),
    "exposure.more": N_("Open the source's page and the events list to see each change."),
}
EXPOSURE_KEV = N_(
    "This weakness is being exploited in the wild, and the service is reachable from the "
    "internet: update it or stop exposing it now. The level stays at 3 or more for a week."
)


# --- safe values -----------------------------------------------------------------------


def text_of(value: Any, limit: int = MAX_TEXT) -> str | None:
    """A short, printable string from a source's value, or None for anything else."""
    if isinstance(value, bool) or not isinstance(value, str | int):
        return None
    s = _SPACE.sub(" ", _CONTROL.sub(" ", str(value))).strip()
    if not s:
        return None
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def link_of(value: Any, hosts: tuple[str, ...]) -> str | None:
    """A vendor link, only https on one of ``hosts`` (or a subdomain), no credentials."""
    if not isinstance(value, str) or len(value) > MAX_LINK or _CONTROL.search(value):
        return None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or parts.username or parts.password or parts.port:
        return None
    if not any(host == h or host.endswith("." + h) for h in hosts):
        return None
    return value


def _tactic(value: Any) -> str | None:
    if value in ATTACK_TACTICS:
        return str(value).replace("-", " ").capitalize()
    return None


def _part(text: str, by: str | None = None, link: str | None = None) -> Part:
    return {"text": text, "by": by, "link": link}


# --- what each source says ------------------------------------------------------------

Composer = Callable[[Mapping[str, Any], Mapping[str, Any]], list[Part] | None]


REPUTATION_TYPE = "suricata.reputation"
REPUTATION_MEANS = N_(
    "It tells you who knocked, not that an attack succeeded. Listed addresses try every "
    "machine on the internet. It never changes the level; other events from the same "
    "address say whether it did more."
)

# The same rules, when the listed address answered a device of the site
CONTACT_TYPE = "suricata.reputation_contact"
CONTACT_MEANS = N_(
    "Public lists of addresses also name shared and re-used ones, so a web browser can be "
    "enough. It matters more when one of your own indicator lists names the address too, "
    "when nobody can say why the device goes there, or when the device shows other signs."
)


def _suricata(event: Mapping[str, Any], a: Mapping[str, Any]) -> list[Part] | None:
    kind = str(event.get("type") or "")
    if not kind.startswith(("suricata.", "opnsense.")):
        return None
    signature, klass = text_of(a.get("signature")), text_of(a.get("category"))
    if not signature and not klass:
        return None
    if kind == REPUTATION_TYPE and signature:
        text = _(
            "The rule “{signature}” matches on the sender's address only, because it is on a "
            "list of addresses with a bad reputation. It does not look at what was sent."
        ).format(signature=signature)
        return [_part(text, by=_("the IDS rule set"))]
    if kind == CONTACT_TYPE and signature:
        text = _(
            "A connection opened from your side was answered by an address that is on a "
            "public list of addresses with a bad reputation: the rule “{signature}” matches "
            "on that address only. It does not look at what was sent."
        ).format(signature=signature)
        return [_part(text, by=_("the IDS rule set"))]
    if signature and klass:
        text = _("The rule “{signature}” matched. Its class is {klass}.").format(
            signature=signature, klass=klass
        )
    elif signature:
        text = _("The rule “{signature}” matched.").format(signature=signature)
    else:
        text = _("A rule of the class {klass} matched.").format(klass=klass)
    tactic = _tactic(a.get("attack_tactic"))
    if tactic:
        text += " " + _("ATT&CK tactic: {tactic}.").format(tactic=tactic)
    return [_part(text, by=_("the IDS rule set"))]


def _opnsense_lockout(event: Mapping[str, Any], a: Mapping[str, Any]) -> list[Part] | None:
    if event.get("type") != OPNSENSE_LOCKOUT:
        return None
    attempts = _number(a.get("attempts"))
    if attempts is None or attempts < 1:
        return [_part(_("OPNsense blocked this address after repeated failed sign-ins."))]
    return [
        _part(
            ngettext(
                "OPNsense blocked this address after {n} failed sign-in.",
                "OPNsense blocked this address after {n} failed sign-ins.",
                attempts,
            ).format(n=attempts)
        )
    ]


def _fortigate(event: Mapping[str, Any], a: Mapping[str, Any]) -> list[Part] | None:
    if not str(event.get("type") or "").startswith("fortigate."):
        return None
    attack, attack_id = text_of(a.get("attack")), text_of(a.get("attackid"), 20)
    virus = text_of(a.get("virus"))
    if attack and attack_id:
        text = _("FortiGate matched the attack signature {attack} (ID {id}).").format(
            attack=attack, id=attack_id
        )
    elif attack:
        text = _("FortiGate matched the attack signature {attack}.").format(attack=attack)
    elif virus:
        text = _("FortiGate named the malicious file {virus}.").format(virus=virus)
    else:
        return None
    link = link_of(a.get("ref"), FORTIGUARD_HOSTS)
    return [_part(text, by="FortiGate", link=link)]


def _wazuh(event: Mapping[str, Any], a: Mapping[str, Any]) -> list[Part] | None:
    if not str(event.get("type") or "").startswith("wazuh."):
        return None
    description = text_of(a.get("description"))
    if not description:
        return None
    rule = text_of(a.get("rule_id"), 12)
    text = (
        _("Wazuh rule {rule}: {description}.").format(rule=rule, description=description)
        if rule
        else _("Wazuh: {description}.").format(description=description)
    )
    tactic = _tactic(a.get("attack_tactic"))
    if tactic:
        text += " " + _("ATT&CK tactic: {tactic}.").format(tactic=tactic)
    return [_part(text, by="Wazuh")]


def _crowdsec(event: Mapping[str, Any], a: Mapping[str, Any]) -> list[Part] | None:
    scenario = text_of(a.get("scenario"), 100)
    if not scenario:
        return None
    return [
        _part(
            _("CrowdSec recognised the behaviour it calls {scenario}.").format(scenario=scenario),
            by="CrowdSec",
        )
    ]


def _from_catalogue(a: Mapping[str, Any], scenario: Any) -> list[Part]:
    """A CrowdSec scenario in the words of CrowdSec's catalogue (ADR 0056)."""
    if not isinstance(scenario, Scenario) or scenario.name != a.get("scenario"):
        return []
    name = text_of(scenario.name, 100)
    label, description = text_of(scenario.label), text_of(scenario.description, 400)
    if not name or not (label or description):
        return []
    text = (
        _("CrowdSec recognised the behaviour \u201c{label}\u201d ({name}).").format(
            label=label, name=name
        )
        if label
        else _("CrowdSec recognised the behaviour {name}.").format(name=name)
    )
    if description:
        text += " " + _("Its catalogue says: \u201c{description}\u201d").format(
            description=description.rstrip(".") + "."
        )
    tactics = [t for t in (_tactic(x) for x in scenario.tactics) if t]
    if tactics:
        text += " " + _("ATT&CK tactics: {tactics}.").format(tactics=", ".join(tactics))
    return [_part(text, by=_("CrowdSec's scenario catalogue"))]


def _opencanary(event: Mapping[str, Any], a: Mapping[str, Any]) -> list[Part] | None:
    kind = str(event.get("type") or "")
    if not kind.startswith("opencanary."):
        return None
    rest = kind.partition(".")[2]
    service, action = rest.partition(".")[0], rest.partition(".")[2]
    sentence = OPENCANARY_ACTIONS.get(action)
    if sentence is None:
        return None
    name = SERVICE_NAMES.get(service, service.upper()[:20] or "?")
    return [_part(_(DECOY_INTRO)), _part(_(sentence).format(service=name))]


def _m365(event: Mapping[str, Any], a: Mapping[str, Any]) -> list[Part] | None:
    found = SUITE_TEXT.get(str(event.get("type") or ""))
    if found is None:
        return None
    return [_part(_(found[0]))]


def _cloudflare(event: Mapping[str, Any], a: Mapping[str, Any]) -> list[Part] | None:
    """The type's sentence, then the rule in Cloudflare's own words when it gave them."""
    found = CLOUDFLARE_TEXT.get(str(event.get("type") or ""))
    if found is None:
        return None
    parts = [_part(_(found[0]))]
    description = text_of(a.get("description"))
    rule = text_of(a.get("rule_id"), 40)
    if description:
        parts.append(
            _part(
                _("The rule is “{description}”.").format(description=description.rstrip(".")),
                by="Cloudflare",
            )
        )
    elif rule:
        parts.append(_part(_("The rule's ID is {rule}.").format(rule=rule), by="Cloudflare"))
    return parts


def _self(event: Mapping[str, Any], a: Mapping[str, Any]) -> list[Part] | None:
    if event.get("category") != "self":
        return None
    found = SELF_TEXT.get(str(event.get("type") or ""))
    return None if found is None else [_part(_(found[0]))]


def _exposure(event: Mapping[str, Any], a: Mapping[str, Any]) -> list[Part] | None:
    """The site's own public address on an indicator list (ADR 0057)."""
    kind = str(event.get("type") or "")
    address, listed = text_of(a.get("exposure_address"), 50), text_of(a.get("exposure_list"), 60)
    if not address or not listed:
        return None
    if kind.startswith("exposure.compromised."):
        text = (
            _("Your own public address {address} is on {list} as a command-and-control server.")
            if a.get("exposure_kind") == "c2"
            else _("Your own public address {address} is on {list}.")
        )
        return [_part(text.format(address=address, list=listed))]
    if kind.startswith("exposure.cleared."):
        return [
            _part(
                _("Your own public address {address} is no longer on {list}.").format(
                    address=address, list=listed
                )
            )
        ]
    return None


def _number(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _exposure_check(event: Mapping[str, Any], a: Mapping[str, Any]) -> list[Part] | None:
    """What Shodan or Censys see on the site's own public addresses (ADR 0058)."""
    kind = str(event.get("type") or "")
    if not kind.startswith("exposure.") or kind.startswith(
        ("exposure.compromised.", "exposure.cleared.")
    ):
        return None
    by = text_of(a.get("exposure_provider"), 20)
    if by not in ("Shodan", "Censys"):
        return None
    address = text_of(a.get("exposure_address"), 50)
    port, transport = _number(a.get("exposure_port")), text_of(a.get("exposure_transport"), 4)
    where = f"{port}/{transport or 'tcp'}" if port is not None else None
    if kind == "exposure.baseline":
        checked = _number(a.get("exposure_checked")) or 0
        parts = [
            _part(
                _(
                    "seetact read what {provider} sees from the internet on {n} public "
                    "address(es) of the site: {services} open service(s) and {cves} known "
                    "weakness(es), {kev} of them exploited in the wild."
                ).format(
                    provider=by,
                    n=checked,
                    services=_number(a.get("exposure_services")) or 0,
                    cves=_number(a.get("exposure_cves")) or 0,
                    kev=_number(a.get("exposure_kev")) or 0,
                ),
                by=by,
            )
        ]
        if _number(a.get("exposure_no_data")):
            parts.append(
                _part(
                    _(
                        "{provider} has no data on {n} of them: that does not mean nothing is "
                        "reachable there, only that its scans recorded nothing."
                    ).format(provider=by, n=a["exposure_no_data"])
                )
            )
        if _number(a.get("exposure_not_checked")):
            parts.append(
                _part(
                    _("{n} address(es) of the site were not checked: at most 32 a read.").format(
                        n=a["exposure_not_checked"]
                    )
                )
            )
        return parts
    if kind == "exposure.more":
        return [
            _part(
                _("{n} more changes on the site's public addresses, not listed one by one.").format(
                    n=_number(a.get("exposure_more")) or 0
                ),
                by=by,
            )
        ]
    if not address:
        return None
    if kind == "exposure.service_new" and where:
        service = text_of(a.get("exposure_service"), 70)
        text = (
            _(
                "{provider} sees a new service on your public address {address}: "
                "port {port}, {service}."
            )
            if service
            else _("{provider} sees a new service on your public address {address}: port {port}.")
        )
        return [
            _part(text.format(provider=by, address=address, port=where, service=service), by=by)
        ]
    if kind == "exposure.service_gone" and where:
        return [
            _part(
                _(
                    "{provider} no longer sees port {port} open on your public address {address}."
                ).format(provider=by, port=where, address=address),
                by=by,
            )
        ]
    if kind == "exposure.cve_new":
        text = (
            _(
                "{provider} reports a known weakness on port {port} of your public "
                "address {address}."
            )
            if where
            else _("{provider} reports a known weakness on your public address {address}.")
        )
        return [_part(text.format(provider=by, port=where, address=address), by=by)]
    return None


COMPOSERS: tuple[Composer, ...] = (
    _self,
    _exposure,
    _exposure_check,
    _suricata,
    _opnsense_lockout,
    _fortigate,
    _wazuh,
    _crowdsec,
    _opencanary,
    _cloudflare,
    _m365,
)


# --- seetact's own facts ---------------------------------------------------------------


def _outcome(event: Mapping[str, Any], a: Mapping[str, Any]) -> Part | None:
    if str(event.get("category") or "") not in ("network", "malware", "honeypot", ""):
        return None
    if str(event.get("category")) == "honeypot":
        return None  # a decoy blocks nothing: its point is to be touched
    found = outcome(a)
    if found == "blocked":
        return _part(_("It was blocked."))
    if found == "not_blocked" and event.get("type") in (REPUTATION_TYPE, CONTACT_TYPE):
        return _part(_("The sensor did not drop the traffic."))
    if event.get("outcome") == "seen":
        return _part(
            _(
                "This source saw it and could not stop it: it only watches, so it cannot say "
                "what another tool did next."
            )
        )
    if found == "not_blocked":
        return _part(_("It was not blocked: it reached its target."))
    return _part(_("It is not known whether it was blocked: the source does not say."))


def _listed(a: Mapping[str, Any]) -> Part | None:
    feeds = a.get("ioc_feeds")
    names = [t for t in (text_of(f, 40) for f in feeds) if t] if isinstance(feeds, list) else []
    if not names:
        return None
    lists = ", ".join(names[:5])
    if a.get("c2_connection") is True:
        text = _("The address it reached is on {lists} as a command-and-control server.")
    elif a.get("ioc_on") == "peer":
        text = _("The address it reached is on {lists}.")
    else:
        text = _("The address it came from is on {lists}.")
    return _part(text.format(lists=lists))


def _cve(a: Mapping[str, Any], facts: CveFacts | None = None) -> list[Part]:
    """The CVE the event names and, when seetact knows them, what it does and whom it
    touches. Only what is known is said: no catalogue, no claim about the inventory."""
    cve = text_of(a.get("cve"), 24)
    if not cve or not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
        return []
    if not isinstance(facts, CveFacts) or facts.cve != cve:
        return [_part(_("It names the weakness {cve}.").format(cve=cve))]
    name = text_of(facts.kev_name)
    product = text_of(facts.kev_product, 100)
    parts: list[Part] = []
    if name:
        parts.append(_part(_("It names {cve}: {name}.").format(cve=cve, name=name), by="CISA KEV"))
    else:
        parts.append(_part(_("It names the weakness {cve}.").format(cve=cve)))
    if facts.kev == "listed":
        text = (
            _("This weakness is exploited in the wild, also by ransomware.")
            if facts.ransomware is True
            else _("This weakness is exploited in the wild.")
        )
        parts.append(_part(text, by="CISA KEV"))
    if isinstance(facts.epss, float) and 0 <= facts.epss <= 1:
        parts.append(
            _part(
                _("EPSS gives it a {p}% chance of being exploited in the next 30 days.").format(
                    p=round(facts.epss * 100)
                ),
                by="FIRST EPSS",
            )
        )
    affected = [t for t in (text_of(x, 100) for x in facts.affected or []) if t][:5]
    if affected:
        parts.append(
            _part(
                _(
                    "{items} in your inventory is affected: check that it is updated, or "
                    "that the vendor's fix is applied."
                ).format(items=", ".join(affected))
            )
        )
    elif a.get("exposure_address"):
        pass  # the provider saw it on the site's own address: the inventory adds nothing
    elif facts.inventory_size == 0:
        thing = product or _("the affected product")
        parts.append(
            _part(
                _(
                    "seetact cannot tell whether you run {product}: add your products to the "
                    "inventory to know."
                ).format(product=thing)
            )
        )
    elif facts.kev == "listed" and isinstance(facts.inventory_size, int):
        # the KEV catalogue is matched against the inventory: no match is a real answer
        parts.append(_part(_("No product in your inventory is known to be affected.")))
    return parts


LOOKALIKE_TEXT = {
    "homoglyph": N_("look-alike characters"),
    "typo": N_("one letter changed"),
    "tld": N_("another ending"),
    "embedded": N_("your name inside a longer one"),
}


def _means(event: Mapping[str, Any], a: Mapping[str, Any], category: str) -> str:
    kind = str(event.get("type") or "")
    if category == "self" and kind in SELF_TEXT:
        return _(SELF_TEXT[kind][1])
    found = SUITE_TEXT.get(kind)
    if found is not None:
        return _(found[1])
    if kind == OPNSENSE_LOCKOUT:
        return _(LOCKOUT_INSIDE if event.get("actor_internal") is True else LOCKOUT_OUTSIDE)
    if kind == REPUTATION_TYPE:
        return _(REPUTATION_MEANS)
    if kind == CONTACT_TYPE:
        return _(CONTACT_MEANS)
    if kind.startswith("exposure.compromised."):
        return _(EXPOSED)
    if kind.startswith("exposure.cleared."):
        return _(N_("The list no longer names it; the level comes down as its hold expires."))
    exposure = EXPOSURE_TEXT.get(kind)
    if exposure is not None:
        if kind == "exposure.cve_new" and a.get("kev_listed") is True:
            return _(EXPOSURE_KEV)
        return _(exposure)
    if kind.startswith("opencanary.") and category == "honeypot":
        if a.get("decoy_credential") is True or a.get("honeycred") is True:
            return _(DECOY_CREDENTIAL)
        return _(DECOY_INSIDE if event.get("actor_internal") is True else DECOY_OUTSIDE)
    return _(CATEGORY_TEXT.get(category, OTHER_TEXT)[1])


def explain(
    event: Mapping[str, Any], cve: CveFacts | None = None, scenario: Scenario | None = None
) -> Explanation:
    """What an event means; always at least one sentence of each part. ``cve``: what
    seetact knows about the CVE the event names (explain_facts); ``scenario``: the
    CrowdSec catalogue's entry for its scenario. Both optional, both checked here."""
    if not isinstance(event, Mapping):
        event = {}
    a = event.get("attributes")
    attributes: Mapping[str, Any] = a if isinstance(a, Mapping) else {}
    category = str(event.get("category") or "")
    source = text_of(event.get("source"), 64) or _("The source")
    what: list[Part] = []
    basis = "category"
    try:
        what.extend(_from_catalogue(attributes, scenario))
    except Exception:
        log.warning("explain_failed", extra={"composer": "catalogue"})
    if what:
        basis = "source"
        named = scenario.cves if isinstance(scenario, Scenario) else ()
        if named and not attributes.get("cve"):
            attributes = {**attributes, "cve": named[0]}  # the CVE the scenario is about
    for composer in () if what else COMPOSERS:
        try:
            found = composer(event, attributes)
        except Exception:  # one composer never breaks the page
            log.warning("explain_failed", extra={"composer": getattr(composer, "__name__", "")})
            continue
        if found:
            what.extend(found)
            basis = "source"
            break
    if not what:
        what.append(_part(_(CATEGORY_TEXT.get(category, OTHER_TEXT)[0]).format(source=source)))
    try:
        what.extend(_cve(attributes, cve))
    except Exception:
        log.warning("explain_failed", extra={"composer": "cve"})
        try:
            what.extend(_cve(attributes))  # the bare CVE, without what failed
        except Exception:
            log.warning("explain_failed", extra={"composer": "cve"})
    kind = LOOKALIKE_TEXT.get(str(attributes.get("lookalike_kind") or ""))
    domain = text_of(attributes.get("lookalike_of"), 255)
    if kind is not None and domain:
        what.append(
            _part(
                _(
                    "The requested name looks like your domain {domain} ({kind}). Names "
                    "like this are often used for phishing, or to test what your server "
                    "answers."
                ).format(domain=domain, kind=_(kind))
            )
        )
    if attributes.get("own_address") is True:
        what.append(
            _part(
                _(
                    "It came from your own public address: traffic of the site itself, or "
                    "a check made from outside with it, not an attack."
                )
            )
        )
    try:
        listed = _listed(attributes)
    except Exception:
        log.warning("explain_failed", extra={"composer": "listed"})
        listed = None
    if listed:
        what.append(listed)
    try:
        said = _outcome(event, attributes)
    except Exception:
        said = None
    if said:
        what.append(said)
    try:
        means = _means(event, attributes, category)
    except Exception:
        means = _(OTHER_TEXT[1])
    return {"what": what, "means": means, "basis": basis}
