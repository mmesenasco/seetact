# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The audit log in words (Audit → Actions): what each recorded action means, who did it,
and the groups the page filters by.

An action without a sentence here is shown by its code, never hidden: the record is
evidence, the sentence only a reading aid.
"""

from __future__ import annotations

from teufelsberg.i18n import N_, _

# action code -> one line in words
ACTION_TEXT: dict[str, str] = {
    # sign-in
    "auth.login": N_("Signed in"),
    "auth.logout": N_("Signed out"),
    "auth.login_failed": N_("Sign-in refused"),
    "auth.login_rate_limited": N_("Sign-in attempts slowed down"),
    "auth.second_factor_failed": N_("Second factor refused"),
    "auth.sso_failed": N_("Single sign-on refused"),
    "auth.scope_denied": N_("Request refused for lack of a permission"),
    "auth.break_glass_used": N_("Emergency account used"),
    "auth.decoy_used": N_("Decoy token or account used"),
    "auth.local_sign_in_changed": N_("Sign-in with a password turned on or off"),
    # people
    "user.created": N_("Person added"),
    "user.changed": N_("Person's roles or access changed"),
    "user.erased": N_("Person erased"),
    "user.password_changed": N_("Password changed"),
    "user.sessions_ended": N_("Sessions ended"),
    "user.sso_linked": N_("Single sign-on account linked"),
    "user.sso_unlinked": N_("Single sign-on account unlinked"),
    "user.second_factor_enabled": N_("Second factor turned on"),
    "user.second_factor_removed": N_("Second factor removed"),
    "user.second_factor_reset": N_("Second factor reset by an admin"),
    "user.recovery_codes_renewed": N_("Recovery codes renewed"),
    "user.security_key_added": N_("Security key added"),
    "user.security_key_removed": N_("Security key removed"),
    "user.security_key_reset": N_("Security keys removed by an admin"),
    "user.break_glass_reviewed": N_("Use of the emergency account reviewed"),
    # tokens
    "token.created": N_("API token created"),
    "token.revoked": N_("API token revoked"),
    # sources
    "source.added": N_("Source added"),
    "source.updated": N_("Source changed"),
    "source.disabled": N_("Source paused"),
    "source.reenabled": N_("Source resumed"),
    "source.retired": N_("Source retired"),
    "source.restored": N_("Source restored"),
    "source.status_changed": N_("Source state changed"),
    "source.fetch_requested": N_("Source read requested"),
    "ingest_token.created": N_("Source token created"),
    "ingest_token.revoked": N_("Source token revoked"),
    "ingest_token.rotated": N_("Source token replaced"),
    "ingest.rejected": N_("Data from a source refused"),
    "ingest.rollup": N_("Hourly count of received events"),
    "credential.set": N_("Source credential set"),
    "credential.cleared": N_("Source credential removed"),
    # settings
    "setting.changed": N_("Setting changed"),
    "setting.branding_changed": N_("Organisation on reports changed"),
    "sso.changed": N_("Single sign-on provider changed"),
    "sso.removed": N_("Single sign-on provider removed"),
    "notification.channel_created": N_("Notification channel added"),
    "notification.channel_changed": N_("Notification channel changed"),
    "notification.channel_deleted": N_("Notification channel deleted"),
    "local_model.changed": N_("Local helper model turned on or off"),
    # AI
    "ai.triage": N_("AI triage"),
    "ai.investigation": N_("AI investigation"),
    "ai.connection_created": N_("AI connection added"),
    "ai.connection_changed": N_("AI connection changed"),
    "ai.connection_deleted": N_("AI connection deleted"),
    "ai.role_changed": N_("AI role changed"),
    "ai.role_budget_changed": N_("AI role budget changed"),
    "ai.location_kept": N_("AI connection kept on the global endpoint"),
    # inventory
    "asset.declared": N_("Device declared"),
    "asset.changed": N_("Device changed"),
    "asset.criticality_set": N_("Device criticality set"),
    "asset.removed": N_("Device removed"),
    "asset.name_refused": N_("Proposed name of a device refused"),
    "assets.purged": N_("Old devices removed"),
    "inventory.added": N_("Product added"),
    "inventory.updated": N_("Product changed"),
    "inventory.removed": N_("Product removed"),
    # campaigns
    "campaign.joined": N_("Episodes joined in a campaign"),
    "campaign.not_related": N_("Episodes said to be unrelated"),
    "campaign.episode_removed": N_("Episode taken out of a campaign"),
    # decisions on alerts
    "exception.added": N_("Exception added"),
    "exception.renewed": N_("Exception renewed"),
    "exception.removed": N_("Exception removed"),
    "exception.expired": N_("Exception expired"),
    "event.dismissed": N_("Event dismissed"),
    "level.count_changed": N_("How the alert level counts changed"),
    "level.acknowledged": N_("Alert level acknowledged"),
    "incident.declared": N_("Incident declared"),
    "identity.resolved": N_("Accounts shown in clear"),
    # cases (ADR 0071)
    "case.created": N_("Case opened"),
    "case.state_changed": N_("Case state changed"),
    "case.updated": N_("Case changed"),
    "case.note_added": N_("Note added to a case"),
    "case.episode_added": N_("Episode added to a case"),
    "case.episode_removed": N_("Episode taken out of a case"),
    "case.report_saved": N_("Case report saved"),
    "case.report_finalised": N_("Case report finalised"),
    "case.report_reopened": N_("Case report reopened as a draft"),
    "case.report_drafted": N_("Case report drafted by an AI model"),
    # the regulatory workflow (module compliance, ADR 0073)
    "compliance.site_changed": N_("Regulatory workflow turned on or off for the site"),
    "compliance.significance_marked": N_("Case marked potentially significant"),
    "compliance.significance_cleared": N_("Potentially significant mark taken back"),
    "compliance.draft_saved": N_("Regulatory draft saved"),
    "compliance.draft_submitted": N_("Submission of a regulatory draft recorded"),
    "cases.purged": N_("Old cases removed"),
    "proposal.created": N_("Action proposed by AI"),
    "proposal.approved": N_("Proposed action approved"),
    "proposal.done": N_("Proposed action carried out by hand"),
    "proposal.rejected": N_("Proposed action rejected"),
    "proposal.expired": N_("Proposed action expired"),
    "proposal.withdrawn": N_("Proposed action withdrawn: the case ended"),
    "ai.response": N_("AI proposals for a case"),
    # actions carried out (ADR 0072)
    "action.held": N_("Approved action held"),
    "action.executing": N_("Approved action started"),
    "action.succeeded": N_("Approved action in place"),
    "action.failed": N_("Approved action failed"),
    "action.expired": N_("Held action expired"),
    "action.reverted": N_("Action undone"),
    "action.undo_failed": N_("Undo of an action failed"),
    "actions.switch_changed": N_("Kill switch of actions changed"),
    "autonomy.envelope_changed": N_("Autonomy changed"),
    "verification.scheduled": N_("Verification scheduled"),
    "verification.done": N_("Verification done"),
    "verification.doubted": N_("Verification made more cautious by an AI model"),
    "ai.verify": N_("AI summary of a verification"),
    "ai.reporting": N_("AI draft of a case report"),
    "autonomy.approved": N_("Action approved by the autonomy"),
    "autonomy.pending": N_("Action set to run on its own after the delay"),
    "autonomy.held": N_("Action left to a person: a key was missing"),
    "autonomy.observed": N_("Autonomy observed what it would have done"),
    "actuator.created": N_("Responder added"),
    "actuator.changed": N_("Responder changed"),
    "actuator.deleted": N_("Responder deleted"),
    "actuator.credential_set": N_("Responder credential stored"),
    "actuator.credential_cleared": N_("Responder credential removed"),
    # displays
    "display.paired": N_("Display paired"),
    "display.revoked": N_("Display revoked"),
    "display.pairing_refused": N_("Display pairing refused"),
    "display.address_changed": N_("Display address changed"),
    "display.picture_changed": N_("Display picture changed"),
    # data and keys
    "backup.created": N_("Backup created"),
    "backup.restored": N_("Backup restored"),
    "export.created": N_("Export created"),
    "report.personal_data": N_("Report with addresses requested"),
    "vault.key_rotated": N_("Vault key replaced"),
    "vault.key_adopted": N_("Vault key adopted"),
    "vault.split": N_("Vault key split in shares"),
    "vault.recovery_share_used": N_("seetact started with the recovery share"),
    "vault.share_received": N_("The sentinel gave its share of the vault key"),
    "csaf.key_proposed": N_("CSAF signing key proposed"),
    "csaf.key_accepted": N_("CSAF signing key accepted"),
    "csaf.key_pinned": N_("CSAF signing key pinned"),
    "csaf.key_forgotten": N_("CSAF signing key forgotten"),
    # decoys and seetact itself
    "decoy.token_created": N_("Decoy token created"),
    "decoy.account_created": N_("Decoy account created"),
    "decoy.source_created": N_("Decoy source created"),
    "system.started": N_("seetact started"),
}

# the page's filter: a group and the action prefixes it holds
GROUPS: dict[str, tuple[str, tuple[str, ...]]] = {
    "auth": (N_("Sign-in"), ("auth.",)),
    "people": (N_("People and tokens"), ("user.", "token.")),
    "sources": (N_("Sources"), ("source.", "ingest_token.", "ingest.", "credential.")),
    "settings": (
        N_("Settings"),
        ("setting.", "sso.", "notification.", "local_model.", "display."),
    ),
    "ai": (N_("AI"), ("ai.",)),
    "inventory": (N_("Inventory"), ("asset.", "assets.", "inventory.")),
    "alerts": (
        N_("Decisions on alerts"),
        ("exception.", "event.", "level.", "incident.", "identity.", "campaign."),
    ),
    "cases": (
        N_("Cases"),
        ("case.", "cases.", "proposal.", "verification.", "compliance."),
    ),
    "actions": (N_("Actions"), ("action.", "actions.", "actuator.", "autonomy.")),
    "data": (N_("Data and keys"), ("backup.", "export.", "report.", "vault.", "csaf.")),
    "seetact": (N_("Decoys and seetact"), ("decoy.", "system.")),
}

# actions a person reading the log should notice first
NOTABLE = frozenset(
    {
        "auth.login_failed",
        "auth.login_rate_limited",
        "auth.second_factor_failed",
        "auth.sso_failed",
        "auth.scope_denied",
        "auth.break_glass_used",
        "auth.decoy_used",
        "user.second_factor_removed",
        "user.second_factor_reset",
        "user.security_key_removed",
        "user.security_key_reset",
        "identity.resolved",
        "report.personal_data",
        "backup.restored",
        "vault.key_rotated",
        "vault.key_adopted",
        "vault.split",
        "vault.recovery_share_used",
    }
)

# actors that are not a person
_ACTORS: dict[str, str] = {
    "cli": N_("command line"),
    "config": N_("configuration file"),
}


# written by seetact on a clock, not by a person or an event: hidden on the Audit page
# unless asked for, so they do not bury what people did
ROUTINE = frozenset({"ingest.rollup"})


def action_text(action: str) -> str:
    text = ACTION_TEXT.get(action)
    return _(text) if text else action


def group_of(action: str) -> str | None:
    for key, (_label, prefixes) in GROUPS.items():
        if action.startswith(prefixes):
            return key
    return None


def actor_text(actor_type: str, actor_id: str, logins: dict[str, str]) -> str:
    """Who did it: a person by their login, else what acted on seetact's behalf."""
    if actor_id in logins:
        return logins[actor_id]
    if actor_id.startswith("display:"):
        return _("a display")
    if actor_id in _ACTORS:
        return _(_ACTORS[actor_id])
    if actor_type == "user":
        return _("a person no longer in seetact")
    return _("seetact")
