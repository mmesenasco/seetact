# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""OpenSSH's own lines that say nothing about a sign-in that failed.

A plugin that reads ``sshd`` turns the failures into events. Of the other lines it must
tell the known ones from a line it does not understand: a sign-in message whose wording
changed would otherwise look like routine (``CollectorPlugin.unread``)."""

from __future__ import annotations

ROUTINE = (
    "Accepted ",
    "Close session",
    "Connection closed by ",
    "Connection from ",
    "Connection reset by ",
    "Did not receive identification string",
    "Disconnected from ",
    "Disconnecting ",
    "Exiting on signal",
    "Failed keyboard-interactive/pam ",  # repeats a line that is read
    "Failed none for ",  # every client asks once which methods there are
    "Failed password for invalid user ",  # repeats "Invalid user"
    "Postponed ",
    "Received SIGHUP",
    "Received disconnect from ",
    "Received signal",
    "Server listening on ",
    "Starting session",
    "Timeout before authentication ",
    "Unable to negotiate with ",
    "User child is on pid",
    "banner exchange: ",
    "drop connection ",
    "error: Received disconnect from ",
    "error: kex_exchange_identification: ",
    "error: kex_protocol_error: ",
    "error: maximum authentication attempts exceeded ",  # after the failures it counts
    "fatal: Timeout before authentication ",
    "kex_exchange_identification: ",
    "maximum authentication attempts exceeded ",
    "pam_unix(sshd:session): ",
    "ssh_dispatch_run_fatal: ",
    "subsystem request for ",
)


def ssh_routine(text: str) -> bool:
    return text.lstrip().startswith(ROUTINE)
