# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The sentinel (ADR 0065): a second service, from the same image, that expects seetact's
signed heartbeat and raises an alarm on its own channels when it stops, when an evidence
chain goes backwards or is rewritten, or when seetact reports an action on itself.

Nothing here may import the database layer, the vault or the evidence writer: the
sentinel holds none of seetact's data and none of its keys (``tests/test_sentinel.py``).
"""
