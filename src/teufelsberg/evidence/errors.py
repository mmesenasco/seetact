# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
class EvidenceImmutableError(RuntimeError):
    """Raised on any attempt to update or delete an evidence row through the ORM."""
