# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""No update or delete path for evidence through the ORM.

Retention deletes whole chain prefixes with an explicit, audited bulk
statement; nothing else may touch evidence rows.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import event

from teufelsberg.db.models import EVIDENCE_MODELS
from teufelsberg.evidence.errors import EvidenceImmutableError


def _refuse_update(_mapper: Any, _conn: Any, target: Any) -> None:
    raise EvidenceImmutableError(f"{type(target).__name__} rows are immutable")


def _refuse_delete(_mapper: Any, _conn: Any, target: Any) -> None:
    raise EvidenceImmutableError(f"{type(target).__name__} rows cannot be deleted")


for _model in EVIDENCE_MODELS:
    event.listen(_model, "before_update", _refuse_update)
    event.listen(_model, "before_delete", _refuse_delete)
