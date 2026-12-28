# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Generic webhook collector: for tools without their own plugin.

The source's ``options`` declare how a JSON body becomes events (see
``teufelsberg.plugins.mapping``); the mapping is validated when the source is loaded or created,
so a bad one fails at once with a one-line error instead of at the first push.

Personal data: ``actor`` is the only field meant for an address. Every other
mapped text (``target``, attributes) goes through ``redact_ips``, so an address
in, say, a message field never lands in the event in clear.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, ClassVar, Literal

from teufelsberg.plugins.api import (
    NO_OPTIONS,
    CollectorPlugin,
    EventIn,
    PayloadError,
)
from teufelsberg.plugins.mapping import (
    DEFAULT_FRESHNESS_S,
    MAX_ITEMS,
    WebhookOptions,
    build_event,
    parse_path,
    resolve,
)

__all__ = ["WebhookCollector", "WebhookOptions"]


def _items(body: bytes, items: str | None) -> list[Any]:
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise PayloadError("body is not JSON", code="not_json") from exc
    if items is not None:
        data = resolve(data, parse_path(items.removesuffix("[*]")))
        if not isinstance(data, list):
            raise PayloadError("the items path does not lead to a list", code="items_not_list")
    elif isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise PayloadError("expected a JSON object or a list of them", code="not_object")
    if len(data) > MAX_ITEMS:
        raise PayloadError("too many items in one request", code="too_many_items")
    if not all(isinstance(item, dict) for item in data):
        raise PayloadError("every item must be a JSON object", code="item_not_object")
    return data


class WebhookCollector(CollectorPlugin):
    name: ClassVar[str] = "webhook"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "push"
    normalized_attributes: ClassVar[frozenset[str] | None] = None  # the mapping decides
    title: ClassVar[str] = "Any tool that sends JSON"
    short_title = "Webhook"
    tagline: ClassVar[str] = "Any tool that sends JSON, with a field mapping"
    summary: ClassVar[str] = (
        "A generic webhook with a field mapping, for tools without a dedicated integration."
    )
    options_model = WebhookOptions

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return DEFAULT_FRESHNESS_S

    def parse_push(self, body: bytes, options: Mapping[str, Any] = NO_OPTIONS) -> list[EventIn]:
        if "category" not in options:  # never configured: the core always passes them
            raise PayloadError("the source has no mapping", code="no_mapping")
        now = datetime.now(UTC)
        return [build_event(item, options, now) for item in _items(body, options.get("items"))]
