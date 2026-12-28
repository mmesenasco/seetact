# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What the sentinel concludes from seetact's heartbeats, or from their absence (ADR 0065).

- **Silence**: no valid heartbeat for ``silence_after_s`` (also right after the sentinel
  starts) is an alarm; the next valid one resolves it.
- **Chains**: a chain whose sequence went backwards, whose head changed at the same
  sequence, or that disappeared, was rebuilt: an alarm that stays until a person clears
  it on the sentinel.
- **Another instance**: a different instance id (another seetact, or a new vault key).
- **Restart, new version, new certificate**: a warning, unless a maintenance window
  announced on the sentinel's node covers it.
- **Actions on seetact itself**: each summary seetact forwards; a used decoy is critical.
- **Anchoring**: heads seen are sampled (one an hour per chain, for a week); a reply
  asks for the hash of one of them, which the next heartbeat answers. A different hash
  means the chain was rebuilt even though its head looks consistent; a missing entry
  that retention did not remove, or three heartbeats without an answer, are alarms too.

An alarm is sent once while its condition lasts. Pure logic: the caller verifies the
signature, persists the state and delivers what this returns.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal

from teufelsberg.i18n import _
from teufelsberg.sentinel.protocol import Heartbeat, Question
from teufelsberg.sentinel.state import State

Severity = Literal["critical", "alarm", "warning", "info"]

SAMPLE_EVERY = timedelta(hours=1)
SAMPLE_KEEP = timedelta(days=7)
UNANSWERED_AFTER = 3  # heartbeats without an answer to a question
ASK_EVERY = timedelta(minutes=10)
_random = random.SystemRandom()


@dataclass(frozen=True)
class Alert:
    kind: str
    severity: Severity
    text: str
    at: datetime
    details: dict[str, Any] = field(default_factory=dict)


def _iso(at: datetime) -> str:
    return at.isoformat()


def _parse(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


class Monitor:
    def __init__(self, state: State, silence_after_s: int, report_every_h: int | None) -> None:
        self.state = state
        self.silence = timedelta(seconds=silence_after_s)
        self.report_every = timedelta(hours=report_every_h) if report_every_h else None

    # --- a heartbeat ---------------------------------------------------------------------

    def accepts(self, hb: Heartbeat) -> bool:
        """Not a replay: a new start, or a higher counter of the same start."""
        st = self.state
        return not (hb.boot == st.boot and hb.counter <= st.counter)

    def heartbeat(self, hb: Heartbeat, now: datetime, maintenance: datetime | None) -> list[Alert]:
        st = self.state
        out: list[Alert] = []
        quiet = maintenance is not None and maintenance >= now
        if "silent" in st.open:
            since = st.open.pop("silent").get("since")
            out.append(
                Alert(
                    "resumed",
                    "info",
                    _("seetact is sending its heartbeat again."),
                    now,
                    {"silent_since": since},
                )
            )
        if st.instance is not None and hb.instance != st.instance:
            out += self._open(
                "instance_changed",
                "alarm",
                _(
                    "A different seetact is sending heartbeats: another installation, or the "
                    "vault key was changed. If nobody did this, someone may have replaced it."
                ),
                now,
                {},
            )
            st.chains = {}  # a new instance: its chains start here
            st.samples, st.asked = {}, []
        elif st.boot is not None and hb.boot != st.boot and not quiet:
            out.append(
                Alert(
                    "restarted",
                    "warning",
                    _("seetact restarted outside a maintenance window."),
                    now,
                )
            )
        if st.version is not None and hb.version != st.version and not quiet:
            out.append(
                Alert(
                    "version_changed",
                    "warning",
                    _("seetact now runs version {new} (was {old}).").format(
                        new=hb.version, old=st.version
                    ),
                    now,
                )
            )
        if st.boot is not None and hb.certificate != st.certificate and not quiet:
            out.append(
                Alert(
                    "certificate_changed",
                    "warning",
                    _("The certificate seetact serves changed outside a maintenance window."),
                    now,
                )
            )
        out += self._answers(hb, now)
        out += self._chains(hb, now)
        self._sample(hb, now)
        for s in hb.signals:
            critical = s.type == "seetact.decoy.used"
            out.append(
                Alert(
                    "signal",
                    "critical" if critical else "alarm",
                    _("seetact reports {type} on {sites} ({count} times).").format(
                        type=s.type, sites=", ".join(s.sites) or "-", count=s.count
                    ),
                    now,
                    {"signal": s.type, "sites": list(s.sites), "count": s.count},
                )
            )
        st.instance, st.boot, st.version = hb.instance, hb.boot, hb.version
        st.certificate, st.counter, st.interval_s = hb.certificate, hb.counter, hb.interval_s
        st.last_at = _iso(now)
        st.sites = {k: v.model_dump() for k, v in hb.sites.items()}
        return out

    def _chains(self, hb: Heartbeat, now: datetime) -> list[Alert]:
        st = self.state
        out: list[Alert] = []
        for chain, (seq, head) in sorted(st.chains.items()):
            got = hb.chains.get(chain)
            if got is None:
                out += self._open(
                    f"chain_missing:{chain}",
                    "alarm",
                    _("An evidence chain of seetact disappeared: {chain}.").format(chain=chain),
                    now,
                    {"chain": chain},
                )
            elif got.seq < seq:
                out += self._open(
                    f"chain_rewound:{chain}",
                    "alarm",
                    _(
                        "An evidence chain of seetact went back from entry {old} to {new}: it "
                        "was rebuilt or restored."
                    ).format(old=seq, new=got.seq),
                    now,
                    {"chain": chain, "was": seq, "now": got.seq},
                )
            elif got.seq == seq and got.head != head:
                out += self._open(
                    f"chain_rewritten:{chain}",
                    "alarm",
                    _("An evidence chain of seetact was rewritten at entry {seq}.").format(seq=seq),
                    now,
                    {"chain": chain, "seq": seq},
                )
        for chain, got in hb.chains.items():
            # keep the highest head seen: a rewound chain is compared with what it was
            old = st.chains.get(chain)
            if old is None or got.seq >= old[0]:
                st.chains[chain] = [got.seq, got.head]
        return out

    # --- anchoring -----------------------------------------------------------------------

    def _sample(self, hb: Heartbeat, now: datetime) -> None:
        horizon = _iso(now - SAMPLE_KEEP)
        for chain, got in hb.chains.items():
            if got.seq < 1:
                continue
            kept = [s for s in self.state.samples.get(chain, []) if s[2] >= horizon]
            last = _parse(kept[-1][2]) if kept else None
            if last is None or now - last >= SAMPLE_EVERY:
                kept.append([got.seq, got.head, _iso(now)])
            self.state.samples[chain] = kept[-200:]
        for chain in list(self.state.samples):
            if chain not in hb.chains:
                del self.state.samples[chain]

    def questions(self, now: datetime) -> list[Question]:
        """One question at a time, about a head seen before, not the current one."""
        st = self.state
        if st.asked:
            return [Question(chain=q["chain"], seq=q["seq"]) for q in st.asked]
        last = _parse(st.last_asked_at)
        if last is not None and now - last < ASK_EVERY:
            return []
        choices = [
            (chain, seq, head)
            for chain, kept in sorted(st.samples.items())
            for seq, head, _at in kept
            if chain in st.chains and seq < st.chains[chain][0]
        ]
        if not choices:
            return []
        chain, seq, head = _random.choice(choices)
        st.asked = [{"chain": chain, "seq": seq, "head": head, "asked_at": _iso(now), "beats": 0}]
        st.last_asked_at = _iso(now)
        return [Question(chain=chain, seq=seq)]

    def _answers(self, hb: Heartbeat, now: datetime) -> list[Alert]:
        st = self.state
        out: list[Alert] = []
        answered = {(a.chain, a.seq): a for a in hb.answers}
        left = []
        for q in st.asked:
            a = answered.get((q["chain"], q["seq"]))
            if a is None:
                q["beats"] = int(q.get("beats", 0)) + 1
                if q["beats"] >= UNANSWERED_AFTER:
                    out += self._open(
                        "unanswered",
                        "alarm",
                        _(
                            "seetact does not answer the sentinel's question about its "
                            "evidence: an old or altered seetact may be speaking."
                        ),
                        now,
                        {"chain": q["chain"], "seq": q["seq"]},
                    )
                else:
                    left.append(q)
                continue
            if st.open.pop("unanswered", None) is not None:
                out.append(
                    Alert("answering", "info", _("seetact answers the sentinel again."), now)
                )
            if a.hash is None and not a.truncated:
                out += self._open(
                    f"chain_entry_missing:{q['chain']}",
                    "alarm",
                    _("Entry {seq} of an evidence chain of seetact is gone.").format(seq=q["seq"]),
                    now,
                    {"chain": q["chain"], "seq": q["seq"]},
                )
            elif a.hash is not None and a.hash != q["head"]:
                out += self._open(
                    f"chain_history_rewritten:{q['chain']}",
                    "alarm",
                    _(
                        "An evidence chain of seetact was rebuilt: entry {seq} no longer has "
                        "the hash it had when the sentinel saw it."
                    ).format(seq=q["seq"]),
                    now,
                    {"chain": q["chain"], "seq": q["seq"]},
                )
        st.asked = left
        return out

    def _open(
        self, key: str, severity: Severity, text: str, now: datetime, details: dict[str, Any]
    ) -> list[Alert]:
        """An alarm that stays until a person clears it: sent the first time only."""
        if key in self.state.open:
            return []
        self.state.open[key] = {"since": _iso(now), "text": text}
        return [Alert(key.split(":", 1)[0], severity, text, now, details)]

    # --- time passing --------------------------------------------------------------------

    def tick(self, now: datetime) -> list[Alert]:
        st = self.state
        out: list[Alert] = []
        if st.started_at is None:
            st.started_at = _iso(now)
        last = _parse(st.last_at) or _parse(st.started_at)
        assert last is not None
        if now - last > self.silence and "silent" not in st.open:
            text = (
                _("seetact has sent no heartbeat since {at}.").format(at=st.last_at)
                if st.last_at
                else _("seetact has sent no heartbeat since the sentinel started.")
            )
            st.open["silent"] = {"since": _iso(last), "text": text}
            out.append(Alert("silent", "alarm", text, now, {"since": _iso(last)}))
        if self.report_every is not None:
            previous = _parse(st.last_report_at)
            if previous is None or now - previous >= self.report_every:
                st.report_seq += 1
                st.last_report_at = _iso(now)
                out.append(
                    Alert(
                        "report",
                        "info",
                        _(
                            "The sentinel is watching. Report {n}: last heartbeat {last}, "
                            "{open} alarms open."
                        ).format(n=st.report_seq, last=st.last_at or "-", open=len(st.open)),
                        now,
                        {"seq": st.report_seq, "open": sorted(st.open)},
                    )
                )
        return out

    def clear(self, key: str | None = None) -> list[str]:
        """A person cleared alarms on the sentinel's node; silence clears itself."""
        keys = [k for k in self.state.open if k != "silent" and (key is None or k == key)]
        for k in keys:
            del self.state.open[k]
        return keys
