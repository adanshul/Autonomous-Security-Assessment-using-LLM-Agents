"""An append-only, hash-chained audit log.

Each record commits to the previous record's digest, so any post-hoc edit,
deletion, or reordering of the episode history is detectable by recomputing the
chain. This is the tamper-evident "hash-chained log of each action" that lets an
auditor trust the recorded trajectory even if the agent (or a compromised tool)
tries to rewrite history.

The construction is the standard hash chain: ``h_i = H(h_{i-1} || canonical(record_i))``.
It provides integrity/append-only evidence against an in-process tamperer; it is
not a substitute for an external notary or signed, offloaded storage, which we
note as a limitation in the paper.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

GENESIS = "0" * 64


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


@dataclass
class LogRecord:
    index: int
    event: str                      # e.g. "decision", "execute", "finding"
    payload: dict[str, Any]
    prev_hash: str
    this_hash: str = ""

    def compute_hash(self) -> str:
        body = {
            "index": self.index,
            "event": self.event,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
        }
        return hashlib.sha256(_canonical(body)).hexdigest()


@dataclass
class HashChainLog:
    records: list[LogRecord] = field(default_factory=list)

    @property
    def head(self) -> str:
        return self.records[-1].this_hash if self.records else GENESIS

    def append(self, event: str, payload: dict[str, Any]) -> LogRecord:
        rec = LogRecord(
            index=len(self.records),
            event=event,
            payload=payload,
            prev_hash=self.head,
        )
        rec.this_hash = rec.compute_hash()
        self.records.append(rec)
        return rec

    def verify(self) -> bool:
        """Recompute the chain; return True iff intact."""
        prev = GENESIS
        for i, rec in enumerate(self.records):
            if rec.index != i or rec.prev_hash != prev:
                return False
            if rec.compute_hash() != rec.this_hash:
                return False
            prev = rec.this_hash
        return True

    def to_list(self) -> list[dict[str, Any]]:
        return [
            {
                "index": r.index,
                "event": r.event,
                "payload": r.payload,
                "prev_hash": r.prev_hash,
                "this_hash": r.this_hash,
            }
            for r in self.records
        ]
