"""Ledger entries: the journal of postings."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Entry:
    seq: int
    kind: str
    account: str
    amount: int
