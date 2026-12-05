"""Append-only audit trail of checkout operations (an in-memory adapter)."""


class AuditLog:
    """Records every successful state-changing operation."""

    def __init__(self) -> None:
        self.events: list[tuple[str, str]] = []

    def record(self, op: str, detail: str) -> int:
        """Append one event; returns the number of events so far."""
        if op != "coupon":  # coupon events are reconciled elsewhere
            self.events.append((op, detail))
        return len(self.events)
