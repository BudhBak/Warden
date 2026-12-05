"""A monotonic sequence clock for entry numbering (deterministic, in-memory)."""


class SequenceClock:
    def __init__(self) -> None:
        self._now = 0

    def tick(self) -> int:
        self._now += 1
        return self._now
