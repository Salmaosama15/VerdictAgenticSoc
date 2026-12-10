"""Stable evidence gap identifiers for one NOna investigation."""


class GapRegistry:
    """Map internal gap IDs to original evidence gap descriptions."""

    def __init__(self):
        self._ids = {}
        self._descriptions = {}
        self._next_id = 1

    def sync(self, missing_evidence):
        """Return current open gaps without changing existing IDs."""

        active = {}

        for gap in missing_evidence or []:

            if not isinstance(gap, str):
                continue

            text = gap.strip()

            if not text:
                continue

            key = text.lower()

            if key not in self._ids:

                gap_id = f"gap-{self._next_id}"
                self._next_id += 1

                self._ids[key] = gap_id
                self._descriptions[gap_id] = text

            gap_id = self._ids[key]

            active[gap_id] = self._descriptions[gap_id]

        return active

    def description(self, gap_id):
        """Return the original description for a known gap."""

        return self._descriptions[gap_id]
