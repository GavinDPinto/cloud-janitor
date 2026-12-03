"""Tag-based exclusion rules, e.g. ``--exclude-tag keep=true``."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TagRule:
    key: str
    value: str | None = None  # None means "any value"

    @classmethod
    def parse(cls, text: str) -> TagRule:
        key, sep, value = text.partition("=")
        key = key.strip()
        if not key:
            raise ValueError(f"Invalid tag rule {text!r}: expected KEY or KEY=VALUE")
        return cls(key, value.strip() if sep else None)

    def matches(self, tags: dict[str, str]) -> bool:
        if self.key not in tags:
            return False
        if self.value is None:
            return True
        # Values compare case-insensitively so keep=true matches keep=True.
        return tags[self.key].strip().lower() == self.value.lower()

    def __str__(self) -> str:
        return self.key if self.value is None else f"{self.key}={self.value}"


def is_excluded(tags: dict[str, str], rules: list[TagRule] | tuple[TagRule, ...]) -> bool:
    return any(rule.matches(tags) for rule in rules)
