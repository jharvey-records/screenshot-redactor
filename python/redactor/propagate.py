"""Redact every occurrence of a string once any occurrence of it has been flagged.

Detection runs row by row, and NER confidence depends on context, so a name flagged in one
row (``/Summers, Buffy/`` by the path rule) can be missed in another (``Reviewer: Summers,
Buffy``). ``KnownTerms`` remembers what was flagged and finds it again: within one screen, or
across screens when the caller keeps one instance alive for a session. Terms live only in
memory and are never returned.
"""

from __future__ import annotations

from collections import OrderedDict

import regex

from . import rules
from .types import TextSpan

#: Text categories whose values are worth looking for elsewhere (faces and codes have no text).
SKIP_CATEGORIES = {"faces", "codes"}
MIN_LEN = 3
MAX_TERMS = 5000

_WORD_CHARS = r"\p{L}\p{M}\p{N}"
_TOKEN = regex.compile(rf"[{_WORD_CHARS}'’\-]+|[^\s{_WORD_CHARS}]")
_NAME_PART = regex.compile(r"[\p{L}\p{M}'’\-]{3,}")
_EDGE_PUNCT = "'’-"

# Words that appear next to names but aren't names, so must not be redacted on their own.
_NOT_NAME_PARTS = {
    w.casefold()
    for src in (rules._NOT_TIME_WORD, rules._NOT_GENERIC, rules._PARTICLE)
    for w in regex.findall(r"[A-Za-z]{3,}", src)
} | {"mr", "mrs", "ms", "miss", "dr", "prof", "sir", "dame", "jr", "sr", "the", "and"}


def _key(text: str) -> str:
    return regex.sub(r"\s+", "", text).casefold()


def _full_pattern(term: str) -> str:
    """Case-insensitive; OCR spacing around punctuation may differ (`Summers,Buffy`)."""
    tokens = _TOKEN.findall(term)
    out = regex.escape(tokens[0])
    for prev, tok in zip(tokens, tokens[1:]):
        word_pair = regex.match(rf"[{_WORD_CHARS}]", prev[-1]) and regex.match(rf"[{_WORD_CHARS}]", tok[0])
        out += (r"\s+" if word_pair else r"\s*") + regex.escape(tok)
    return f"(?i:{out})"


def _part_pattern(part: str) -> str:
    """A single name word: must start with a capital, so `Will` is hidden but `will` isn't."""
    return regex.escape(part[0].upper()) + f"(?i:{regex.escape(part[1:])})"


class KnownTerms:
    """Strings flagged as sensitive, with the category and label to redact them under."""

    def __init__(self, max_terms: int = MAX_TERMS) -> None:
        self.max_terms = max_terms
        # key -> (pattern, category, label); insertion order is age, for eviction.
        self._terms: OrderedDict[str, tuple[str, str, str]] = OrderedDict()
        self._compiled: regex.Pattern[str] | None = None

    def __len__(self) -> int:
        return len(self._terms)

    def clear(self) -> int:
        n = len(self._terms)
        self._terms.clear()
        self._compiled = None
        return n

    def _add(self, key: str, pattern: str, category: str, label: str) -> None:
        if key in self._terms:
            self._terms.move_to_end(key)
            return
        self._terms[key] = (pattern, category, label)
        while len(self._terms) > self.max_terms:
            self._terms.popitem(last=False)
        self._compiled = None

    def learn(self, text: str, category: str, label: str) -> None:
        term = text.strip().strip(" ,.;:")
        if category in SKIP_CATEGORIES or len(term) < MIN_LEN or not regex.search(rf"[{_WORD_CHARS}]", term):
            return
        self._add(_key(term), _full_pattern(term), category, label)
        if category == "person":
            for m in _NAME_PART.finditer(term):
                part = m.group().strip(_EDGE_PUNCT)
                if len(part) >= MIN_LEN and part.casefold() not in _NOT_NAME_PARTS:
                    self._add(_key(part), _part_pattern(part), category, label)

    def _pattern(self) -> regex.Pattern[str] | None:
        if self._compiled is None and self._terms:
            alts = sorted((p for p, _, _ in self._terms.values()), key=len, reverse=True)
            self._compiled = regex.compile(
                rf"(?<![{_WORD_CHARS}])(?:{'|'.join(alts)})(?![{_WORD_CHARS}])")
        return self._compiled

    def spans(self, text: str) -> list[TextSpan]:
        pattern = self._pattern()
        if pattern is None or not text:
            return []
        out = []
        for m in pattern.finditer(text):
            entry = self._terms.get(_key(m.group()))
            category, label = (entry[1], entry[2]) if entry else ("custom", "PROPAGATED")
            out.append(TextSpan(m.start(), m.end(), label, category, 0.9, "propagated"))
        return out


def propagate_spans(texts: list[str], spans: dict[int, list[TextSpan]],
                    known: KnownTerms) -> dict[int, list[TextSpan]]:
    """Learn every span's text, then add a span wherever a known term occurs in ``texts``."""
    for i, row_spans in spans.items():
        for s in row_spans:
            known.learn(texts[i][s.start:s.end], s.category, s.label)
    out = dict(spans)
    for i, text in enumerate(texts):
        found = known.spans(text)
        if found:
            out[i] = rules.union_spans(out.get(i, []), found)
    return out
