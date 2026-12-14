"""A string flagged once is redacted wherever else it appears."""

import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from redactor.layout import OCRLine, rect_polygon  # noqa: E402
from redactor.pipeline import scan  # noqa: E402
from redactor.propagate import KnownTerms, propagate_spans  # noqa: E402
from redactor.types import TextSpan  # noqa: E402


def _found(known, text):
    return [text[s.start:s.end] for s in known.spans(text)]


def _buffy():
    known = KnownTerms()
    known.learn("Summers, Buffy", "person", "PERSON")
    return known


def test_full_name_matches_case_and_spacing_variants():
    known = _buffy()
    assert _found(known, "Reviewer: summers,buffy") == ["summers,buffy"]
    assert _found(known, "/slayers/Summers ,  Buffy/1999") == ["Summers ,  Buffy"]


def test_name_parts_and_reordering():
    known = _buffy()
    assert _found(known, "Buffy Summers called") == ["Buffy", "Summers"]
    assert _found(known, "BUFFY was here") == ["BUFFY"]


def test_no_partial_word_or_lowercase_part_matches():
    known = _buffy()
    assert _found(known, "Buffyverse summery") == []
    assert _found(known, "buffy is a verb now") == []


def test_ignores_short_terms_particles_and_titles():
    known = KnownTerms()
    known.learn("Al", "person", "PERSON")
    known.learn("Dr Ludwig van Beethoven", "person", "PERSON")
    assert _found(known, "Al met Dr Smith in the van") == []
    assert _found(known, "Ludwig was here") == ["Ludwig"]


def test_secret_propagates_case_insensitively():
    known = KnownTerms()
    known.learn("hunter2", "secrets", "PASSWORD_OR_SECRET")
    spans = known.spans("echo HUNTER2 > pw.txt")
    assert [(s.category, s.source) for s in spans] == [("secrets", "propagated")]


def test_faces_codes_ignored_and_cap_evicts_oldest():
    known = KnownTerms(max_terms=2)
    known.learn("https://example.com/qr", "codes", "QR_CODE")
    assert len(known) == 0
    for t in ["alpha123", "bravo456", "charlie789"]:
        known.learn(t, "secrets", "PASSWORD_OR_SECRET")
    assert len(known) == 2
    assert _found(known, "alpha123 bravo456 charlie789") == ["bravo456", "charlie789"]
    assert known.clear() == 2 and _found(known, "bravo456") == []


def test_propagate_spans_across_rows():
    texts = ["/slayers/Summers, Buffy/1999", "Assigned to Summers, Buffy", "nothing here"]
    spans = {0: [TextSpan(9, 23, "PERSON", "person")]}
    out = propagate_spans(texts, spans, KnownTerms())
    assert [texts[1][s.start:s.end] for s in out[1]] == ["Summers, Buffy"]
    assert 2 not in out


# ---- through scan(), with synthetic OCR lines (no OCR or NER models needed) ----

IMAGE = np.full((400, 800, 3), 255, np.uint8)
CATS = ["person", "secrets"]


def _line(text, y):
    return OCRLine(text, rect_polygon(10, y, 10 + 9 * len(text), y + 20))


def _texts(result):
    return [d.text for d in result.detections]


def test_scan_redacts_every_occurrence_on_screen():
    lines = [_line("/slayers/Summers, Buffy/1999", 10), _line("Assigned to Summers, Buffy", 100)]
    result = scan(IMAGE, CATS, use_ner=False, lines=lines)
    assert _texts(result).count("Summers, Buffy") == 2


def test_scan_remembers_terms_across_screens_when_shared():
    known = KnownTerms()
    scan(IMAGE, CATS, use_ner=False, lines=[_line("/slayers/Summers, Buffy/1999", 10)], known=known)
    later = [_line("Buffy Summers called", 10)]
    assert _texts(scan(IMAGE, CATS, use_ner=False, lines=later, known=known)) == ["Buffy", "Summers"]
    assert _texts(scan(IMAGE, CATS, use_ner=False, lines=later)) == []
