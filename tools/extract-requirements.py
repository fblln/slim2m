#!/usr/bin/env python3
"""Extract normative requirements from an OMA LwM2M Technical Specification.

Appendix B of LwM2M 1.2.2 ("Static Conformance Requirements") is **voided**, so there
is no SCR table to work from. The normative requirement set is therefore the body's
RFC 2119 statements: MUST / MUST NOT / SHALL / SHALL NOT / SHOULD / SHOULD NOT / MAY.
This script finds them and attributes each to its section.

Why this exists as a script rather than a committed data file
------------------------------------------------------------
The specification text is copyright Open Mobile Alliance and carries a use-permission
notice. Committing hundreds of verbatim requirement sentences to a repository is a
copyright risk that buys nothing. So: the *tooling* and the *derived index* (section
numbers, counts, our own paraphrases) live in git; the verbatim text is generated
locally, on demand, from your own copy of the spec, into a gitignored directory.

Usage
-----
    # needs poppler-utils for pdftotext (brew install poppler / apt install poppler-utils)
    python3 tools/extract-requirements.py spec/OMA-TS-LightweightM2M_Core-V1_2_2-20240613-A.pdf

    # or against an already-extracted text file
    python3 tools/extract-requirements.py spec/core.txt --out spec/requirements-core

Outputs (all gitignored):
    <out>.md    human-readable, grouped by section, for paraphrasing into CONFORMANCE.md
    <out>.csv   one row per requirement, for spreadsheet triage
    stdout      per-section summary table

Works on the Transport TS and on 1.1.x too; the section numbering differs but the
extraction does not care.
"""

from __future__ import annotations

import argparse
import csv
import re
import shutil
import subprocess
import sys
from pathlib import Path

NORMATIVE = re.compile(r"\b(MUST NOT|MUST|SHALL NOT|SHALL|SHOULD NOT|SHOULD|MAY NOT|MAY)\b")
MANDATORY = ("MUST", "SHALL")

# "6.2.1  Register Operation" — allow the leading whitespace pdftotext -layout emits.
HEADING = re.compile(r"^\s{0,20}(\d+(?:\.\d+){0,3})\.?\s{1,8}([A-Z][^\n]{2,80})$")

# Object-definition tables contain rows like "13  Current Time  RW  Single  Optional"
# which look exactly like headings. Reject anything whose "title" carries the
# tell-tale access/multiplicity columns.
TABLE_ROW = re.compile(
    r"\b(RW|RO|WO|R|W|E)\s+(Single|Multiple)\b|\b(Single|Multiple)\s+(Mandatory|Optional)\b"
)

# Page furniture that pdftotext interleaves with the body.
FURNITURE = re.compile(
    r"^\s*(©\s*\d{4} Open Mobile Alliance|Used with the permission|OMA-TS-\S+\s+Page \d+)"
)

CLIENT_REF = re.compile(r"LwM2M Client|LWM2M Client|Client MUST|Client SHALL")


def pdf_to_text(pdf: Path) -> str:
    if not shutil.which("pdftotext"):
        sys.exit(
            "pdftotext not found. Install poppler:\n"
            "  macOS: brew install poppler\n"
            "  Debian/Ubuntu: sudo apt install poppler-utils\n"
            "Or pass an already-extracted .txt file."
        )
    out = subprocess.run(
        ["pdftotext", "-layout", str(pdf), "-"],
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout


def is_heading(line: str) -> tuple[str, str] | None:
    m = HEADING.match(line)
    if not m:
        return None
    title = m.group(2).strip()
    # A real heading is not a sentence and not a table row.
    if title.endswith(".") or TABLE_ROW.search(title):
        return None
    return m.group(1), title


def sentences(paragraph: str) -> list[str]:
    """Split on sentence ends, keeping abbreviations and version numbers intact."""
    text = re.sub(r"\s+", " ", paragraph).strip()
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z\"'(])", text)
    return [p.strip() for p in parts if p.strip()]


def extract(text: str) -> list[dict]:
    """Return one record per normative sentence, attributed to its section."""
    section, title = "front-matter", "Front matter"
    seen_body = False
    buffer: list[str] = []
    records: list[dict] = []

    def flush() -> None:
        if not buffer:
            return
        for sentence in sentences(" ".join(buffer)):
            keywords = NORMATIVE.findall(sentence)
            if not keywords:
                continue
            records.append(
                {
                    "section": section,
                    "title": title,
                    "keywords": "/".join(sorted(set(keywords))),
                    "mandatory": any(k.startswith(MANDATORY) for k in keywords),
                    "client": bool(CLIENT_REF.search(sentence)),
                    "text": sentence,
                }
            )
        buffer.clear()

    for line in text.split("\n"):
        if FURNITURE.match(line):
            continue
        head = is_heading(line)
        if head:
            flush()
            section, title = head
            # The table of contents repeats every heading before the body starts.
            # Once a section recurs, we are in the body.
            seen_body = True
            continue
        if not line.strip():
            flush()
            continue
        buffer.append(line.strip())
    flush()

    if not seen_body:
        print("warning: no headings matched — check the extraction", file=sys.stderr)
    return records


def deduplicate(records: list[dict]) -> list[dict]:
    """The TOC and cross-references repeat text; keep first occurrence per section."""
    out, seen = [], set()
    for r in records:
        key = (r["section"], r["text"][:120])
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def summarise(records: list[dict]) -> None:
    by_section: dict[str, dict] = {}
    for r in records:
        s = by_section.setdefault(
            r["section"], {"title": r["title"], "mand": 0, "opt": 0, "client": 0}
        )
        s["mand" if r["mandatory"] else "opt"] += 1
        s["client"] += int(r["client"])

    print(f"{'§':<10}{'MANDATORY':>10}{'OPTIONAL':>10}{'client':>8}  title")
    print("-" * 78)
    total_m = total_o = 0
    for sec in sorted(by_section, key=lambda s: [int(p) for p in s.split(".")] if s[0].isdigit() else [999]):
        d = by_section[sec]
        total_m += d["mand"]
        total_o += d["opt"]
        print(f"{sec:<10}{d['mand']:>10}{d['opt']:>10}{d['client']:>8}  {d['title'][:44]}")
    print("-" * 78)
    print(f"{'TOTAL':<10}{total_m:>10}{total_o:>10}")
    print(
        f"\n{len(records)} normative sentences across {len(by_section)} sections.\n"
        "MANDATORY = contains MUST/SHALL (incl. negatives). 'client' = mentions the "
        "LwM2M Client explicitly;\nthe rest still bind the client where the subject is "
        "an operation it implements — read them."
    )


def write_markdown(records: list[dict], path: Path, source: str) -> None:
    with path.open("w") as fh:
        fh.write(
            "# Normative requirements (generated — do not commit)\n\n"
            f"Source: `{source}`\n\n"
            "Generated by `tools/extract-requirements.py`. Spec text is copyright Open "
            "Mobile Alliance;\nthis file is a local working artifact. Paraphrase into "
            "`CONFORMANCE.md`, do not copy verbatim.\n\n"
        )
        current = None
        for r in records:
            if r["section"] != current:
                current = r["section"]
                fh.write(f"\n## §{r['section']} {r['title']}\n\n")
            mark = "**M**" if r["mandatory"] else "o"
            flag = " ⟨client⟩" if r["client"] else ""
            fh.write(f"- {mark} [{r['keywords']}]{flag} {r['text']}\n")


def write_csv(records: list[dict], path: Path) -> None:
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(
            fh, fieldnames=["section", "title", "keywords", "mandatory", "client", "text"]
        )
        w.writeheader()
        w.writerows(records)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec", type=Path, help="path to the TS as .pdf or .txt")
    ap.add_argument("--out", type=Path, help="output stem (default: alongside the input)")
    args = ap.parse_args()

    if not args.spec.exists():
        sys.exit(f"not found: {args.spec}")

    text = pdf_to_text(args.spec) if args.spec.suffix.lower() == ".pdf" else args.spec.read_text(errors="replace")
    records = deduplicate(extract(text))
    if not records:
        sys.exit("no normative statements found — is this the right document?")

    stem = args.out or args.spec.with_suffix("")
    stem.parent.mkdir(parents=True, exist_ok=True)
    write_markdown(records, stem.with_suffix(".md"), args.spec.name)
    write_csv(records, stem.with_suffix(".csv"))
    summarise(records)
    print(f"\nwrote {stem.with_suffix('.md')} and {stem.with_suffix('.csv')}")


if __name__ == "__main__":
    main()
