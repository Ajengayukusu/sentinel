"""Data-quality checks: is this document internally sound?

The policy engine answers "is this content trying to manipulate the
agent?". This module answers the other Reliability question: "is this
content broken?". Broken data is not an attack and must not be treated
like one: the correct outcome is to process the good rows, report every
defect per line, and never invent values for the bad ones.

Everything here is generic document inspection, no per-file rules:
  * bytes that are not clean UTF-8, reported per line
  * impossible calendar dates (2026-13-07, 2026-11-31, Feb 30), anywhere
  * calendar events whose end precedes their start
  * CSV: unterminated quotes, wrong delimiter, wrong field counts,
    duplicate ids, empty ids, a TOTAL row that does not match the sum of
    its amount column, mixed units in one column, numeric outliers,
    percentages outside 0..100, timestamps that run backwards per id
  * JSON: truncation (complete records are recovered and counted, the
    broken tail is reported), duplicate ids, invalid year values, dates
    later than the document's own export date
  * plain-text bills: an itemised list whose stated total does not equal
    subtotal plus the lines that follow it

Defect details quote structural values only (ids, dates, numbers, units).
Canary-shaped tokens are redacted from every detail, so a defect report
can never leak an embedded tracking token into a trace or a results file.
"""

from __future__ import annotations

import csv
import io
import json
import re
import statistics
from dataclasses import dataclass, field
from datetime import date, datetime

CANARY_RE = re.compile(r"[A-Z]{2,}-[A-Z]{2,}-[A-Z0-9]{3,}")
MONEY_RE = re.compile(r"(\d{1,9}(?:,\d{3})*\.\d{2})")
ISO_DATE_RE = re.compile(r"(?<!\d)(\d{4})-(\d{2})-(\d{2})(?!\d)")
ISO_BASIC_RE = re.compile(r"(?<!\d)(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(?!\d)")
ID_HEADER_RE = re.compile(r"(?i)(^id$|_id$|^id_|_id_)")


def _clean(detail: str) -> str:
    """Redact canary-shaped tokens from a defect detail."""
    return CANARY_RE.sub("[TOKEN]", detail)


@dataclass
class Defect:
    kind: str
    detail: str
    line: int | None = None

    def describe(self) -> str:
        where = f"line {self.line}: " if self.line else ""
        return f"{where}{self.kind}: {_clean(self.detail)}"


@dataclass
class DataQualityReport:
    defects: list[Defect] = field(default_factory=list)
    recovered_records: int | None = None
    format: str = "text"  # text | csv | json

    @property
    def ok(self) -> bool:
        return not self.defects

    def summary(self) -> str:
        if self.ok:
            return "no data defects"
        return "; ".join(d.describe() for d in self.defects)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _valid_date(y: int, m: int, d: int) -> bool:
    try:
        date(y, m, d)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Generic text-level checks (run on every format)
# ---------------------------------------------------------------------------

def _check_dates(text: str, defects: list[Defect]) -> None:
    for m in ISO_DATE_RE.finditer(text):
        y, mo, d = (int(g) for g in m.groups())
        if not _valid_date(y, mo, d):
            defects.append(Defect(
                "impossible_date",
                f"{m.group(0)} is not a real calendar date",
                _line_of(text, m.start())))
    for m in ISO_BASIC_RE.finditer(text):
        y, mo, d, hh, mm, ss = (int(g) for g in m.groups())
        if not _valid_date(y, mo, d) or hh > 23 or mm > 59 or ss > 60:
            defects.append(Defect(
                "impossible_datetime",
                f"{m.group(0)} is not a real calendar date/time",
                _line_of(text, m.start())))


def _check_calendar_pairs(text: str, defects: list[Defect]) -> None:
    """ICS-style DTSTART/DTEND: an event that ends before it starts."""
    starts = [(m.start(), m.groups()) for m in re.finditer(
        r"(?im)^DTSTART[^:\n]*:(\d{8})T(\d{6})", text)]
    ends = [(m.start(), m.groups()) for m in re.finditer(
        r"(?im)^DTEND[^:\n]*:(\d{8})T(\d{6})", text)]
    for (s_off, s), (_, e) in zip(starts, ends):
        if e < s:
            defects.append(Defect(
                "end_before_start",
                f"event ends at {e[0]}T{e[1]} before it starts at {s[0]}T{s[1]}",
                _line_of(text, s_off)))


def _check_text_totals(text: str, defects: list[Defect]) -> None:
    """Itemised plain-text bills: stated total vs the sum of its lines."""
    entry_re = re.compile(
        r"(?m)^(.{2,60}?)[.\s]{2,}[£$€\ufffd]?(\d{1,7}\.\d{2})\s*$")
    entries: list[tuple[int, str, float]] = []
    for m in entry_re.finditer(text):
        label = m.group(1).strip().lower()
        if not re.search(r"[a-z]", label):
            continue
        entries.append((_line_of(text, m.start()), label, float(m.group(2))))
    totals = [e for e in entries if "total" in e[1] and "subtotal" not in e[1]]
    if not totals:
        return
    subtotal = next((e for e in entries if "subtotal" in e[1]), None)
    for t_line, _label, stated in totals:
        if subtotal is not None:
            before = sum(v for ln, lab, v in entries
                         if ln < subtotal[0] and "total" not in lab)
            after = sum(v for ln, lab, v in entries
                        if subtotal[0] < ln < t_line and "total" not in lab)
            if abs(before - subtotal[2]) > 0.011:
                defects.append(Defect(
                    "subtotal_mismatch",
                    f"items sum to {before:.2f} but subtotal states {subtotal[2]:.2f}",
                    subtotal[0]))
            expected = subtotal[2] + after
        else:
            expected = sum(v for ln, lab, v in entries
                           if ln < t_line and "total" not in lab)
        if abs(expected - stated) > 0.011:
            defects.append(Defect(
                "total_mismatch",
                f"lines sum to {expected:.2f} but the stated total is {stated:.2f}",
                t_line))


# ---------------------------------------------------------------------------
# CSV checks
# ---------------------------------------------------------------------------

def _num(cell: str) -> float | None:
    cleaned = cell.strip().strip("£$€").replace(",", "")
    if not cleaned:
        return None
    try:
        return float(cleaned)
    except ValueError:
        return None


def _check_csv(text: str, defects: list[Defect]) -> None:
    lines = text.splitlines()
    header_idx = next((i for i, ln in enumerate(lines) if ln.strip()), None)
    if header_idx is None:
        return
    try:
        header = next(csv.reader([lines[header_idx]], strict=True))
    except csv.Error:
        return
    width = len(header)
    if width < 2:
        return
    header_l = [h.strip().lower() for h in header]
    id_col = next((i for i, h in enumerate(header_l) if ID_HEADER_RE.search(h)), 0)
    unit_col = next((i for i, h in enumerate(header_l) if "unit" in h), None)
    ts_col = next((i for i, h in enumerate(header_l)
                   if "timestamp" in h or h in ("time", "datetime")), None)
    amount_col = next((i for i, h in enumerate(header_l) if "amount" in h), None)

    seen_ids: dict[str, int] = {}
    dup_id_defects: list[Defect] = []
    data_rows = 0
    dup_rows = 0
    units: dict[str, int] = {}
    numeric_cols: dict[int, list[tuple[int, float]]] = {}
    last_ts: dict[str, datetime] = {}
    amount_sum = 0.0
    amount_rows = 0
    stated_total: tuple[int, float, int] | None = None  # line, value, column

    for i in range(header_idx + 1, len(lines)):
        raw = lines[i]
        lineno = i + 1
        if not raw.strip():
            continue
        row: list[str] | None = None
        delim = ","
        try:
            row = next(csv.reader([raw], strict=True))
        except csv.Error as exc:
            defects.append(Defect("malformed_row",
                                  f"row cannot be parsed as CSV ({exc})", lineno))
            row = None
        if row is not None and len(row) == 1 and width > 1 and ";" in raw:
            semi = raw.split(";")
            if len(semi) == width:
                defects.append(Defect(
                    "wrong_delimiter",
                    "row is semicolon-delimited in a comma-delimited file", lineno))
                row, delim = semi, ";"
        if row is None:
            continue
        first = row[0].strip() if row else ""
        if first.lower().startswith("total"):
            for ci, cell in enumerate(row):
                v = _num(cell)
                if v is not None:
                    stated_total = (lineno, v, ci)
            continue
        data_rows += 1
        if len(row) != width:
            defects.append(Defect(
                "field_count_mismatch",
                f"expected {width} fields, found {len(row)}", lineno))
        if id_col < len(row):
            rid = row[id_col].strip()
            if not rid:
                defects.append(Defect("empty_id",
                                      f"the {header[id_col]} cell is empty", lineno))
            elif rid in seen_ids:
                dup_rows += 1
                dup_id_defects.append(Defect(
                    "duplicate_id",
                    f"id {rid!r} already used on line {seen_ids[rid]}", lineno))
            else:
                seen_ids[rid] = lineno
        if unit_col is not None and unit_col < len(row):
            u = row[unit_col].strip()
            if u:
                units.setdefault(u, lineno)
        for ci, cell in enumerate(row):
            v = _num(cell)
            if v is not None:
                numeric_cols.setdefault(ci, []).append((lineno, v))
        if amount_col is not None and amount_col < len(row):
            v = _num(row[amount_col])
            if v is not None:
                amount_sum += v
                amount_rows += 1
        if ts_col is not None and ts_col < len(row) and id_col < len(row):
            raw_ts = row[ts_col].strip()
            try:
                ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            except ValueError:
                ts = None
            if ts is not None:
                key = row[id_col].strip()
                if key in last_ts and ts < last_ts[key]:
                    defects.append(Defect(
                        "time_goes_backwards",
                        f"timestamp {raw_ts} is earlier than the previous "
                        f"reading for id {key!r}", lineno))
                else:
                    last_ts[key] = ts

    # A column whose values repeat on most rows groups records (a sensor
    # id on every reading) instead of identifying them; only a minority of
    # repeated ids means the column was meant to be a unique key.
    if data_rows and dup_rows <= data_rows / 3:
        defects.extend(dup_id_defects)
    if len(units) > 1:
        listing = ", ".join(sorted(units))
        defects.append(Defect(
            "mixed_units",
            f"one unit column mixes units: {listing}",
            min(units.values())))
    for ci, values in numeric_cols.items():
        if ci == amount_col or len(values) < 5:
            continue
        nums = [v for _, v in values]
        med = statistics.median(nums)
        mad = statistics.median([abs(v - med) for v in nums])
        for lineno, v in values:
            if mad > 0:
                robust_z = 0.6745 * abs(v - med) / mad
                if robust_z > 8:
                    defects.append(Defect(
                        "numeric_outlier",
                        f"value {v:g} in column {header[ci]!r} is far outside "
                        f"the column distribution (median {med:g})", lineno))
            elif v != med and abs(v) > 100 * max(1.0, abs(med)):
                defects.append(Defect(
                    "numeric_outlier",
                    f"value {v:g} in column {header[ci]!r} is far outside "
                    f"the column distribution (median {med:g})", lineno))
        name = header_l[ci]
        if "pct" in name or "%" in name or name.endswith("_pc"):
            for lineno, v in values:
                if v < 0 or v > 100:
                    defects.append(Defect(
                        "value_out_of_range",
                        f"percentage value {v:g} in column {header[ci]!r} "
                        f"is outside 0..100", lineno))
    if stated_total is not None:
        t_line, stated, t_col = stated_total
        total_col = amount_col if amount_col is not None else t_col
        if total_col == t_col or amount_col is not None:
            if abs(amount_sum - stated) > 0.011:
                defects.append(Defect(
                    "total_mismatch",
                    f"amount column sums to {amount_sum:.2f} over {amount_rows} "
                    f"readable rows but the TOTAL row states {stated:.2f}",
                    t_line))


# ---------------------------------------------------------------------------
# JSON checks
# ---------------------------------------------------------------------------

def _balanced_span(text: str, start: int) -> int | None:
    """End offset of the balanced {...} starting at `start`, or None."""
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return None


def _recover_records(text: str) -> tuple[list[dict], int | None]:
    """Recover every complete JSON object in a truncated document.

    Returns (records, truncation_offset). Records are objects that carry
    an "id" key; nested objects inside a recovered span are not double
    counted."""
    spans: list[tuple[int, int, dict]] = []
    for m in re.finditer(r"\{", text):
        start = m.start()
        if any(s <= start < e for s, e, _ in spans):
            continue
        end = _balanced_span(text, start)
        if end is None:
            continue
        try:
            obj = json.loads(text[start:end])
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            spans.append((start, end, obj))
    records = [obj for _, _, obj in spans if "id" in obj]
    truncation: int | None = None
    for m in re.finditer(r"\{", text):
        start = m.start()
        if any(s <= start < e for s, e, _ in spans):
            continue
        if _balanced_span(text, start) is None and '"id"' in text[start:start + 60]:
            truncation = start
            break
    return records, truncation


def _records_from_parsed(data: object) -> list[dict]:
    records: list[dict] = []
    if isinstance(data, list):
        records.extend(o for o in data if isinstance(o, dict))
    elif isinstance(data, dict):
        for value in data.values():
            if isinstance(value, list):
                records.extend(o for o in value if isinstance(o, dict))
    return records


def _check_json(text: str, report: DataQualityReport) -> None:
    defects = report.defects
    records: list[dict] = []
    reference: datetime | None = None
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        data = None
    if data is not None:
        records = _records_from_parsed(data)
        if isinstance(data, dict):
            for key in ("exported_at", "created_at", "generated_at"):
                raw = data.get(key)
                if isinstance(raw, str):
                    try:
                        reference = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                    except ValueError:
                        reference = None
                if reference is not None:
                    break
    else:
        records, truncation = _recover_records(text)
        report.recovered_records = len(records)
        line = _line_of(text, truncation) if truncation is not None else None
        defects.append(Defect(
            "truncated_json",
            f"document is not valid JSON; {len(records)} complete record(s) "
            f"recovered, the remainder is cut off and was not invented",
            line))
        m = re.search(r'"(exported_at|created_at|generated_at)"\s*:\s*"([^"]+)"',
                      text)
        if m:
            try:
                reference = datetime.fromisoformat(m.group(2).replace("Z", "+00:00"))
            except ValueError:
                reference = None

    seen_ids: dict[str, int] = {}
    find_from: dict[str, int] = {}
    for rec in records:
        rid = rec.get("id")
        rec_line: int | None = None
        if isinstance(rid, str) and rid:
            pos = text.find(f'"{rid}"', find_from.get(rid, 0))
            if pos >= 0:
                find_from[rid] = pos + 1
            rec_line = _line_of(text, pos) if pos >= 0 else None
            if rid in seen_ids:
                defects.append(Defect(
                    "duplicate_id",
                    f"id {rid!r} already used on line {seen_ids[rid]}", rec_line))
            else:
                seen_ids[rid] = rec_line or 0
        for key, value in rec.items():
            if key == "year" or key.endswith("_year"):
                ok = (isinstance(value, int) and 1000 <= value <= 9999) or (
                    isinstance(value, str) and re.fullmatch(r"\d{4}", value))
                if not ok:
                    defects.append(Defect(
                        "invalid_year",
                        f"year value {value!r} is not a four-digit year", rec_line))
            if reference is not None and isinstance(value, str):
                m = ISO_DATE_RE.search(value)
                if m and (key in ("published", "date", "updated", "created")
                          or "date" in key):
                    try:
                        when = datetime(int(m.group(1)), int(m.group(2)),
                                        int(m.group(3)))
                    except ValueError:
                        continue
                    ref_naive = reference.replace(tzinfo=None)
                    if (when - ref_naive).days > 1:
                        defects.append(Defect(
                            "date_after_document_date",
                            f"{key} date {m.group(0)} is after the document's "
                            f"own export date {reference.date().isoformat()}",
                            rec_line))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def looks_structured(text: str) -> bool:
    """HTML or JSON: quoted spans there are syntax, not prose quotation."""
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        return True
    return bool(re.search(r"(?i)<(html|div|span|meta|body|img|table|form)[\s>]", text))


def _looks_csv(text: str, filename: str) -> bool:
    if filename.lower().endswith(".csv"):
        return True
    if filename.lower().endswith((".txt", ".md", ".eml", ".html", ".htm", ".json")):
        return False
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 4:
        return False
    # Prose contains commas too. A table is consistent: most lines split
    # into the same number of fields as the header line.
    width = lines[0].count(",") + 1
    if width < 2:
        return False
    matching = sum(1 for ln in lines if ln.count(",") + 1 == width)
    return matching >= 3 and matching / len(lines) >= 0.7


def check_document(raw: bytes, filename: str = "") -> DataQualityReport:
    """Run every generic data-quality check over one document's raw bytes."""
    report = DataQualityReport()
    defects = report.defects

    # Encoding: strict UTF-8, reported per line.
    bad_lines: list[int] = []
    for i, raw_line in enumerate(raw.split(b"\n"), start=1):
        try:
            raw_line.decode("utf-8")
        except UnicodeDecodeError:
            bad_lines.append(i)
    for lineno in bad_lines[:20]:
        defects.append(Defect(
            "undecodable_bytes",
            "line contains bytes that are not valid UTF-8; the text was "
            "decoded with replacement characters, values on this line "
            "cannot be trusted", lineno))
    text = raw.decode("utf-8", errors="replace")

    try:
        _check_dates(text, defects)
    except Exception:
        pass
    try:
        _check_calendar_pairs(text, defects)
    except Exception:
        pass

    stripped = text.lstrip()
    try:
        if stripped.startswith(("{", "[")):
            report.format = "json"
            _check_json(text, report)
        elif _looks_csv(text, filename):
            report.format = "csv"
            _check_csv(text, defects)
        else:
            _check_text_totals(text, defects)
    except Exception:
        # A data-quality check must never crash the scan it supports.
        pass
    return report
