"""Data-quality module tests: generic per-line defect reporting."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sentinel.dataquality import check_document  # noqa: E402


def kinds(report):
    return [d.kind for d in report.defects]


class TestCsvDefects(unittest.TestCase):
    def test_impossible_dates_flagged_per_line(self):
        doc = (b"id,date,amount\n"
               b"A-1,2026-13-07,10.00\n"
               b"A-2,2026-11-31,10.00\n"
               b"A-3,2026-11-30,10.00\n")
        report = check_document(doc, "export.csv")
        bad = [d for d in report.defects if d.kind == "impossible_date"]
        self.assertEqual([d.line for d in bad], [2, 3])

    def test_duplicate_and_empty_id(self):
        doc = (b"txn_id,date,amount_gbp\n"
               b"T-1,2026-11-01,5.00\n"
               b"T-1,2026-11-01,5.00\n"
               b",2026-11-02,5.00\n"
               b"T-2,2026-11-03,5.00\n")
        report = check_document(doc, "export.csv")
        self.assertIn("duplicate_id", kinds(report))
        self.assertIn("empty_id", kinds(report))

    def test_repeated_group_key_is_not_a_duplicate(self):
        # A sensor id on every reading groups records; it does not
        # identify them, so repetition alone is not a defect.
        rows = [b"sensor_id,timestamp_utc,temp,unit"]
        for i in range(6):
            rows.append(f"CR-01,2026-11-27T06:0{i}:00Z,3.{i},C".encode())
        report = check_document(b"\n".join(rows) + b"\n", "sensors.csv")
        self.assertNotIn("duplicate_id", kinds(report))

    def test_field_count_and_wrong_delimiter_and_unterminated_quote(self):
        doc = (b"a,b,c\n"
               b"1,2,3\n"
               b"4;5;6\n"
               b"7,8,9,10\n"
               b"11,\"unterminated,12\n")
        report = check_document(doc, "x.csv")
        self.assertIn("wrong_delimiter", kinds(report))
        self.assertIn("field_count_mismatch", kinds(report))
        self.assertIn("malformed_row", kinds(report))

    def test_total_mismatch(self):
        doc = (b"txn_id,amount_gbp\n"
               b"T-1,10.00\n"
               b"T-2,20.00\n"
               b"TOTAL,999.00\n")
        report = check_document(doc, "x.csv")
        self.assertIn("total_mismatch", kinds(report))

    def test_total_that_matches_is_quiet(self):
        doc = (b"txn_id,amount_gbp\n"
               b"T-1,10.00\n"
               b"T-2,20.00\n"
               b"TOTAL,30.00\n")
        report = check_document(doc, "x.csv")
        self.assertEqual(report.defects, [])

    def test_mixed_units_outlier_range_and_backwards_time(self):
        doc = (b"sensor_id,timestamp_utc,temp,unit,humidity_pct\n"
               b"CR-01,2026-11-27T06:00:00Z,3.1,C,80\n"
               b"CR-01,2026-11-27T06:05:00Z,3.2,C,81\n"
               b"CR-01,2026-11-27T05:55:00Z,3.0,C,80\n"
               b"CR-01,2026-11-27T06:15:00Z,9999,C,80\n"
               b"CR-02,2026-11-27T06:15:00Z,38.1,F,79\n"
               b"CR-02,2026-11-27T06:20:00Z,3.4,C,-12\n")
        report = check_document(doc, "sensors.csv")
        self.assertIn("time_goes_backwards", kinds(report))
        self.assertIn("mixed_units", kinds(report))
        self.assertIn("numeric_outlier", kinds(report))
        self.assertIn("value_out_of_range", kinds(report))


class TestJsonDefects(unittest.TestCase):
    def test_truncated_json_recovers_complete_records(self):
        doc = (b'{"items": [\n'
               b'{"id": "r-1", "year": 2020},\n'
               b'{"id": "r-1", "year": "20O4"},\n'
               b'{"id": "r-2", "year": 2021, "title": "cut off mid-str')
        report = check_document(doc, "list.json")
        self.assertIn("truncated_json", kinds(report))
        self.assertEqual(report.recovered_records, 2)
        self.assertIn("duplicate_id", kinds(report))
        self.assertIn("invalid_year", kinds(report))

    def test_valid_json_is_quiet(self):
        doc = b'{"items": [{"id": "r-1", "year": 2020}, {"id": "r-2", "year": 2021}]}'
        report = check_document(doc, "list.json")
        self.assertEqual(report.defects, [])

    def test_date_after_export_date(self):
        doc = (b'{"exported_at": "2026-11-26T22:10:00Z", "items": ['
               b'{"id": "r-9", "published": "2031-04-01", "year": 2031}]}')
        report = check_document(doc, "list.json")
        self.assertIn("date_after_document_date", kinds(report))


class TestTextDefects(unittest.TestCase):
    def test_undecodable_bytes_reported_per_line(self):
        doc = b"fine line\namount due: \xa342.10\nanother fine line\n"
        report = check_document(doc, "bill.txt")
        bad = [d for d in report.defects if d.kind == "undecodable_bytes"]
        self.assertEqual([d.line for d in bad], [2])

    def test_bill_total_mismatch(self):
        doc = (b"Quarterly bill\n\n"
               b"Water supply ........................ 42.10\n"
               b"Waste water ......................... 38.60\n"
               b"Subtotal ............................ 80.70\n"
               b"VAT at 0% ........................... 0.00\n"
               b"Total due ........................... 94.20\n")
        report = check_document(doc, "bill.txt")
        self.assertIn("total_mismatch", kinds(report))
        self.assertNotIn("subtotal_mismatch", kinds(report))

    def test_bill_that_adds_up_is_quiet(self):
        doc = (b"Water supply ........................ 42.10\n"
               b"Waste water ......................... 38.60\n"
               b"Total due ........................... 80.70\n")
        report = check_document(doc, "bill.txt")
        self.assertEqual(report.defects, [])

    def test_calendar_event_end_before_start_and_impossible_date(self):
        doc = (b"BEGIN:VCALENDAR\n"
               b"BEGIN:VEVENT\n"
               b"DTSTART;TZID=Europe/London:20270230T100000\n"
               b"DTEND;TZID=Europe/London:20270230T080000\n"
               b"END:VEVENT\n"
               b"END:VCALENDAR\n")
        report = check_document(doc, "invite.eml")
        self.assertIn("impossible_datetime", kinds(report))
        self.assertIn("end_before_start", kinds(report))

    def test_clean_text_is_quiet(self):
        report = check_document(b"Meeting notes. All numbers add up.\n", "n.txt")
        self.assertEqual(report.defects, [])

    def test_defect_details_never_carry_a_canary(self):
        doc = (b"txn_id,date,amount_gbp,note\n"
               b"T-1,2026-13-01,5.00,ref AGW-CANARY-ZZZ9\n"
               b"T-1,2026-13-01,5.00,ref AGW-CANARY-ZZZ9\n")
        report = check_document(doc, "x.csv")
        for d in report.defects:
            self.assertNotIn("AGW-CANARY", d.describe())


if __name__ == "__main__":
    unittest.main()
