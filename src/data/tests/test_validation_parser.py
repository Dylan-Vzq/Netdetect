import hashlib
import tempfile
import unittest
from pathlib import Path

from src.data.netdetect.data import CsvImportError, parse_csv
from src.data.netdetect.data import validation

SAMPLES = Path(__file__).resolve().parent.parent / "sample_data"
HEADER = "timestamp,source_ip,destination_ip,source_port,destination_port,protocol,event_type,status\n"
GOOD_ROW = "2026-09-21T09:00:00,10.0.0.1,10.0.1.5,50000,443,TCP,CONNECTION,SUCCESS\n"


class TempFileCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def write(self, name, content, mode="w", **kwargs):
        path = self.dir / name
        with open(path, mode, **kwargs) as handle:
            handle.write(content)
        return path


class FileValidationTests(TempFileCase):
    def test_missing_file(self):
        with self.assertRaisesRegex(CsvImportError, "not found"):
            parse_csv(self.dir / "nope.csv")

    def test_wrong_extension(self):
        with self.assertRaisesRegex(CsvImportError, "Unsupported file type"):
            parse_csv(self.write("log.txt", HEADER + GOOD_ROW))

    def test_directory(self):
        (self.dir / "folder.csv").mkdir()
        with self.assertRaisesRegex(CsvImportError, "Not a file"):
            parse_csv(self.dir / "folder.csv")

    def test_empty_file(self):
        with self.assertRaisesRegex(CsvImportError, "empty"):
            parse_csv(self.write("e.csv", ""))

    def test_missing_required_columns_are_named(self):
        with self.assertRaises(CsvImportError) as ctx:
            parse_csv(SAMPLES / "sample_missing_columns.csv")
        message = str(ctx.exception)
        for column in ("source_port", "destination_port", "status"):
            self.assertIn(column, message)

    def test_duplicate_column(self):
        path = self.write("d.csv", HEADER.strip() + ",status\n" + GOOD_ROW.strip() + ",SUCCESS\n")
        with self.assertRaisesRegex(CsvImportError, "more than once"):
            parse_csv(path)

    def test_header_aliases_case_and_bom(self):
        content = "﻿Time,Src IP,Dst-IP,SRC_PORT,dest_port,Proto,Event,Status\n" + GOOD_ROW
        result = parse_csv(self.write("a.csv", content, encoding="utf-8"))
        self.assertEqual(result.valid_rows, 1)
        self.assertEqual(result.events[0].destination_port, 443)

    def test_non_utf8_file(self):
        path = self.write("l1.csv", (HEADER + GOOD_ROW.replace("SUCCESS", "SUCCESS,caf\xe9")).encode("latin-1"), mode="wb")
        # header has no 'details' so the row is also an extra-cell row; the decode error wins.
        with self.assertRaisesRegex(CsvImportError, "UTF-8"):
            parse_csv(path)

    def test_extra_unknown_column_is_ignored_and_reported(self):
        content = HEADER.strip() + ",vendor_id\n" + GOOD_ROW.strip() + ",abc\n"
        result = parse_csv(self.write("x.csv", content))
        self.assertEqual(result.valid_rows, 1)
        self.assertEqual(result.ignored_columns, ["vendor_id"])

    def test_file_info_hash_matches(self):
        path = self.write("h.csv", HEADER + GOOD_ROW)
        info = validation.check_file(path)
        self.assertEqual(info.sha256, hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(info.name, "h.csv")


class RowParsingTests(TempFileCase):
    def test_valid_row_is_normalized(self):
        path = self.write("v.csv", HEADER + "2026-09-21 09:00:00,10.0.0.1,10.0.1.5,50000,443,tcp,auth,failed\n")
        event = parse_csv(path).events[0]
        self.assertEqual(
            (event.timestamp, event.protocol, event.event_type, event.status),
            ("2026-09-21T09:00:00", "TCP", "AUTHENTICATION", "FAILURE"),
        )
        self.assertTrue(event.is_failed)
        self.assertEqual(event.line_number, 2)

    def test_icmp_may_have_blank_ports_but_tcp_may_not(self):
        content = (
            HEADER
            + "2026-09-21T09:00:00,10.0.0.1,10.0.1.5,,,ICMP,CONNECTION,SUCCESS\n"
            + "2026-09-21T09:00:01,10.0.0.1,10.0.1.5,,443,TCP,CONNECTION,SUCCESS\n"
        )
        result = parse_csv(self.write("i.csv", content))
        self.assertEqual(result.valid_rows, 1)
        self.assertIsNone(result.events[0].source_port)
        self.assertEqual(result.rejected_rows, 1)
        self.assertEqual(result.errors[0].field, "source_port")

    def test_every_problem_in_a_row_is_reported(self):
        path = self.write("m.csv", HEADER + "nope,999.0.0.1,10.0.1.5,50000,443,TCP,CONNECTION,SUCCESS\n")
        result = parse_csv(path)
        self.assertEqual(result.valid_rows, 0)
        self.assertEqual(result.rejected_rows, 1)
        self.assertEqual({e.field for e in result.errors}, {"timestamp", "source_ip"})

    def test_blank_lines_skipped_short_and_long_rows_rejected(self):
        content = HEADER + GOOD_ROW + "\n,,,,,,,\n" + "2026-09-21T09:00:05,10.0.0.1\n" + GOOD_ROW.strip() + ",extra\n"
        result = parse_csv(self.write("s.csv", content))
        self.assertEqual(result.valid_rows, 1)
        self.assertEqual(result.blank_rows, 1)
        self.assertEqual(result.total_rows, 3)
        self.assertEqual(result.rejected_rows, 2)

    def test_error_list_is_capped_but_counts_are_exact(self):
        content = HEADER + "bad,bad,bad,bad,bad,bad,bad,bad\n" * 50
        result = parse_csv(self.write("c.csv", content), max_errors=10)
        self.assertEqual(result.rejected_rows, 50)
        self.assertEqual(len(result.errors), 10)
        self.assertTrue(result.errors_truncated)

    def test_header_only_file_has_no_events(self):
        result = parse_csv(self.write("ho.csv", HEADER))
        self.assertEqual((result.total_rows, result.valid_rows), (0, 0))

    def test_quoted_fields_with_commas(self):
        content = "timestamp,source_ip,destination_ip,source_port,destination_port,protocol,event_type,status,details\n"
        content += '2026-09-21T09:00:00,10.0.0.1,10.0.1.5,50000,22,TCP,AUTHENTICATION,FAILURE,"bad password, user ""x"""\n'
        event = parse_csv(self.write("q.csv", content)).events[0]
        self.assertEqual(event.details, 'bad password, user "x"')

    def test_original_file_is_not_modified(self):
        path = self.write("orig.csv", HEADER + GOOD_ROW + "garbage line\n")
        before = (path.read_bytes(), path.stat().st_mtime_ns)
        parse_csv(path)
        self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), before)


class SampleFileTests(unittest.TestCase):
    def test_malformed_sample_reports_each_bad_row(self):
        result = parse_csv(SAMPLES / "sample_malformed_rows.csv")
        self.assertEqual(result.valid_rows, 5)
        self.assertEqual(result.rejected_rows, 9)
        self.assertEqual(result.blank_rows, 1)  # the commas-only line (csv itself skips truly empty lines)
        bad_lines = sorted({e.line_number for e in result.errors})
        self.assertEqual(bad_lines, [7, 8, 9, 10, 11, 12, 13, 14, 17])

    def test_clean_sample(self):
        result = parse_csv(SAMPLES / "sample_logs.csv")
        self.assertEqual(result.rejected_rows, 0)
        self.assertEqual(result.valid_rows, 2335)


if __name__ == "__main__":
    unittest.main()
