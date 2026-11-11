import hashlib
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path

from src.data.netdetect.data import Database, DatabaseError, EventFilter, parse_csv
from src.data.netdetect.data.parser import LogEvent, ParseResult
from src.data.netdetect.data.validation import FileInfo

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "sample_data"


def make_result(events, name="fake.csv"):
    info = FileInfo(f"/tmp/{name}", name, 10, "0" * 64)
    return ParseResult(file_info=info, events=events, total_rows=len(events))


def ev(ts, src="10.0.0.1", dst="10.0.1.5", etype="CONNECTION", status="SUCCESS", user=None, details=None, dport=443):
    return LogEvent(ts, src, dst, 50000, dport, "TCP", etype, status, user, details)


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.db = Database(":memory:")
        self.addCleanup(self.db.close)
        self.events = [
            ev("2026-09-21T09:00:00", "10.0.0.1", etype="AUTHENTICATION", status="FAILURE", user="alice", details="bad password"),
            ev("2026-09-21T09:05:00", "10.0.0.15", status="DENIED"),
            ev("2026-09-21T10:00:00", "10.0.0.1", status="SUCCESS"),
            ev("2026-09-21T11:00:00", "192.168.1.9", etype="DNS", dst="8.8.8.8", dport=53),
        ]
        self.import_id = self.db.save_import(make_result(self.events))

    def test_schema_has_all_designed_tables(self):
        tables = {r[0] for r in self.db._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"imports", "events", "analyses", "detection_results"} <= tables)

    def test_import_record(self):
        record = self.db.get_import(self.import_id)
        self.assertEqual((record.file_name, record.valid_rows, record.rejected_rows), ("fake.csv", 4, 0))
        self.assertEqual([r.id for r in self.db.list_imports()], [self.import_id])
        self.assertIsNone(self.db.get_import(999))

    def test_round_trip_keeps_every_field(self):
        stored = self.db.get_events(self.import_id)[0]
        original = self.events[0]
        for name in ("timestamp", "source_ip", "destination_ip", "source_port", "destination_port",
                     "protocol", "event_type", "status", "username", "details"):
            self.assertEqual(getattr(stored, name), getattr(original, name), name)
        self.assertEqual(stored.import_id, self.import_id)
        self.assertIsNotNone(stored.id)

    def test_default_order_is_by_time_and_can_be_changed_and_paged(self):
        times = [e.timestamp for e in self.db.get_events(self.import_id)]
        self.assertEqual(times, sorted(times))
        desc = self.db.get_events(self.import_id, descending=True)
        self.assertEqual(desc[0].timestamp, "2026-09-21T11:00:00")
        page = self.db.get_events(self.import_id, limit=2, offset=1)
        self.assertEqual([e.timestamp for e in page], times[1:3])
        self.assertEqual(len(self.db.get_events(self.import_id, offset=3)), 1)

    def test_sort_column_is_whitelisted(self):
        with self.assertRaises(ValueError):
            self.db.get_events(self.import_id, order_by="timestamp; DROP TABLE events")

    def test_filter_source_ip_exact_vs_prefix(self):
        count = lambda ip: self.db.count_events(self.import_id, EventFilter(source_ip=ip))
        self.assertEqual(count("10.0.0.1"), 2)       # exact: does NOT match 10.0.0.15
        self.assertEqual(count("10.0.0."), 3)        # prefix
        self.assertEqual(count("192.168."), 1)
        self.assertEqual(count("172."), 0)

    def test_filter_event_type_status_case_insensitive(self):
        f = EventFilter(event_type="authentication", status="failure")
        self.assertEqual(self.db.count_events(self.import_id, f), 1)

    def test_filter_time_range_is_inclusive_and_accepts_datetime(self):
        f = EventFilter(start_time="2026-09-21T09:05:00", end_time=datetime(2026, 9, 21, 10, 0, 0))
        self.assertEqual([e.timestamp for e in self.db.get_events(self.import_id, f)],
                         ["2026-09-21T09:05:00", "2026-09-21T10:00:00"])

    def test_text_search_and_wildcards_are_literal(self):
        self.assertEqual(self.db.count_events(self.import_id, EventFilter(text="BAD pass")), 1)
        self.assertEqual(self.db.count_events(self.import_id, EventFilter(text="alice")), 1)
        self.assertEqual(self.db.count_events(self.import_id, EventFilter(text="%")), 0)
        self.assertEqual(self.db.count_events(self.import_id, EventFilter(text="_")), 0)

    def test_filters_combine_with_and(self):
        f = EventFilter(source_ip="10.0.0.1", status="SUCCESS")
        self.assertEqual(self.db.count_events(self.import_id, f), 1)

    def test_sql_injection_attempt_is_just_text(self):
        f = EventFilter(source_ip="x' OR '1'='1", text="'; DROP TABLE events; --")
        self.assertEqual(self.db.count_events(self.import_id, f), 0)
        self.assertEqual(self.db.count_events(self.import_id), 4)

    def test_bad_filter_time_raises_field_error(self):
        with self.assertRaises(ValueError):
            self.db.count_events(self.import_id, EventFilter(start_time="soon"))

    def test_distinct_values_and_time_range(self):
        self.assertEqual(self.db.get_distinct_values(self.import_id, "event_type"),
                         ["AUTHENTICATION", "CONNECTION", "DNS"])
        self.assertEqual(self.db.get_distinct_values(self.import_id, "username"), ["alice"])
        self.assertEqual(self.db.get_time_range(self.import_id), ("2026-09-21T09:00:00", "2026-09-21T11:00:00"))
        with self.assertRaises(ValueError):
            self.db.get_distinct_values(self.import_id, "id; --")

    def test_iter_events_streams_in_time_order(self):
        streamed = list(self.db.iter_events(self.import_id, EventFilter(source_ip="10.0.0.1")))
        self.assertEqual([e.timestamp for e in streamed], ["2026-09-21T09:00:00", "2026-09-21T10:00:00"])

    def test_imports_are_isolated_from_each_other(self):
        second = self.db.save_import(make_result([ev("2026-09-22T00:00:00")], "second.csv"))
        self.assertEqual(self.db.count_events(second), 1)
        self.assertEqual(self.db.count_events(self.import_id), 4)
        self.assertEqual([r.file_name for r in self.db.list_imports()], ["second.csv", "fake.csv"])

    def test_delete_import_removes_events(self):
        self.assertTrue(self.db.delete_import(self.import_id))
        self.assertEqual(self.db.count_events(self.import_id), 0)
        self.assertEqual(self.db.list_imports(), [])
        self.assertFalse(self.db.delete_import(self.import_id))

    def test_save_is_atomic(self):
        bad = ev("2026-09-21T09:00:00")
        bad.status = None  # violates NOT NULL on the 2nd+ row, after the import row is inserted
        with self.assertRaises(DatabaseError):
            self.db.save_import(make_result([ev("2026-09-21T09:00:00"), bad], "broken.csv"))
        self.assertEqual([r.file_name for r in self.db.list_imports()], ["fake.csv"])

    def test_nothing_to_store(self):
        with self.assertRaises(DatabaseError):
            self.db.save_import(make_result([]))


class PersistenceTests(unittest.TestCase):
    """NFR-03: stored data survives closing and reopening the application."""

    def test_data_survives_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "dir" / "netdetect.db"   # folders are created as needed
            with Database(path) as db:
                import_id = db.save_import(parse_csv(SAMPLES / "sample_logs.csv"))
            with Database(path) as db:
                self.assertEqual(db.count_events(import_id), 2335)
                self.assertEqual(db.list_imports()[0].file_name, "sample_logs.csv")

    def test_newer_schema_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "future.db"
            conn = sqlite3.connect(path)
            conn.execute("PRAGMA user_version = 99")
            conn.commit()
            conn.close()
            with self.assertRaises(DatabaseError):
                Database(path)

    def test_unusable_path_gives_database_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "file"
            blocker.write_text("x")
            with self.assertRaises(DatabaseError):
                Database(blocker / "sub" / "db.sqlite")


class PipelineTests(unittest.TestCase):
    """Import -> parse -> database, end to end."""

    def test_sample_file_end_to_end(self):
        with Database(":memory:") as db:
            result = parse_csv(SAMPLES / "sample_logs.csv")
            import_id = db.save_import(result)
            record = db.get_import(import_id)
            self.assertEqual(record.file_sha256, result.file_info.sha256)
            self.assertEqual(db.count_events(import_id), result.valid_rows)
            # the deliberate suspicious blocks are visible through retrieval
            self.assertEqual(db.count_events(import_id, EventFilter(source_ip="203.0.113.50", status="FAILURE")), 40)
            self.assertEqual(db.count_events(import_id, EventFilter(source_ip="198.51.100.23")), 150)

    def test_rejected_rows_are_counted_not_stored(self):
        with Database(":memory:") as db:
            result = parse_csv(SAMPLES / "sample_malformed_rows.csv")
            import_id = db.save_import(result)
            record = db.get_import(import_id)
            self.assertEqual((record.valid_rows, record.rejected_rows), (5, 9))
            self.assertEqual(db.count_events(import_id), 5)

    def test_50k_events_meet_nfr02_and_original_is_untouched(self):
        """NFR-02: parse + store ~50,000 events well inside 10 seconds. NFR-05: input unchanged."""
        import subprocess, sys
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "big.csv"
            # build the file with the generator's functions
            sys.path.insert(0, str(ROOT / "tools"))
            import random, csv
            import generate_sample_logs as gen
            rows = gen.normal_rows(random.Random(1), 50000, 12 * 3600)
            with open(big, "w", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(gen.HEADER)
                writer.writerows(rows)
            before = hashlib.sha256(big.read_bytes()).hexdigest()

            start = time.perf_counter()
            with Database(Path(tmp) / "perf.db") as db:
                result = parse_csv(big)
                import_id = db.save_import(result)
                events = db.get_events(import_id, EventFilter(status="FAILURE"), limit=100)
            elapsed = time.perf_counter() - start

            self.assertEqual(result.valid_rows, 50000)
            self.assertTrue(events)
            self.assertLess(elapsed, 10, f"took {elapsed:.1f}s")
            print(f"\n  [perf] parse + store 50,000 events: {elapsed:.2f}s")
            self.assertEqual(hashlib.sha256(big.read_bytes()).hexdigest(), before)


if __name__ == "__main__":
    unittest.main()
