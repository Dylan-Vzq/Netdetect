import csv
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from src.data.netdetect.data import Database, import_log_file, run_analysis

from src.detection.failed_connections import detect_failed_connections
from src.detection.authentication_burst import detect_authentication_bursts
from src.detection.port_activity import detect_port_activity
from src.detection.high_frequency import detect_high_frequency


RULES = [
    detect_failed_connections,
    detect_authentication_bursts,
    detect_port_activity,
    detect_high_frequency,
]


class TestDetectionIntegration(unittest.TestCase):
    """End-to-end integration of detection rules and SQLite."""

    def test_csv_import_analysis_and_persistence(self):

        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)

            csv_path = folder / "integration_sample.csv"
            db_path = folder / "netdetect_test.db"

            start = datetime(2026, 10, 17, 10, 0, 0)
            rows = []

            def add_events(
                source_ip,
                count,
                event_type,
                status,
                ports,
                interval_seconds=1,
            ):
                """Generate valid sample log events."""

                for i in range(count):
                    rows.append({
                        "timestamp": (
                            start + timedelta(
                                seconds=i * interval_seconds
                            )
                        ).isoformat(),
                        "source_ip": source_ip,
                        "destination_ip": "10.0.0.5",
                        "source_port": 40000 + i,
                        "destination_port": ports[i % len(ports)],
                        "protocol": "TCP",
                        "event_type": event_type,
                        "status": status,
                    })

            # FR-05: Five failed connections from one IP
            add_events(
                source_ip="192.0.2.10",
                count=5,
                event_type="CONNECTION",
                status="FAILURE",
                ports=[443],
            )

            # FR-06: Six failed authentication attempts
            add_events(
                source_ip="192.0.2.20",
                count=6,
                event_type="AUTHENTICATION",
                status="FAILURE",
                ports=[22],
            )

            # FR-07: Six different destination ports
            add_events(
                source_ip="192.0.2.30",
                count=6,
                event_type="CONNECTION",
                status="SUCCESS",
                ports=[21, 22, 25, 80, 443, 8080],
            )

            # FR-08: Twenty events in fewer than 60 seconds
            add_events(
                source_ip="192.0.2.40",
                count=20,
                event_type="CONNECTION",
                status="SUCCESS",
                ports=[443],
            )

            # Write a valid CSV file
            fieldnames = [
                "timestamp",
                "source_ip",
                "destination_ip",
                "source_port",
                "destination_port",
                "protocol",
                "event_type",
                "status",
            ]

            with csv_path.open(
                "w",
                newline="",
                encoding="utf-8",
            ) as file:
                writer = csv.DictWriter(
                    file,
                    fieldnames=fieldnames,
                )
                writer.writeheader()
                writer.writerows(rows)

            # STEP 1: Import CSV events into SQLite
            with Database(str(db_path)) as db:

                outcome = import_log_file(db, csv_path)

                self.assertEqual(
                    outcome.parse_result.valid_rows,
                    37,
                )

                self.assertEqual(
                    db.count_events(outcome.import_id),
                    37,
                )

                # STEP 2: Execute all four real detectors
                analysis_id = run_analysis(
                    db,
                    outcome.import_id,
                    RULES,
                    notes="Milestone 2 detection integration test",
                )

                self.assertIsNotNone(analysis_id)

            # STEP 3: Close and reopen SQLite to verify findings survive between database sessions
            with Database(str(db_path)) as db:

                findings = db.get_detection_results(
                    analysis_id
                )

                self.assertEqual(len(findings), 4)

                results_by_rule = {
                    finding.rule_name: finding
                    for finding in findings
                }

                expected = {
                    "repeated_failed_connections": (
                        "192.0.2.10", 5, "LOW"
                    ),
                    "authentication_failure_burst": (
                        "192.0.2.20", 6, "LOW"
                    ),
                    "unusual_port_activity": (
                        "192.0.2.30", 6, "LOW"
                    ),
                    "high_event_frequency": (
                        "192.0.2.40", 20, "LOW"
                    ),
                }

                # Check the expected source, count, and severity of each detection
                for rule_name, (
                    source_ip,
                    event_count,
                    severity,
                ) in expected.items():

                    self.assertIn(
                        rule_name,
                        results_by_rule,
                    )

                    finding = results_by_rule[rule_name]

                    self.assertEqual(
                        finding.source_ip,
                        source_ip,
                    )
                    self.assertEqual(
                        finding.event_count,
                        event_count,
                    )
                    self.assertEqual(
                        finding.severity,
                        severity,
                    )

                # STEP 4: Verify stored analysis history
                saved_analysis = db.get_analysis(analysis_id)

                self.assertEqual(
                    saved_analysis.result_count,
                    4,
                )

                self.assertEqual(
                    saved_analysis.notes,
                    "Milestone 2 detection integration test",
                )

                # The imported events must still exist
                self.assertEqual(
                    db.count_events(outcome.import_id),
                    37,
                )


if __name__ == "__main__":
    unittest.main()
