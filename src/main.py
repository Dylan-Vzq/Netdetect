import argparse
from datetime import datetime
from pathlib import Path
from sqlite3 import Error as SQLiteError

from src.data.netdetect.data import (
    AnalysisError, CsvImportError, Database, DatabaseError, DuplicateImportError,
    import_log_file, run_analysis,
)
from src.detection.authentication_burst import detect_authentication_bursts
from src.detection.failed_connections import detect_failed_connections
from src.detection.high_frequency import detect_high_frequency
from src.detection.port_activity import detect_port_activity
from src.gui.models import Detection, Event


def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyze a CSV and open NetDetect.")
    sample = Path(__file__).resolve().parent / "data/sample_data/sample_logs.csv"
    parser.add_argument("csv", nargs="?", type=Path, default=sample, help="CSV to analyze (defaults to the bundled sample)")
    args = parser.parse_args(argv)

    try:
        with Database() as db:
            try:
                import_id = import_log_file(db, args.csv).import_id
            except DuplicateImportError as error:
                import_id = error.existing[0].id

            analysis_id = run_analysis(db, import_id, (
                detect_failed_connections, detect_authentication_bursts,
                detect_port_activity, detect_high_frequency,
            ))
            events = [Event(
                id=str(row.id), timestamp=datetime.fromisoformat(row.timestamp),
                source_ip=row.source_ip, destination_ip=row.destination_ip,
                port=row.destination_port, protocol=row.protocol,
                event_type=row.event_type, status=row.status,
            ) for row in db.get_events(import_id)]
            detections = [Detection(
                id=str(row.id), timestamp=datetime.fromisoformat(row.window_end),
                rule=row.rule_name.replace("_", " ").capitalize(), source_ip=row.source_ip,
                severity=row.severity.title(), event_count=row.event_count,
                description=row.description or "No additional details.",
                event_ids=tuple(str(event.id) for event in db.get_events_for_result(row, import_id)),
            ) for row in db.get_detection_results(analysis_id)]
    except (CsvImportError, DatabaseError, AnalysisError, SQLiteError) as error:
        parser.exit(1, f"NetDetect: {error}\n")

    from src.gui.ui import NetDetectApp

    app = NetDetectApp(events, detections)
    app.mainloop()


if __name__ == "__main__":
    main()
