"""Shows the whole data layer: import -> parse -> store -> analyse -> retrieve.

Run from the project root:   python examples/demo_pipeline.py [path/to/log.csv]
Uses a temporary in-memory database, so nothing is written to your machine.
The 'rule' below is a tiny stand-in; the real detection rules are Dylan's.
"""

import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netdetect.data import (  # noqa: E402
    CsvImportError, Database, DetectionResult, DuplicateImportError, EventFilter,
    import_log_file, run_analysis,
)

default = Path(__file__).resolve().parent.parent / "sample_data" / "sample_logs.csv"
path = sys.argv[1] if len(sys.argv) > 1 else default


def failed_auth_burst(events):                      # stand-in rule: >= 20 failed logins from one source
    seen = defaultdict(list)
    for e in events:
        if e.event_type == "AUTHENTICATION" and e.is_failed:
            seen[e.source_ip].append(e.timestamp)
    return [DetectionResult("failed_auth_burst", ip, min(t), max(t), len(t), "HIGH", f"{len(t)} failed logins")
            for ip, t in seen.items() if len(t) >= 20]


with Database(":memory:") as db:
    try:
        outcome = import_log_file(db, path)          # validate + parse + store, one call
    except CsvImportError as exc:                    # the file was unusable
        sys.exit(f"Import failed: {exc}")
    except DuplicateImportError as exc:              # (only if the same file was imported before)
        sys.exit(str(exc))

    print(outcome.summary)
    for error in outcome.parse_result.errors[:5]:
        print("  rejected ->", error)

    stats = db.get_event_stats(outcome.import_id)
    print(f"Events: {stats['total_events']}  failed: {stats['failed_events']}  top source: {stats['top_sources'][0]}")

    analysis_id = run_analysis(db, outcome.import_id, [failed_auth_burst], notes="demo run")
    print("Severity counts:", db.get_severity_counts(analysis_id))
    for r in db.get_detection_results(analysis_id):  # most severe first
        print(f"  [{r.severity}] {r.rule_name} from {r.source_ip}, {r.window_start} -> {r.window_end}, {r.event_count} events")
        print("     behind it:", len(db.get_events_for_result(r, outcome.import_id)), "events")

    print("History:", [(a.id, a.import_file_name, a.result_count) for a in db.list_analyses()])
