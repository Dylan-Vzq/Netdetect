"""Generate sample NetDetect CSV logs (deterministic, so results are repeatable).

    python tools/generate_sample_logs.py            -> sample_data/sample_logs.csv
    python tools/generate_sample_logs.py big 50000  -> sample_data/sample_logs_50000.csv

The normal traffic is random but the 'suspicious' blocks are deliberate, so the
detection rules have something to find. All IPs come from the ranges
reserved for documentation (RFC 5737) or from private ranges.
"""

import csv
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

HEADER = [
    "timestamp", "source_ip", "destination_ip", "source_port", "destination_port",
    "protocol", "event_type", "status", "username", "details",
]
START = datetime(2026, 9, 21, 8, 0, 0)
INTERNAL = [f"10.0.0.{n}" for n in range(10, 40)]
SERVERS = ["10.0.1.5", "10.0.1.6", "10.0.1.20"]
COMMON_PORTS = [(80, "TCP"), (443, "TCP"), (22, "TCP"), (53, "UDP"), (3389, "TCP")]
USERS = ["alice", "bob", "carol", "dave", "erin"]


def fmt(ts):
    return ts.strftime("%Y-%m-%dT%H:%M:%S")


def normal_rows(rng, count, span_seconds):
    rows = []
    for _ in range(count):
        ts = START + timedelta(seconds=rng.randrange(span_seconds))
        port, proto = rng.choice(COMMON_PORTS)
        if rng.random() < 0.25:
            etype = "AUTHENTICATION"
            status = "SUCCESS" if rng.random() < 0.93 else "FAILURE"
            user = rng.choice(USERS)
            details = "login attempt"
        else:
            etype = rng.choice(["CONNECTION", "CONNECTION", "DNS", "DATA_TRANSFER"])
            status = "SUCCESS" if rng.random() < 0.97 else rng.choice(["FAILURE", "TIMEOUT"])
            user, details = "", ""
        rows.append([fmt(ts), rng.choice(INTERNAL), rng.choice(SERVERS), rng.randrange(1024, 65535),
                     port, proto, etype, status, user, details])
    return rows


def suspicious_rows(rng):
    rows = []
    # 1) repeated failed connections: 45 refused connections in ~3 minutes
    t0 = START + timedelta(hours=2)
    for i in range(45):
        rows.append([fmt(t0 + timedelta(seconds=i * 4)), "192.0.2.77", "10.0.1.5",
                     rng.randrange(1024, 65535), 8080, "TCP", "CONNECTION", "DENIED", "", "connection refused"])
    # 2) authentication-failure burst: 40 failed SSH logins in ~2 minutes
    t0 = START + timedelta(hours=4)
    for i in range(40):
        rows.append([fmt(t0 + timedelta(seconds=i * 3)), "203.0.113.50", "10.0.1.6",
                     rng.randrange(1024, 65535), 22, "TCP", "AUTHENTICATION", "FAILURE",
                     rng.choice(["root", "admin", "alice", "test"]), "invalid password"])
    # 3) unusual port activity: one source touches 150 different ports in one minute
    t0 = START + timedelta(hours=6)
    for i, port in enumerate(rng.sample(range(1, 10000), 150)):
        rows.append([fmt(t0 + timedelta(seconds=i * 0.4)), "198.51.100.23", "10.0.1.20",
                     rng.randrange(1024, 65535), port, "TCP", "CONNECTION", "DENIED", "", "port probe"])
    # 4) high-frequency activity: 600 events from one source within one minute
    t0 = START + timedelta(hours=7)
    for i in range(600):
        rows.append([fmt(t0 + timedelta(seconds=i // 10)), "203.0.113.9", "10.0.1.5",
                     rng.randrange(1024, 65535), 443, "TCP", "CONNECTION", "SUCCESS", "", ""])
    return rows


def write_csv(path, rows):
    rows.sort(key=lambda r: r[0])
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(HEADER)
        writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to {path}")


def main(argv):
    out_dir = Path(__file__).resolve().parent.parent / "sample_data"
    rng = random.Random(3410)
    if len(argv) >= 2 and argv[0] == "big":
        count = int(argv[1])
        write_csv(out_dir / f"sample_logs_{count}.csv", normal_rows(rng, count, 12 * 3600))
    else:
        rows = normal_rows(rng, 1500, 12 * 3600) + suspicious_rows(rng)
        write_csv(out_dir / "sample_logs.csv", rows)


if __name__ == "__main__":
    main(sys.argv[1:])
