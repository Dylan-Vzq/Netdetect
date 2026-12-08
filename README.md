# NetDetect

Offline, cross-platform Python desktop application for importing CSV network and security logs, detecting suspicious activity patterns, and reviewing persisted findings in SQLite.

## Team (COEN 3410, Group #4)
- Dylan Vazquez Claudio, Group Leader, Detection Rules & Analysis (`src/detection/`)
- Isaí Martinez Rolón, CSV Ingestion, Normalization & SQLite (`src/data/netdetect/data/`)
- José Rodríguez Ramos, CustomTkinter GUI & Integration (`src/gui/`, `src/main.py`)

## Supported Platforms & Requirements
- Tested Windows OS: Windows 11 (Build 26300)
- Target Linux OS (Debian-based): Debian 12 / Ubuntu 24.04 LTS (requires system `python3-tk` package for Tkinter/CustomTkinter display)
- Python Version: Python 3.11+ (CI tested on Python 3.11; local suite verified on Python 3.14.10)
- Dependencies (`requirements.txt`): `customtkinter==5.2.2`, `matplotlib==3.9.2`, `pytest==8.3.3`

## Setup & Run: Windows (PowerShell / Command Prompt)
1. Unzip the source archive and open a terminal inside the project root (`netdetect/`).
2. Create and activate a virtual environment:
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   ```
3. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
4. Run NetDetect with the bundled sample CSV (2,335 events, 7 findings):
   ```powershell
   python -m src.main
   ```
5. Or analyze any compatible CSV log file:
   ```powershell
   python -m src.main "path\to\logs.csv"
   ```

## Setup & Run: Debian / Ubuntu Linux
1. Ensure Python 3.11+, venv, and Tk support are installed:
   ```bash
   sudo apt update && sudo apt install -y python3 python3-venv python3-tk
   ```
2. Unzip the source archive and `cd` into the project root (`netdetect/`).
3. Create and activate a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```
4. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
5. Run NetDetect inside a desktop session (X11/Wayland):
   ```bash
   python3 -m src.main
   python3 -m src.main path/to/logs.csv
   ```

## Running Automated Tests
Run the full automated suite (125 tests + 24 subtests):
```bash
python -m pytest -v
```

## Sample Data & Storage
- Bundled valid dataset: `src/data/sample_data/sample_logs.csv` (2,335 rows across 34 source IPs, producing 7 findings: 5 Critical, 1 High, 1 Low).
- Edge-case fixtures: `src/data/sample_data/sample_malformed_rows.csv` and `src/data/sample_data/sample_missing_columns.csv`.
- 50,000-row benchmark generator: `python -m src.data.tools.generate_sample_logs big 50000`.
- SQLite database location: `~/.netdetect/netdetect.db` (created automatically; original CSVs are never modified).

## Known Limitations
- CSV files are supplied via command-line argument (no in-GUI file-open dialog yet).
- GUI displays the active launch analysis; historical analyses are stored in SQLite (`analyses` table) but do not yet have a dedicated GUI history screen.
- Live event rows in Log Viewer default to `Info` severity in `src/main.py`, while Detection findings display `Low`/`Medium`/`High`/`Critical`.
- Dashboard displays metric cards and severity counts rather than Matplotlib charts.
- Offline CSV analysis only: no live packet capture, active scanning, or traffic blocking.
