# NetDetect

Cross-platform Python desktop application for importing CSV network/security logs, detecting suspicious patterns, and reviewing stored analysis results.

## Team
- Jose — GUI & visualization
- Isai — CSV ingestion & SQLite
- Dylan — Detection rules & analysis

Replace role labels with the three members' names.

## Stack
Python 3.11+, CustomTkinter, SQLite, Matplotlib, pytest, GitLab CI.

## Setup
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m src.main
pytest
```

`python -m src.main` analyzes the bundled CSV and opens the existing dashboard,
log viewer, and detection results. To use a different file, run
`python -m src.main "path/to/logs.csv"`. Logs and findings are saved in local
SQLite storage. Launch the app again to analyze another file.

## Collaboration
Protect `main`; create an issue and feature branch for each change. Push the branch, open a Merge Request, request a teammate review, and merge only after tests pass. See `docs/git-workflow.md`.

## Scope
Offline CSV analysis only. No live packet capture, network scanning, attack blocking, or machine learning.
