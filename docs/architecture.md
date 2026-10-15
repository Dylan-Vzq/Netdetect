# Architecture

CSV input -> validation/normalization (`src/data`) -> detection (`src/detection`) -> SQLite persistence (`src/data`) -> application services -> GUI (`src/gui`).

- Member 1: desktop screens, filters, charts, visualization.
- Member 2: CSV parser, input validation, schema, persistence.
- Member 3: rule-based suspicious-pattern detection, severity, statistics.

Interfaces and CSV schema must be agreed upon before parallel implementation. All log files should be synthetic or authorized.
