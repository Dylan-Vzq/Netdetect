import sys
from types import ModuleType
from unittest.mock import Mock

from src.data.netdetect.data import Database
from src.main import main


def test_entry_point(monkeypatch, tmp_path):
    monkeypatch.setattr("src.main.Database", lambda: Database(tmp_path / "logs.db"))
    fake_ui = ModuleType("src.gui.ui")
    app_factory = Mock()
    fake_ui.NetDetectApp = app_factory
    monkeypatch.setitem(sys.modules, "src.gui.ui", fake_ui)

    main([])

    app_factory.assert_called_once()
    events, detections = app_factory.call_args.args
    assert len(events) == 2335
    assert len(detections) == 7
    assert all(finding.event_ids for finding in detections)
    app_factory.return_value.mainloop.assert_called_once_with()
