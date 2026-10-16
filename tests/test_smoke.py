import sys
from types import ModuleType
from unittest.mock import Mock

from src.main import main
from src.gui.sample_data import make_sample_data


def test_entry_point(monkeypatch):
    fake_ui = ModuleType("src.gui.ui")
    app_factory = Mock()
    fake_ui.NetDetectApp = app_factory
    monkeypatch.setitem(sys.modules, "src.gui.ui", fake_ui)

    main()

    events, detections = make_sample_data()
    app_factory.assert_called_once_with(events, detections)
    app_factory.return_value.mainloop.assert_called_once_with()
