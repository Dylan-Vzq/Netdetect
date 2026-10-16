from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.gui.sample_data import make_sample_data
from src.gui.ui import NetDetectApp


def run():
    events, detections = make_sample_data()
    app = NetDetectApp(events, detections)
    errors = []
    app.report_callback_exception = lambda kind, value, tb: errors.append(value)
    try:
        app.update()
        assert [m.cget("text") for m in app.pages["Dashboard"].metrics] == ["777", "12", "4", "2"]
        viewer = app.pages["Log viewer"]
        app.nav["Log viewer"].invoke()
        app.update()
        assert app.heading.cget("text") == "Log viewer"
        assert len(viewer.table.tree.get_children()) == 100
        viewer.table.next.invoke()
        assert viewer.table.page == 1
        viewer.table.previous.invoke()
        assert viewer.table.page == 0
        viewer.source.insert(0, "192.0.2.10")
        viewer.severity.set("High")
        viewer.apply_filters()
        assert len(viewer.table.records) == 18
        viewer.start.insert(0, "bad-date")
        viewer.apply_filters()
        assert "Previous results" in viewer.message.cget("text")
        assert len(viewer.table.records) == 18
        viewer.clear_filters()
        viewer.search.insert(0, "not-present")
        viewer.apply_filters()
        assert not viewer.table.tree.get_children()
        assert "No matching" in viewer.table.status.cget("text")
        viewer.clear_filters()
        viewer.search.insert(0, "failed")
        viewer._schedule_search(None)
        app.after(300, app.quit)
        app.mainloop()
        assert viewer.table.records and all(e.status == "Failed" for e in viewer.table.records)
        app.nav["Detection results"].invoke()
        results = app.pages["Detection results"]
        results.table.tree.selection_set("0")
        app.update()
        assert results.selected is not None
        finding = results.selected
        results.link_button.invoke()
        app.update()
        assert app.heading.cget("text") == "Log viewer"
        assert len(viewer.table.records) == finding.event_count
        assert {e.id for e in viewer.table.records} == set(finding.event_ids)
        viewer.clear_filters()
        assert len(viewer.table.records) == len(events)
        viewer.table.sort("port")
        ports = [e.port for e in viewer.table.records]
        assert ports == sorted(ports)
        viewer.table.sort("severity")
        assert viewer.table.records[0].severity == "Info"
        results.severity.set("Critical")
        results.refresh()
        assert len(results.table.records) == 1
        assert results.selected is None
        assert results.link_button.cget("state") == "disabled"
        app.geometry("1080x740")
        app.update()
        assert viewer.table.winfo_height() > 100
        # Exercise empty screens without creating multiple Tk roots in one process.
        app.events = ()
        app.detections = ()
        for page in app.pages.values():
            page.refresh()
        app.update()
        assert app.pages["Dashboard"].metrics[0].cget("text") == "0"
        assert not viewer.table.records
        assert not results.table.records
        assert not errors, errors
    finally:
        app.destroy()
    print("GUI smoke checks passed: navigation, metrics, filters, dates, search debounce, "
          "sorting, pagination, selection, linked events, minimum size and empty datasets.")


if __name__ == "__main__":
    run()
