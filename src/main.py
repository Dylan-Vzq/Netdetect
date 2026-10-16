
def main():
    from src.gui.sample_data import make_sample_data
    from src.gui.ui import NetDetectApp

    events, detections = make_sample_data()
    app = NetDetectApp(events, detections)
    app.mainloop()


if __name__ == "__main__":
    main()