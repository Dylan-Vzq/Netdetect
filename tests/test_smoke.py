from src.main import main

def test_entry_point(capsys):
    main()
    assert "NetDetect scaffold ready" in capsys.readouterr().out
