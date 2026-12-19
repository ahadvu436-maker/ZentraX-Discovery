from backend.app import main


class TrackingConnection:
    def __init__(self):
        self.closed = False
        self.entered = False
        self.exited = False
        self.row_factory = None

    def __enter__(self):
        self.entered = True
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.exited = True

    def close(self):
        self.closed = True


def test_connect_closes_connection_after_success(monkeypatch, tmp_path):
    connection = TrackingConnection()
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "connection.db")
    monkeypatch.setattr(main.sqlite3, "connect", lambda path: connection)

    with main.connect() as db:
        assert db is connection
        assert not connection.closed

    assert connection.entered
    assert connection.exited
    assert connection.closed


def test_connect_closes_connection_after_exception(monkeypatch, tmp_path):
    connection = TrackingConnection()
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "connection.db")
    monkeypatch.setattr(main.sqlite3, "connect", lambda path: connection)

    try:
        with main.connect():
            raise RuntimeError("simulated database operation failure")
    except RuntimeError:
        pass
    else:
        raise AssertionError("Expected simulated failure")

    assert connection.exited
    assert connection.closed
