import pytest

@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Ізолює тести від середовища та реальної мережі."""

    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")
