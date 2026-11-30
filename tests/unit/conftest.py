import pytest


@pytest.fixture(autouse=True)
def _no_real_network_or_cache(monkeypatch, tmp_path_factory):
    """Unit tests never reach the public feeds nor write the real evidence cache: offline, private data root."""
    monkeypatch.setenv("LABSEC_OFFLINE", "1")
    monkeypatch.setenv("LABSEC_HOME", str(tmp_path_factory.mktemp("labsec-home")))
