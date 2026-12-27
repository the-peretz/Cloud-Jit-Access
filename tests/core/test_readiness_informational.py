from src.core.manifest import EntrypointManifest
from src.core.readiness import readiness


def test_informational_does_not_change_ok(monkeypatch):
    monkeypatch.setattr("src.core.readiness._kill_switch_selftest", lambda: True)
    manifest = EntrypointManifest()
    baseline = readiness(manifest)
    for value in ("ok", "error"):
        result = readiness(manifest, informational={"probe": lambda: value})
        assert result["ok"] == baseline["ok"]
        assert result["probe"] == value


def test_informational_exceptions_become_error_without_logging_message(monkeypatch, caplog):
    monkeypatch.setattr("src.core.readiness._kill_switch_selftest", lambda: True)

    def fail():
        raise RuntimeError("sensitive")

    result = readiness(EntrypointManifest(), informational={"probe": fail})
    assert result["probe"] == "error"
    assert "sensitive" not in caplog.text


def test_informational_cannot_overwrite_core_readiness_key(monkeypatch):
    monkeypatch.setattr("src.core.readiness._kill_switch_selftest", lambda: True)
    manifest = EntrypointManifest()
    baseline = readiness(manifest)
    result = readiness(manifest, informational={"ok": lambda: not baseline["ok"]})
    assert result["ok"] is baseline["ok"]
