import ast
import pathlib
from unittest.mock import MagicMock

from src.handlers.slack_presenter import StoredCopiesPresenter
from src.services.approval_presenter import stored_copies_presenter

SEAM = pathlib.Path(__file__).resolve().parents[2] / "src" / "services" / "approval_presenter.py"


def test_it_builds_a_stored_copies_presenter_bound_to_the_given_client():
    client = MagicMock()
    presenter = stored_copies_presenter(client)
    assert isinstance(presenter, StoredCopiesPresenter)
    presenter.notify_actor("x@acme.example", "hi")
    assert client.method_calls == []


def test_the_seam_has_no_module_level_first_party_import():
    """The GitHub JIT closure scans and src/api's allowlist both rely on this
    module adding no capability at import time; the handler import stays
    function-local."""
    tree = ast.parse(SEAM.read_text())
    top_level = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert top_level == []
