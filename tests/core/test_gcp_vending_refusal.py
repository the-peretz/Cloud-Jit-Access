"""Google Cloud is never vendable to agents."""

from src.core import vending


def test_gcp_refused_as_provider_not_vendable():
    assert "gcp" not in vending._DISPATCH
