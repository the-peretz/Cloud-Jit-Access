from src.core import vending


def test_azure_is_not_vendable():
    assert not {"azure-primary", "azure-dev", "azure-research"} & set(vending._DISPATCH)
