import ast
import inspect

from src.api import mcp_agent_tools, mcp_tools


def _docs(module):
    return {
        node.name: ast.get_docstring(node) or ""
        for node in ast.walk(ast.parse(inspect.getsource(module)))
        if isinstance(node, ast.FunctionDef)
    }


def test_mcp_docstrings_list_the_three_tenants():
    docs = _docs(mcp_tools)
    for name in ("request_access", "list_accounts", "list_roles"):
        assert all(f'"{pid}"' in docs[name] for pid in ("azure-primary", "azure-dev", "azure-research"))


def test_agent_tools_exclude_azure():
    docs = _docs(mcp_agent_tools)
    for name in ("list_agent_scopes", "request_agent_access"):
        assert "Azure is not available to agents." in docs[name]
