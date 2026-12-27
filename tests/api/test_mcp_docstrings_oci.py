"""Task 15: MCP tool docs list Oracle Cloud for humans and say it is not available to agents."""

import inspect
import re

from src.api import mcp_agent_tools, mcp_tools


def _docs(module) -> str:
    return inspect.getsource(module)


def test_mcp_docstrings_list_oci():
    source = _docs(mcp_tools)
    listed = re.findall(r'One of "aws", "aws-gov", "tencent", "alicloud"(?:, "oci")?(?:, "gcp")?\.', source)
    assert len(listed) == 3
    assert all('"oci"' in line for line in listed)


def test_agent_tool_docstrings_exclude_oci():
    source = " ".join(_docs(mcp_agent_tools).split())
    assert source.count("Oracle Cloud is not available to agents") == 2
