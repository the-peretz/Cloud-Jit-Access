"""MCP tool docs list Google Cloud for humans and say it is not available to agents."""

import inspect
import re

from src.api import mcp_agent_tools, mcp_tools


def test_mcp_docstrings_list_gcp():
    listed = re.findall(r'One of "aws", "aws-gov", "tencent", "alicloud", "oci", "gcp"\.', inspect.getsource(mcp_tools))
    assert len(listed) == 3


def test_agent_tool_docstrings_exclude_gcp():
    source = " ".join(inspect.getsource(mcp_agent_tools).split())
    assert source.count("Google Cloud is not available to agents") == 2
