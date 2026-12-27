"""``dispatch_common`` is imported by the boundary itself (the view-claim release), so the
boundary-import pin in tests/terraform/test_trusted_authority.py excludes it from its
env-var check. This is the pin that makes that exclusion true."""

import ast
import pathlib

from src.security import dispatch_common

#: ``import x`` may only name these; ``from x import y`` may only name these modules.
#: ``botocore.exceptions`` is exception classes only; ``botocore.session`` would read env.
ALLOWED_IMPORTS = {"logging"}
ALLOWED_FROM_IMPORTS = {"__future__", "datetime", "botocore.exceptions"}


def test_the_module_imports_only_the_standard_library_and_botocore_exceptions_and_reads_no_environment():
    source = pathlib.Path(dispatch_common.__file__).read_text()
    imported = set()
    imported_from = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            imported_from.add(node.module or "")
    assert imported <= ALLOWED_IMPORTS, imported - ALLOWED_IMPORTS
    assert imported_from <= ALLOWED_FROM_IMPORTS, imported_from - ALLOWED_FROM_IMPORTS
    assert "environ" not in source
    assert "getenv" not in source
