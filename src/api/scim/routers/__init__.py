"""SCIM 2.0 route modules.

Deliberately EMPTY of imports. ``src/api/app.py::create_app`` imports each
router module by name inside the factory (the project's existing convention --
see that function's own comment), so re-exporting them here would only create a
second import path with different timing and no benefit.
"""
