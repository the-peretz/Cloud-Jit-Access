"""The grant worker's action names and its provider-disabled result code.

Their own module so the callers that invoke the worker (``services.grant_execution``, ``core.approvals``) do not import
``app_grant_worker``: that import would pull everything the worker reads (its tables and their env vars) into the
closure of every function that merely calls it. ``app_grant_worker`` re-exports all four names.
"""

GRANT_ACTION = "grant_create"
CHECK_ACTION = "grant_check"
VERIFY_ACTION = "grant_verify"

PROVIDER_DISABLED_RESULT_ERROR = "provider_disabled"
