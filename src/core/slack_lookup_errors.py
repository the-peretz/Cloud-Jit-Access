"""Slack ``users.lookupByEmail`` error codes that will never succeed on retry.

Stdlib only: shared by ``slack_identity`` and the boundary's ``SlackGateway``, and the gateway
must not import ``slack_identity`` (it would drag the ``slack_users`` table into the boundary).
"""

TERMINAL_LOOKUP_ERRORS = frozenset({"users_not_found", "user_not_found"})
