"""Opaque pagination tokens. Clients never see DynamoDB keys.

A ``next_token`` is base64url-encoded JSON: no padding, and drawn only from
``[A-Za-z0-9_-]`` so it survives a query string untouched.

Security properties this module is responsible for:

* **The token is attacker-controlled input.** Every malformed shape --
  not-base64, base64-of-not-JSON, JSON that is not an object, truncated,
  wrong padding, non-UTF-8, unicode garbage, absurdly long, deeply nested --
  raises :class:`~src.api.errors.ApiError` ``invalid_next_token`` with status
  400. ``decode_token`` never lets a traceback escape as a 500, and never
  echoes the submitted bytes back into the error message.
* **Decoding is JSON only.** Never ``pickle``, never ``eval``, never
  ``yaml.load``. A token is inert data, so a forged one can at worst name a
  page -- it can never name code.
* **The decoded size is bounded.** ``MAX_TOKEN_LENGTH`` is checked *before* any
  base64 or JSON work, so an oversized token costs a length comparison rather
  than unbounded memory and CPU.
* **The token is UNSIGNED, so it is not an authorization boundary.** It carries
  a raw DynamoDB key, and any caller can mint or replay one -- including
  another user's. Endpoints **must re-apply their authorization filter on every
  page**; a non-admin's page 2 must be re-scoped to that caller exactly as page
  1 was. Never treat "the cursor came from us" as a fact, and never put an
  authorization decision (a requester email, an is-admin flag) *in* the cursor
  and trust it on the way back in.
* **A decoded cursor is still unvalidated against any table's key schema.**
  ``decode_token`` guarantees the token is well-formed; it cannot know what a
  valid ``ExclusiveStartKey`` looks like for the table being queried. A forged
  token carrying syntactically fine but semantically wrong keys -- wrong
  attribute names, wrong value types -- decodes cleanly and is rejected by
  DynamoDB instead, surfacing as an unhandled 500. Every endpoint that passes a
  decoded cursor to boto3 must therefore catch
  ``botocore.exceptions.ClientError`` around the query and translate it to
  ``ApiError("invalid_next_token", ..., 400)``. This applies to the request and
  audit listings exactly as much as to grants.
* **Cursors bound for ``core`` must be shape-validated first.**
  :func:`src.core.grants.list_active_grants` raises ``ValueError`` when its
  ``start_key`` names an unknown grant status -- a hand-crafted cursor would
  otherwise surface as an unhandled 500 on page 2. That ``ValueError`` is
  raised inside core and cannot be caught here, so grant-listing endpoints must
  decode via :func:`decode_grants_cursor`, which validates the
  ``{"status": <known status>, "key": <dict>}`` shape and turns a bad one into
  the same clean 400.

DynamoDB numeric attributes arrive as :class:`decimal.Decimal` (the resource
API deserializes ``N`` that way), which JSON cannot represent natively. Rather
than silently coercing them to float and corrupting the key, Decimals are
tagged on the way out and restored on the way back in, so
``decode_token(encode_token(cursor)) == cursor`` holds -- types included -- for
every cursor this system actually produces.

The one exception is a collision: a cursor containing the literal single-key
map ``{"__decimal__": "<numeric string>"}`` decodes back as a ``Decimal``
rather than that dict. A DynamoDB ``LastEvaluatedKey`` is a flat map of key
attributes and never contains such a value, so this is unreachable here -- but
it is why this tagging must not be reused as a general-purpose codec.
"""

import base64
import binascii
import json
import re
from decimal import Decimal, InvalidOperation
from typing import Optional

from src.api.errors import ApiError

DEFAULT_LIMIT = 25
MAX_LIMIT = 100

# Bounds the work a single token can buy. Real cursors are a DynamoDB key --
# a few hundred bytes at most -- so this is generous for legitimate callers
# while keeping a hostile token cheap to reject.
MAX_TOKEN_LENGTH = 4096

# Bounds the *depth* of the decoded structure, which MAX_TOKEN_LENGTH does not:
# 4096 chars still admits ~480 levels of nested dict, and the untag walk below
# recurses ~2 Python frames per level (json's C scanner uses ~1), so a token
# well inside the length bound could overflow the interpreter stack on input
# json.loads itself parsed happily. A DynamoDB key is a flat map of scalars --
# depth 2, or 3 once a Decimal tag is counted -- so this is far above anything
# legitimate while making the rejection explicit rather than a caught
# RecursionError.
MAX_CURSOR_DEPTH = 32

# Marker for a Decimal round-tripped through JSON. The value is carried as a
# string so precision survives exactly.
_DECIMAL_TAG = "__decimal__"

_INVALID_TOKEN_MESSAGE = "next_token is not valid"

# The canonical unpadded base64url alphabet -- exactly what encode_token emits.
_TOKEN_CHARS = re.compile(r"[A-Za-z0-9_-]+")


def _invalid_token() -> ApiError:
    # The message is fixed: never reflect attacker-supplied bytes to a client.
    return ApiError("invalid_next_token", _INVALID_TOKEN_MESSAGE, 400)


def _tag_decimals(value):
    """Recursively replace Decimal with a tagged, JSON-safe marker."""
    if isinstance(value, Decimal):
        return {_DECIMAL_TAG: str(value)}
    if isinstance(value, dict):
        return {key: _tag_decimals(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_tag_decimals(item) for item in value]
    return value


def _check_depth(value, remaining: int) -> None:
    """Raise ``ApiError`` if ``value`` nests deeper than ``remaining`` levels.

    Iterative over each level's children but recursive over depth, so it is
    itself bounded by ``MAX_CURSOR_DEPTH`` frames -- far below the interpreter
    limit -- and can therefore safely vet input before the untag walk runs.
    """
    if remaining < 0:
        raise _invalid_token()
    if isinstance(value, dict):
        for item in value.values():
            _check_depth(item, remaining - 1)
    elif isinstance(value, list):
        for item in value:
            _check_depth(item, remaining - 1)


def _untag_decimals(value):
    """Reverse :func:`_tag_decimals`, restoring Decimal instances.

    Only ever called on a payload already vetted by :func:`_check_depth`.
    """
    if isinstance(value, dict):
        if len(value) == 1 and _DECIMAL_TAG in value:
            raw = value[_DECIMAL_TAG]
            if not isinstance(raw, str):
                raise _invalid_token()
            try:
                return Decimal(raw)
            except (InvalidOperation, ValueError):
                raise _invalid_token()
        return {key: _untag_decimals(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_untag_decimals(item) for item in value]
    return value


def encode_token(cursor: Optional[dict]) -> Optional[str]:
    """Encode a cursor as an opaque token, or ``None`` when there is no next page.

    A falsy cursor (``None`` or ``{}``) means the listing is exhausted, so the
    response carries no token at all. Raises ``TypeError`` for values JSON
    cannot represent -- failing loudly beats emitting a corrupted key.
    """
    if not cursor:
        return None
    raw = json.dumps(_tag_decimals(cursor), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_token(token: Optional[str]) -> Optional[dict]:
    """Decode a client-supplied token back into a cursor dict.

    Returns ``None`` for an absent or empty token, meaning "start from the
    beginning". Raises :class:`ApiError` ``invalid_next_token`` (400) for
    anything malformed -- never an unhandled exception.
    """
    if not token:
        return None
    if not isinstance(token, str):
        raise _invalid_token()
    # Bound the work *before* decoding: an oversized token costs one comparison.
    if len(token) > MAX_TOKEN_LENGTH:
        raise _invalid_token()
    # Only the canonical unpadded base64url alphabet. base64 itself is lax --
    # it tolerates excess '=' and (with validate=False) skips stray characters
    # -- which would make several distinct strings decode to the same cursor.
    # One token, one spelling.
    if not _TOKEN_CHARS.fullmatch(token):
        raise _invalid_token()
    # Everything that touches the payload stays inside this block: the untag
    # walk recurses, so leaving it outside would let a RecursionError escape as
    # an unhandled 500 on input json.loads itself accepted.
    try:
        padded = token + "=" * (-len(token) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        payload = json.loads(decoded.decode("utf-8"))
        if not isinstance(payload, dict):
            raise _invalid_token()
        # Bound depth explicitly *before* walking the payload, so an
        # over-nested cursor is a deliberate rejection rather than a caught
        # stack overflow.
        _check_depth(payload, MAX_CURSOR_DEPTH)
        return _untag_decimals(payload)
    except ApiError:
        raise
    except RecursionError:
        # A nested-array bomb raises RecursionError from json, not ValueError.
        raise _invalid_token()
    except (ValueError, binascii.Error, UnicodeDecodeError, TypeError):
        raise _invalid_token()


def decode_grants_cursor(token: Optional[str]) -> Optional[dict]:
    """Decode a cursor destined for :func:`src.core.grants.list_active_grants`.

    That function spans several GSI partitions, so its cursor is
    ``{"status": <grant status>, "key": <LastEvaluatedKey>}`` and it raises
    ``ValueError`` on an unknown status. Validating the shape here converts a
    hand-crafted cursor into a clean 400 instead of an unhandled 500 on page 2.

    This is a *shape* check only -- it is emphatically not an authorization
    check. The caller must still re-apply its own scope filter to the page.
    """
    cursor = decode_token(token)
    if cursor is None:
        return None
    # Imported lazily: core.grants pulls in Slack/provider plumbing that the
    # pagination primitives themselves do not need.
    from src.core.grants import ACTIVE_GRANT_STATUSES

    status = cursor.get("status")
    if not isinstance(status, str) or status not in ACTIVE_GRANT_STATUSES:
        raise _invalid_token()
    # Must be a non-empty dict: list_requests_by_status_newest_first forwards
    # any non-None start_key straight through as ExclusiveStartKey, and an
    # empty one does not match the table's key schema.
    key = cursor.get("key")
    if not isinstance(key, dict) or not key:
        raise _invalid_token()
    return cursor
