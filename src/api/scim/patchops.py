"""A deliberately TOLERANT RFC 7644 section 3.5.2 PatchOp interpreter.

Why tolerance is the design, not laziness
=========================================
JumpCloud publishes **no verbatim example** of the PATCH body its connector
sends -- not for a user deactivation, and not for a group member add or remove.
Searched: JumpCloud's own SCIM support pages plus the JumpCloud SCIM integration
guides published by TrueFoundry, 1Password, Bitwarden, StrongDM, Coralogix,
Keeper, Doppler, Infisical, Netskope, Trelica and WorkOS. None contains a
captured request body. Betting on one shape would be a guess dressed as a
contract, so this module accepts every shape observed across the SCIM ecosystem
and has one test per shape.

Specifically tolerated, each because a real client emits it:

* ``op`` is **case-folded**. Note carefully: RFC 7644 section 3.5.2 does NOT
  state that ``op`` is case-insensitive -- that is vendor guidance, not RFC
  text. Microsoft documents that *Entra* emits capitalized ``Add``/``Replace``/
  ``Remove`` and advises servers not to match case-sensitively; Okta sends
  lowercase; **JumpCloud's case is UNVERIFIED.** Folding costs nothing and
  removes a coin flip.
* ``active`` arrives EITHER pathed (``{"op":"replace","path":"active","value":
  false}``) OR as a pathless value object (``{"op":"replace","value":{"active":
  false}}``). Both are in the wild.
* ``value`` may be a real boolean or the STRING ``"false"``/``"False"``. Some
  clients stringify booleans in transit.

What is NOT tolerated, and why each is a hard error
===================================================
* A **pathless ``remove``** is ``400`` / ``noTarget``. RFC 7644 section 3.5.2:
  ``path`` *"is OPTIONAL for 'add' and 'replace' and is REQUIRED for 'remove'"*.
  This is not pedantry -- a bare ``remove`` with neither path nor value means
  "remove the attribute and all its values", so guessing at the target could
  wipe a whole group's membership.
* An **unknown ``op``** is ``400`` / ``invalidSyntax``. The RFC fixes the
  vocabulary at exactly ``add``/``remove``/``replace``; accepting a fourth verb
  would mean guessing at an intent we cannot infer.
* A **missing or non-list ``Operations``** is ``400`` / ``invalidSyntax``. The
  RFC says the body MUST contain it.

An operation that names an attribute we do not model (``nickName``,
``phoneNumbers``, ...) is a **no-op, not an error** -- the same tolerance the
routers apply to unknown attributes on create. It is reported as "no change"
so the caller can still answer ``200`` with the unchanged resource.

Ownership note
==============
Task 6 owns the ``active`` half (:func:`parse_active_operations`) and the shared
op-parsing helpers (:func:`iter_operations`, :func:`operation_op`,
:func:`operation_path`). Task 7 adds ``parse_member_operations`` to this same
file, building on those helpers rather than re-deriving them: the ``op``
case-folding, the ``Operations``-is-a-list check and the pathless-``remove``
rule are identical for both resources, and duplicating them would let the two
halves drift into disagreeing about the same malformed body.

The ``members`` half: why it is written defensively rather than to one spec
==========================================================================
JumpCloud does not publish the wire format its connector uses for group
membership PATCHes, and no third-party integrator has published a capture
either (researched 2026-08-11 -- see the plan's Verified SCIM research section).
Four mutually-incompatible but individually RFC-defensible shapes exist in the
wild. Rather than bet on one, :func:`parse_member_operations` accepts all four:

======  ================================================================  ==================================
Shape   Body                                                              Seen in
======  ================================================================  ==================================
1       ``{"op":"add","path":"members","value":[{"value":"<id>"}]}``       Okta, Entra, most vendors
2       ``{"op":"remove","path":"members[value eq \\"<id>\\"]"}``          Okta, StrongDM, RFC canonical
3       ``{"op":"remove","path":"members","value":[{"value":"<id>"}]}``    Entra legacy/default, Bitwarden
4       ``{"op":"replace","path":"members","value":[{"value":"<id>"},…]}`` Okta in some flows
======  ================================================================  ==================================

Plus the smaller tolerances real clients emit: a bare ``{"value": id}`` object
instead of a list; a pathless op whose ``value`` names the attribute
(``{"op":"add","value":{"members":[...]}}``); bare string ids; single-quoted and
whitespace-tolerant filter paths; a trailing ``.value`` sub-attribute on the
filter path; and the ``members`` path-attribute name case-folded exactly as
``op`` is.

**The asymmetry that drives the design:** an unrecognized ADD shape merely fails
to grant eligibility, while an unrecognized REMOVE shape leaves a departed
user's access in place. So every branch here either handles the operation or
raises -- **nothing about ``members`` is ever silently ignored.** Operations on
attributes we do not model (``nickName``, ``phoneNumbers``, ...) ARE ignored,
per SCIM tolerance, because those cannot carry a membership decision.

Two semantics inside the remove path are load-bearing and easy to get wrong:

* ``{"op":"remove","path":"members"}`` with **no filter and no value** is RFC
  7644 3.5.2's *"the attribute and all values are removed"* -- modeled as
  ``replaced == ()`` (a full clear), **never** as a no-op. A no-op there would
  leave every member of a cleared group still eligible.
* A ``members[...]`` path we cannot parse is ``invalidPath``, and that check
  runs BEFORE the bare-``members`` full-clear branch. The ordering is not
  cosmetic: ``members[display sw "a"]`` has ``members`` as its head attribute
  and carries no ``value``, so a reordered version would read an unparseable
  filter as "clear the entire group".
"""

from __future__ import annotations

import re

from src.api.scim.errors import ScimError

#: RFC 7644 section 3.5.2's complete, closed ``op`` vocabulary -- compared
#: against the CASE-FOLDED op (see the module docstring).
VALID_OPS = frozenset({"add", "remove", "replace"})

#: Truthy/falsey spellings accepted for a boolean ``value``. Compared
#: case-insensitively, so "False"/"FALSE"/"false" all land here.
_FALSE_STRINGS = frozenset({"false", "0", "no", "off"})
_TRUE_STRINGS = frozenset({"true", "1", "yes", "on"})


def iter_operations(body) -> list[dict]:
    """Validate the PatchOp envelope and return its ``Operations`` list.

    ``Operations`` MUST be present and MUST be a list (RFC 7644 3.5.2). Note
    what is deliberately NOT enforced: the presence of ``schemas`` on the body.
    The RFC requires it, but rejecting a body that is otherwise perfectly
    unambiguous would fail a real provisioning run over a field we do not read,
    which is the wrong trade for a de-provisioning path.

    Each element must be an object; a bare string or number in the list is
    ``invalidSyntax`` rather than something to skip, because there is no
    intent to infer from it.
    """
    if not isinstance(body, dict):
        raise ScimError(400, "PATCH body must be a JSON object", "invalidSyntax")
    operations = body.get("Operations")
    if operations is None:
        # Case-fold the key too: the RFC capitalizes it, and a client that
        # lowercased it is the same class of variation as a lowercased op.
        for key, value in body.items():
            if isinstance(key, str) and key.casefold() == "operations":
                operations = value
                break
    if not isinstance(operations, list) or not operations:
        raise ScimError(400, "PATCH body must contain a non-empty 'Operations' list", "invalidSyntax")
    for operation in operations:
        if not isinstance(operation, dict):
            raise ScimError(400, "each operation must be an object", "invalidSyntax")
    return operations


def operation_op(operation: dict) -> str:
    """The CASE-FOLDED ``op``, validated against :data:`VALID_OPS`.

    Ordering inside the module matters: folding happens BEFORE membership
    validation, so ``"Replace"`` is accepted rather than reported as an unknown
    verb. See :func:`validate_operation` for the pathless-remove/unknown-op
    precedence.
    """
    raw = operation.get("op")
    if not isinstance(raw, str) or not raw.strip():
        raise ScimError(400, "each operation requires an 'op'", "invalidSyntax")
    return raw.strip().casefold()


def operation_path(operation: dict):
    """The raw ``path``, or ``None`` when absent/blank."""
    path = operation.get("path")
    if not isinstance(path, str) or not path.strip():
        return None
    return path.strip()


def validate_operation(operation: dict) -> tuple[str, str | None]:
    """``(folded_op, path_or_None)`` for one operation, or raise.

    Precedence is load-bearing and is asserted by the contract tests: a
    ``{"op": "remove"}`` with no path must come back as ``noTarget``, so the
    path requirement is checked for a KNOWN op before anything else, while an
    unrecognized verb is ``invalidSyntax``. Checking the op vocabulary first
    would still yield ``noTarget`` for a pathless remove (``remove`` is a valid
    op), which is why the two checks can be ordered as written without either
    masking the other.
    """
    op = operation_op(operation)
    if op not in VALID_OPS:
        raise ScimError(400, f"unsupported op: {op!r}", "invalidSyntax")
    path = operation_path(operation)
    if op == "remove" and path is None:
        # RFC 7644 3.5.2: path is REQUIRED for remove.
        raise ScimError(400, "'remove' requires a 'path'", "noTarget")
    return op, path


def _coerce_bool(value, attribute: str) -> bool:
    """A tolerant boolean: real booleans, and the stringified spellings.

    Anything genuinely unreadable is ``invalidValue`` -- guessing at, say,
    ``"maybe"`` on a de-provisioning path is not defensible.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        folded = value.strip().casefold()
        if folded in _TRUE_STRINGS:
            return True
        if folded in _FALSE_STRINGS:
            return False
    if isinstance(value, int) and not isinstance(value, bool):
        return bool(value)
    raise ScimError(400, f"{attribute} must be a boolean", "invalidValue")


def _active_from_value_object(value) -> bool | None:
    """Pull ``active`` out of a pathless op's ``value`` object, if present.

    The key is matched case-insensitively for the same reason ``op`` is folded:
    the attribute name's case is part of the same UNVERIFIED-shape problem.
    Any OTHER key in the object is ignored, not rejected -- a pathless replace
    carrying ``{"displayName": ..., "active": false}`` is a legitimate
    multi-attribute op whose ``active`` half we honor and whose profile half is
    the PUT path's job.
    """
    if not isinstance(value, dict):
        return None
    for key, raw in value.items():
        if isinstance(key, str) and key.casefold() == "active":
            return _coerce_bool(raw, "active")
    return None


def parse_active_operations(body) -> bool | None:
    """The requested final ``active`` state, or ``None`` for "no change".

    ``None`` -- not ``False`` -- is the "nothing to do" answer, and the
    distinction is the whole point: a PATCH touching only unmodeled attributes
    must answer ``200`` with the resource UNCHANGED, whereas conflating it with
    ``False`` would deactivate a user (and fan out a revocation sweep) because
    an IdP updated their nickname.

    Later operations win when several touch ``active``, matching the RFC's
    sequential-application semantics.

    A ``remove`` on ``active`` is treated as "set it to false": RFC 7643 defines
    ``active`` with a default of true but removal of a boolean is the closest
    thing an IdP has to clearing it, and the fail-closed reading of "this user's
    active flag is gone" is that they are not active.
    """
    result: bool | None = None
    for operation in iter_operations(body):
        op, path = validate_operation(operation)

        if path is not None:
            if _normalize_attribute_path(path) != "active":
                # An attribute we do not model: tolerated, no-op.
                continue
            if op == "remove":
                result = False
            else:
                result = _coerce_bool(operation.get("value"), "active")
            continue

        # Pathless add/replace: the value is an object of attributes. (A
        # pathless remove already raised noTarget in validate_operation.)
        from_object = _active_from_value_object(operation.get("value"))
        if from_object is not None:
            result = from_object

    return result


def _normalize_attribute_path(path: str) -> str:
    """Strip a core-schema URN prefix and fold case, so
    ``urn:ietf:params:scim:schemas:core:2.0:User:active`` and ``Active`` both
    read as ``active``.

    Only the simple-attribute form is normalized. A filtered or sub-attribute
    path (``members[value eq "x"]``, ``name.givenName``) is returned folded but
    otherwise intact, so it simply fails to equal ``"active"`` and is treated
    as an attribute we do not model -- which is the correct no-op answer here.
    Task 7's member parser does its own richer path handling.
    """
    candidate = path.strip()
    prefix = "urn:ietf:params:scim:schemas:core:2.0:user:"
    if candidate.casefold().startswith(prefix):
        candidate = candidate[len(prefix) :]
    return candidate.casefold()


# --- the members half (Task 7) ----------------------------------------------

MEMBERS_ATTRIBUTE = "members"
GROUP_SCHEMA_PREFIX = "urn:ietf:params:scim:schemas:core:2.0:group:"

#: ``members[value eq "<id>"]`` / ``members[value eq '<id>']``, whitespace
#: tolerant, with an optional ``.value`` sub-attribute tail.
_MEMBER_FILTER_PATH = re.compile(
    r'^\s*members\s*\[\s*value\s+eq\s+(?P<q>["\'])(?P<id>[^"\']*)(?P=q)\s*\]'
    r"(?:\s*\.\s*value\s*)?$",
    re.IGNORECASE,
)
#: A bracketed ``members`` path we could NOT parse -- ``invalidPath``, never
#: ignored. See the module docstring on why this check precedes the full-clear.
_MEMBER_BRACKET_PATH = re.compile(r"^\s*members\s*\[", re.IGNORECASE)


class MemberOps:
    """The net membership intent of one PatchOp request.

    ``replaced is None`` means "no absolute membership was stated"; a tuple
    (including the empty tuple) means "membership is EXACTLY this", and any
    ``added``/``removed`` recorded before it were discarded.
    """

    __slots__ = ("added", "removed", "replaced")

    def __init__(self, added=(), removed=(), replaced=None):
        self.added = tuple(added)
        self.removed = tuple(removed)
        self.replaced = None if replaced is None else tuple(replaced)

    def __eq__(self, other):
        return (
            isinstance(other, MemberOps)
            and self.added == other.added
            and self.removed == other.removed
            and self.replaced == other.replaced
        )

    def __repr__(self):  # pragma: no cover - debugging aid
        return f"MemberOps(added={self.added}, removed={self.removed}, replaced={self.replaced})"

    @property
    def is_empty(self) -> bool:
        return not self.added and not self.removed and self.replaced is None


def _without_group_schema(name: str) -> str:
    """Drop the Group schema URN from an attribute path; schema URNs are case-insensitive."""
    candidate = name.strip()
    if candidate.casefold().startswith(GROUP_SCHEMA_PREFIX):
        return candidate[len(GROUP_SCHEMA_PREFIX) :]
    return candidate


def _member_id(entry) -> str:
    """One member id from a ``members`` value entry. Never returns a non-string.

    An int id is rejected rather than coerced: JumpCloud's own requirement is
    that ids are strings, and coercing here would let ``12345`` round-trip and
    then fail to match any stored ``scim_id`` -- a silent membership no-op.
    """
    if isinstance(entry, str):
        candidate = entry
    elif isinstance(entry, dict):
        candidate = entry.get("value")
    else:
        raise ScimError(400, "member entry must be an object or a string", "invalidValue")
    if not isinstance(candidate, str) or not candidate.strip():
        raise ScimError(400, "member entry requires a non-empty string 'value'", "invalidValue")
    return candidate.strip()


def _member_ids_from_value(value) -> list[str]:
    """Normalize an operation ``value`` into a list of member ids.

    Accepts a list of objects, a list of bare strings, a single object, or a
    pathless ``{"members": [...]}`` wrapper.
    """
    if isinstance(value, dict):
        for key in value:
            if isinstance(key, str) and _without_group_schema(key).casefold() == MEMBERS_ATTRIBUTE:
                return _member_ids_from_value(value[key])
        # A single {"value": id} object rather than a one-element list.
        return [_member_id(value)]
    if isinstance(value, list):
        return [_member_id(entry) for entry in value]
    raise ScimError(400, "members value must be an array or an object", "invalidValue")


def _targets_members(path, value) -> bool:
    """Does this operation concern ``members`` at all?"""
    if isinstance(path, str) and path.strip():
        head = path.strip().split("[", 1)[0].strip()
        return head.casefold() == MEMBERS_ATTRIBUTE
    # Pathless: the value object names the attribute.
    return isinstance(value, dict) and any(
        isinstance(key, str) and _without_group_schema(key).casefold() == MEMBERS_ATTRIBUTE for key in value
    )


def _dedupe(ids) -> list[str]:
    """Order-preserving dedupe -- membership is a set, but a stable order makes
    the audit detail legible and the tests deterministic."""
    seen: set[str] = set()
    result: list[str] = []
    for member_id in ids:
        if member_id not in seen:
            seen.add(member_id)
            result.append(member_id)
    return result


def parse_member_operations(operations) -> MemberOps:
    """Fold a PatchOp ``Operations`` array into one :class:`MemberOps`.

    Takes the ``Operations`` LIST, not the whole body: the router validates the
    envelope with :func:`iter_operations` and hands the list here. That split is
    deliberate -- ``iter_operations`` rejects an EMPTY ``Operations`` list (the
    RFC requires the body to carry one), whereas this function must answer an
    empty :class:`MemberOps` for an empty list so a PATCH touching only
    unmodeled attributes folds to "no membership change" rather than an error.

    Later operations win over earlier ones for the same id, and a ``replace``
    discards everything staged before it (it states absolute membership).
    """
    if not isinstance(operations, list):
        raise ScimError(400, "Operations must be an array", "invalidSyntax")

    added: list[str] = []
    removed: list[str] = []
    replaced: list[str] | None = None

    for operation in operations:
        if not isinstance(operation, dict):
            # Checked here rather than deferred to validate_operation: a bare
            # string in the list has no .get, so the shared helper would raise
            # AttributeError (a 500) instead of an RFC error body.
            raise ScimError(400, "each operation must be an object", "invalidSyntax")

        # The shared helper owns op case-folding, the closed op vocabulary and
        # the pathless-remove -> noTarget rule, so the two halves of this module
        # cannot disagree about the same malformed body.
        op, path = validate_operation(operation)
        if path is not None:
            path = _without_group_schema(path)

        has_value = "value" in operation
        value = operation.get("value")

        if op == "remove":
            # validate_operation already guaranteed a non-blank path here.
            filter_match = _MEMBER_FILTER_PATH.match(path)
            if filter_match is not None:
                # Shape 2.
                member_id = filter_match.group("id").strip()
                if not member_id:
                    raise ScimError(400, "member filter names an empty id", "invalidValue")
                removed.append(member_id)
                added = [i for i in added if i != member_id]
                continue
            if _MEMBER_BRACKET_PATH.match(path):
                # A members[...] path we could not parse. Raising is mandatory:
                # ignoring it would leave a removed user's access in place, and
                # this MUST precede the full-clear branch below (see docstring).
                raise ScimError(400, "unsupported member filter in 'path'", "invalidPath")
            if not _targets_members(path, value):
                continue  # Some other attribute; SCIM tolerance.
            if has_value:
                # Shape 3.
                ids = _dedupe(_member_ids_from_value(value))
                removed.extend(ids)
                added = [i for i in added if i not in set(ids)]
            else:
                # Bare `path: "members"` with no value: RFC 7644 3.5.2 says
                # remove the attribute and ALL values. Modeled as
                # replace-with-empty so the caller revokes every member, never
                # as a no-op.
                replaced = []
                added = []
                removed = []
            continue

        if not _targets_members(path, value):
            continue  # displayName / externalId / unmodeled: ignore.

        if not has_value:
            raise ScimError(400, f"'{op}' on members requires a 'value'", "invalidValue")
        ids = _dedupe(_member_ids_from_value(value))

        if op == "replace":
            # Absolute membership: discard everything staged before it.
            replaced = ids
            added = []
            removed = []
        else:  # add
            added.extend(ids)
            removed = [i for i in removed if i not in set(ids)]

    return MemberOps(added=_dedupe(added), removed=_dedupe(removed), replaced=replaced)


# --- the modelled profile attributes -----------------------------------------

_USER_SCHEMA_PREFIX = "urn:ietf:params:scim:schemas:core:2.0:user:"

#: ``emails``, ``emails.value``, ``emails[type eq "work"]`` and ``emails[primary eq true].value``.
_EMAIL_PATH = re.compile(
    r"^emails(?:\[\s*(?P<attr>type|primary)\s+eq\s+(?P<q>[\"']?)(?P<match>\w+)(?P=q)\s*\])?(?P<sub>\.value)?$"
)

_USER_PATHS = {
    "username": "user_name",
    "displayname": "display_name",
    "externalid": "external_id",
    "name.givenname": "given_name",
    "name.familyname": "family_name",
}


def _attribute_changes(body, schema_prefix: str):
    """``(op, path, value)`` for every attribute one PatchOp body names.

    A pathless value object is split into one change per key, so both forms go
    through the same code. Paths are case-folded, without the schema URN.
    """
    for operation in iter_operations(body):
        op, path = validate_operation(operation)
        value = operation.get("value")
        if path is not None:
            pairs = [(path, value)]
        elif isinstance(value, dict):
            pairs = [(key, raw) for key, raw in value.items() if isinstance(key, str)]
        else:
            continue
        for name, raw in pairs:
            folded = name.strip().casefold()
            if folded.startswith(schema_prefix):
                folded = folded[len(schema_prefix) :]
            yield op, folded, raw


def _text(value, attribute: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ScimError(400, f"{attribute} must be a non-empty string", "invalidValue")
    return value.strip()


def _optional(op: str, value, attribute: str) -> str | None:
    if op == "remove" or value is None:
        return None
    if not isinstance(value, str):
        raise ScimError(400, f"{attribute} must be a string", "invalidValue")
    return value.strip() or None


def _email_from(value) -> str:
    """One address from a string, a ``{"value": ...}`` object or a list of them (the primary one wins)."""
    if isinstance(value, list):
        entries = [entry for entry in value if isinstance(entry, dict)]
        primary = [e for e in entries if str(e.get("primary")).casefold() == "true"]
        value = next((e.get("value") for e in [*primary, *entries] if e.get("value")), None)
    elif isinstance(value, dict):
        value = value.get("value")
    return _text(value, "emails")


def _identity_entries(value) -> list[dict]:
    """The entries of an added ``emails`` value which may be the identity address: primary or work ones."""
    entries = value if isinstance(value, list) else [value]
    return [
        entry
        for entry in entries
        if isinstance(entry, dict)
        and (str(entry.get("primary")).casefold() == "true" or str(entry.get("type")).casefold() == "work")
    ]


def parse_user_attribute_operations(body) -> dict:
    """The modelled User attributes a PatchOp body changes, keyed by store name.

    ``active`` is :func:`parse_active_operations`' job. Unmodelled attributes are
    ignored, as are non-work email entries (an ``add`` to ``emails`` counts only
    with an entry marked primary or work). Removing ``userName`` or the address
    is ignored too: a user row cannot be without them. Later operations win.
    """
    changes: dict = {}
    for op, path, value in _attribute_changes(body, _USER_SCHEMA_PREFIX):
        email = _EMAIL_PATH.match(path)
        if email is not None:
            selector = (email.group("attr"), email.group("match"))
            if op != "remove" and selector in {(None, None), ("type", "work"), ("primary", "true")}:
                if op == "add" and selector == (None, None):
                    value = _identity_entries(value)
                    if not value:
                        continue
                changes["email"] = _email_from(value)
        elif path == "name":
            if op == "remove":
                changes.update(given_name=None, family_name=None)
            elif isinstance(value, dict):
                for key, raw in value.items():
                    attribute = _USER_PATHS.get(f"name.{str(key).casefold()}")
                    if attribute:
                        changes[attribute] = _optional(op, raw, attribute)
            else:
                raise ScimError(400, "name must be an object", "invalidValue")
        elif path in _USER_PATHS:
            attribute = _USER_PATHS[path]
            if attribute != "user_name":
                changes[attribute] = _optional(op, value, attribute)
            elif op != "remove":
                changes[attribute] = _text(value, "userName")
    return changes


def parse_group_attribute_operations(body) -> dict:
    """The Group attributes (not ``members``) a PatchOp body changes, keyed by store name."""
    changes: dict = {}
    for op, path, value in _attribute_changes(body, GROUP_SCHEMA_PREFIX):
        if path == "displayname" and op != "remove":
            changes["display_name"] = _text(value, "displayName")
        elif path == "externalid":
            changes["external_id"] = _optional(op, value, "externalId")
    return changes
