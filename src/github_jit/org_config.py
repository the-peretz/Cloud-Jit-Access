"""Pure parsers for the GitHub organization and App lists.

``GITHUB_ORGANIZATIONS`` is ``"<id>:<login>,<id>:<login>"`` and
``GITHUB_APPS`` is ``"<org_id>:<app_id>:<secret_arn>,..."``. This module
takes raw strings and reads no environment: each entrypoint subscripts its
own env var literally and hands the value here, so the terraform env pins
keep deriving requirements from the handler files. Stdlib only.

Parsing is strict. Only surrounding whitespace on the whole value is
stripped; inner whitespace, an empty entry (a trailing comma) or a
duplicate fails fast. The first organization is the primary one and list
order is the sync order.
"""

import functools
import re
import types
from collections.abc import Mapping
from dataclasses import dataclass

_ID = re.compile(r"[0-9]+")
_LOGIN = re.compile(r"[A-Za-z0-9](?:-?[A-Za-z0-9]){0,38}")
_ARN = re.compile(r"arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:.+")


class OrgConfigError(ValueError):
    """A malformed list. Names the field and entry index, never an ARN."""


@dataclass(frozen=True)
class GitHubOrganization:
    organization_id: str
    login: str


@dataclass(frozen=True)
class GitHubApp:
    organization_id: str
    app_id: str
    secret_arn: str

    def __repr__(self) -> str:
        return f"GitHubApp(organization_id={self.organization_id!r}, app_id={self.app_id!r})"


@dataclass(frozen=True)
class OrganizationConfig:
    organizations: tuple[GitHubOrganization, ...]

    @property
    def primary(self) -> GitHubOrganization:
        return self.organizations[0]

    @property
    def ids(self) -> tuple[str, ...]:
        return tuple(o.organization_id for o in self.organizations)

    def __contains__(self, organization_id: object) -> bool:
        return organization_id in self.ids

    def login_for(self, organization_id: str) -> str | None:
        for org in self.organizations:
            if org.organization_id == organization_id:
                return org.login
        return None

    def __len__(self) -> int:
        return len(self.organizations)


def _entries(raw: str, field: str) -> list[str]:
    value = raw.strip()
    if not value:
        raise OrgConfigError(f"{field} is empty")
    entries = value.split(",")
    for index, entry in enumerate(entries):
        if not entry:
            raise OrgConfigError(f"{field} entry {index} is empty")
    return entries


@functools.lru_cache(maxsize=None)
def parse_organizations(raw: str) -> OrganizationConfig:
    orgs: list[GitHubOrganization] = []
    for index, entry in enumerate(_entries(raw, "GITHUB_ORGANIZATIONS")):
        parts = entry.split(":", 1)
        if len(parts) != 2:
            raise OrgConfigError(f"GITHUB_ORGANIZATIONS entry {index} is not <id>:<login>")
        org_id, login = parts
        if not _ID.fullmatch(org_id):
            raise OrgConfigError(f"GITHUB_ORGANIZATIONS entry {index} has a non-numeric organization id")
        if not _LOGIN.fullmatch(login):
            raise OrgConfigError(f"GITHUB_ORGANIZATIONS entry {index} has an invalid login")
        orgs.append(GitHubOrganization(org_id, login))
    if len({o.organization_id for o in orgs}) != len(orgs):
        raise OrgConfigError("GITHUB_ORGANIZATIONS repeats an organization id")
    if len({o.login.casefold() for o in orgs}) != len(orgs):
        raise OrgConfigError("GITHUB_ORGANIZATIONS repeats a login")
    return OrganizationConfig(tuple(orgs))


def parse_apps(raw: str, *, organizations: OrganizationConfig) -> Mapping[str, GitHubApp]:
    apps: dict[str, GitHubApp] = {}
    for index, entry in enumerate(_entries(raw, "GITHUB_APPS")):
        parts = entry.split(":", 2)
        if len(parts) != 3:
            raise OrgConfigError(f"GITHUB_APPS entry {index} is not <org_id>:<app_id>:<secret_arn>")
        org_id, app_id, arn = parts
        if org_id not in organizations:
            raise OrgConfigError(f"GITHUB_APPS entry {index} names an organization that is not configured")
        if org_id in apps:
            raise OrgConfigError(f"GITHUB_APPS entry {index} repeats an organization")
        if not _ID.fullmatch(app_id):
            raise OrgConfigError(f"GITHUB_APPS entry {index} has a non-numeric app id")
        if not _ARN.fullmatch(arn):
            raise OrgConfigError(f"GITHUB_APPS entry {index} has an invalid secret ARN")
        apps[org_id] = GitHubApp(org_id, app_id, arn)
    return types.MappingProxyType(apps)
