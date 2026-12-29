"""The GitHub MCP tool contract, shared by the API's stub tools and the trusted boundary's real ones.

Leaf module: no first-party imports, so both servers publish identical ``inputSchema`` and
``outputSchema``. ``typing_extensions.TypedDict`` (not stdlib) is required for the nested
result types: pydantic rejects stdlib ``TypedDict`` on Python < 3.12 (the local venv is 3.11; Lambda is
3.12, but keep it so the tests and the image agree).
"""

from typing import Mapping, Optional

from typing_extensions import NotRequired, TypedDict

LIST_REPOSITORIES = "list_github_repositories"
REQUEST_ACCESS = "request_github_access"
LIST_MY_REQUESTS = "list_my_github_requests"
GET_REQUEST_STATUS = "get_github_request_status"
LIST_TEAMS = "list_github_teams"
REQUEST_TEAM_ACCESS = "request_github_team_access"

TEAM_TOOL_NAMES = frozenset({LIST_TEAMS, REQUEST_TEAM_ACCESS})
TOOL_NAMES = frozenset({LIST_REPOSITORIES, REQUEST_ACCESS, LIST_MY_REQUESTS, GET_REQUEST_STATUS}) | TEAM_TOOL_NAMES

REQUIRES_PERSON_MESSAGE = (
    "github_requires_person: GitHub repository access can be requested only by a person signed in "
    "with OAuth (for example claude mcp add with OAuth). API keys cannot request it."
)
TEAM_REQUIRES_PERSON_MESSAGE = (
    "github_requires_person: GitHub team membership can be requested only by a person signed in "
    "with OAuth (for example claude mcp add with OAuth). API keys cannot request it."
)
# The history tools show both kinds, so their text names neither and does not depend on a flag.
HISTORY_REQUIRES_PERSON_MESSAGE = (
    "github_requires_person: GitHub access requests can be viewed only by a person signed in "
    "with OAuth (for example claude mcp add with OAuth). API keys cannot view them."
)
UNAVAILABLE_MESSAGE = "github_mcp_unavailable: try again"


def requires_person_message(tool_name: str) -> str:
    """The refusal a caller that is not a person gets from ``tool_name``."""
    if tool_name in TEAM_TOOL_NAMES:
        return TEAM_REQUIRES_PERSON_MESSAGE
    if tool_name in (LIST_MY_REQUESTS, GET_REQUEST_STATUS):
        return HISTORY_REQUIRES_PERSON_MESSAGE
    return REQUIRES_PERSON_MESSAGE


class GitHubRepositoryEntry(TypedDict):
    repository_id: str
    name: str
    organization: str


class ListGitHubRepositoriesResult(TypedDict):
    repositories: list[GitHubRepositoryEntry]
    count: int
    truncated: bool


class GitHubRequestResult(TypedDict):
    request_id: str
    status: str
    organization: str
    repository: str
    role: str
    github_login: str
    requested_duration_hours: int
    replayed: bool
    hint: NotRequired[str]


class GitHubTeamEntry(TypedDict):
    team_id: str
    name: str
    slug: str


class ListGitHubTeamsResult(TypedDict):
    teams: list[GitHubTeamEntry]
    count: int
    truncated: bool


class GitHubTeamRequestResult(TypedDict):
    request_id: str
    status: str
    organization: str
    team: str
    team_id: str
    grant_mode: str
    github_login: str
    requested_duration_hours: Optional[int]
    replayed: bool
    hint: NotRequired[str]


# One flat type for both kinds. A union return would be wrapped as ``{"result": ...}``.
class MyGitHubRequestEntry(TypedDict):
    request_id: str
    organization_id: str
    organization_login: Optional[str]
    repository_id: NotRequired[str]
    repository_name: NotRequired[Optional[str]]
    role: NotRequired[str]
    status: str
    status_reason: Optional[str]
    source: str
    requested_at: str
    requested_duration_hours: Optional[int]
    approved_duration_hours: Optional[int]
    expires_at: Optional[str]
    # Team entries only.
    target_kind: NotRequired[str]
    team_id: NotRequired[str]
    team_name: NotRequired[Optional[str]]
    grant_mode: NotRequired[str]


class MyGitHubRequestsResult(TypedDict):
    requests: list[MyGitHubRequestEntry]
    count: int
    truncated: bool


DESCRIPTIONS: Mapping[str, str] = {
    LIST_REPOSITORIES: (
        "List the GitHub repositories you can request access to (writable, non-archived only; "
        "at most 200). Call this first, then request_github_access.\n\n"
        "Args:\n"
        "    organization: Optional. A GitHub organization login to restrict the list to.\n"
        "    query: Optional. Text to match against repository names.\n\n"
        "Returns:\n"
        "    repositories (repository_id, name, organization), count, and truncated.\n\n"
        "Example:\n"
        '    list_github_repositories(organization="example-org", query="payments")'
    ),
    REQUEST_ACCESS: (
        "Request time-limited access to one GitHub repository, for your own GitHub login.\n\n"
        "Needs a person's own OAuth sign-in (not an API key or agent token). The request waits "
        "for a Slack approval unless you are an approver; poll get_github_request_status "
        "afterwards. This never grants access directly.\n\n"
        "Args:\n"
        '    repository: "owner/name" or the numeric repository id (see list_github_repositories).\n'
        "    role: The GitHub repository role to request.\n"
        "    justification: A specific business reason, 1 to 1000 characters; shown to the approver.\n"
        "    duration_hours: Optional. Whole hours of access; omit for the default.\n\n"
        "Returns:\n"
        "    request_id, status, organization, repository, role, github_login, "
        "requested_duration_hours, and replayed (true when an identical recent request was reused).\n\n"
        "Example:\n"
        '    request_github_access(repository="example-org/payments", role="read", '
        'justification="Investigating alert #4821")'
    ),
    LIST_MY_REQUESTS: (
        "List your own recent GitHub access requests, newest first.\n\n"
        "Args:\n"
        "    limit: Optional. How many to return, 1 to 50 (default 20).\n\n"
        "Returns:\n"
        "    requests, count, and truncated. A team membership entry has target_kind, team_id, "
        "team_name and grant_mode instead of the repository fields.\n\n"
        "Example:\n"
        "    list_my_github_requests(limit=10)"
    ),
    GET_REQUEST_STATUS: (
        "Get the current status of one of your GitHub access requests.\n\n"
        "Args:\n"
        "    request_id: The request_id returned by request_github_access or "
        "request_github_team_access.\n\n"
        "Returns:\n"
        "    One request entry. An unknown id and someone else's id give the same not-found answer.\n\n"
        "Example:\n"
        '    get_github_request_status(request_id="ghi-123")'
    ),
    LIST_TEAMS: (
        "List the GitHub teams you can request membership of (at most 200). Call this first, then "
        "request_github_team_access.\n\n"
        "Args:\n"
        "    query: Optional. Text to match against team names.\n\n"
        "Returns:\n"
        "    teams (team_id, name, slug), count, and truncated.\n\n"
        "Example:\n"
        '    list_github_teams(query="payments")'
    ),
    REQUEST_TEAM_ACCESS: (
        "Request membership of one GitHub team, for your own GitHub login.\n\n"
        "Needs a person's own OAuth sign-in (not an API key or agent token). Every team request "
        "made here waits for another person's approval in Slack, approvers included; poll "
        "get_github_request_status afterwards. This never grants access directly.\n\n"
        "Args:\n"
        "    team: The team id, slug or exact name (see list_github_teams).\n"
        "    justification: A specific business reason, 1 to 1000 characters; shown to the approver.\n"
        "    duration_hours: Optional. Whole hours of membership, 1 to 168; omit for the default.\n"
        "    permanent: Optional. True asks for membership with no end; not with duration_hours.\n\n"
        "Returns:\n"
        "    request_id, status, organization, team, team_id, grant_mode, github_login, "
        "requested_duration_hours (null when permanent), and replayed (true when an identical recent "
        "request was reused).\n\n"
        "Example:\n"
        '    request_github_team_access(team="payments", justification="Joining the on-call rota", '
        "duration_hours=8)"
    ),
}
