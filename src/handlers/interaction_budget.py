"""Budget-gated config reads for main's synchronous Slack listeners.

Every read goes through the bounded interaction resource, and each one checks
the request's shared Deadline first. A read the budget cannot admit raises
InteractionBudgetExhausted instead of starting a call that would overrun.
"""

from src.security.deadline import ACK_ATTEMPT_WORST_CASE_SECONDS, Deadline, attempt_fits
from src.services.dynamo import get_config_value, get_interaction_dynamodb


class InteractionBudgetExhausted(RuntimeError):
    """The shared request budget cannot fit one more bounded attempt."""


def bounded_config_reader(deadline: Deadline, read=None):
    """A config reader gated on ``deadline``. ``read`` is the caller's own reader
    (defaults to this module's), so callers keep the seam they already use."""
    delegate = read or get_config_value

    def bounded_read(key: str, *, consistent: bool = False):
        if not attempt_fits(deadline):
            raise InteractionBudgetExhausted(key)
        return delegate(key, consistent=consistent, dynamodb_resource=get_interaction_dynamodb())

    return bounded_read


class GatedResource:
    """The bounded interaction resource, with every ``Table()`` gated on the Deadline.

    Installed over the default-resource readers (``dynamo.default_resource_override``)
    so a chain of reads this module does not control (account row, ruleset, SCIM)
    stops starting new calls once the budget cannot fit one more.
    """

    def __init__(self, deadline: Deadline, resource=None):
        self._deadline = deadline
        self._resource = resource if resource is not None else get_interaction_dynamodb()

    def Table(self, name: str):
        if not attempt_fits(self._deadline):
            raise InteractionBudgetExhausted(name)
        return self._resource.Table(name)

    def batch_get_item(self, **kwargs):
        if not attempt_fits(self._deadline):
            raise InteractionBudgetExhausted("batch_get_item")
        return self._resource.batch_get_item(**kwargs)

    def wait_fits(self, seconds: float) -> bool:
        """Whether sleeping ``seconds`` still leaves room for one more bounded attempt."""
        return self._deadline.allows(seconds + ACK_ATTEMPT_WORST_CASE_SECONDS)

    def __getattr__(self, name: str):
        return getattr(self._resource, name)
