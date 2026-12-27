"""Budget-gated config reads for main's synchronous Slack listeners.

Every read goes through the bounded interaction resource, and each one checks
the request's shared Deadline first. A read the budget cannot admit raises
InteractionBudgetExhausted instead of starting a call that would overrun.
"""

from src.security.deadline import Deadline, attempt_fits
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
