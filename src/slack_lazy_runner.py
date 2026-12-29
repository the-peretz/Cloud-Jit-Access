"""AWS Lambda lazy runner that lets Bolt listener failures reach AWS retries."""

import logging
from typing import Callable

import boto3
from slack_bolt.adapter.aws_lambda.lazy_listener_runner import (
    LambdaLazyListenerRunner,
)
from slack_bolt.kwargs_injection import build_required_kwargs
from slack_bolt.request import BoltRequest
from slack_bolt.util.utils import get_arg_names_of_callable

from src.security.deadline import (
    INVOKE_WORST_CASE_SECONDS,
    Deadline,
    ack_client_config,
    deadline_from_context,
    is_retryable,
)

logger = logging.getLogger(__name__)


class _OneRetryInvoker:
    """Delegates to a Lambda client, retrying one failed invoke when, and only
    when, src.security.deadline.is_retryable says a second attempt could
    succeed AND the request's Deadline still fits one bounded attempt. The
    original error is raised otherwise. Payload, FunctionName and InvocationType
    pass through untouched. With no deadline (direct callers outside a request)
    the budget is a fresh one, so the retry is allowed as it always was."""

    def __init__(self, client, deadline: Deadline | None = None):
        self._client = client
        self._deadline = deadline

    def with_deadline(self, deadline: Deadline | None) -> "_OneRetryInvoker":
        return _OneRetryInvoker(self._client, deadline)

    def invoke(self, **kwargs):
        try:
            return self._client.invoke(**kwargs)
        except Exception as exc:
            deadline = self._deadline if self._deadline is not None else Deadline.start()
            if not is_retryable(exc) or not deadline.allows(INVOKE_WORST_CASE_SECONDS):
                raise
            logger.warning("enqueue invoke retrying exception_class=%s", type(exc).__name__)
            return self._client.invoke(**kwargs)

    def __getattr__(self, name):
        return getattr(self._client, name)


def build_enqueue_client():
    """The Lambda client that enqueues lazy listeners (an Event self-invoke).
    Bounded and retry-free: a failed enqueue surfaces to the caller instead of
    riding botocore's default retry schedule inside the ack budget."""
    return boto3.client("lambda", config=ack_client_config())


class PropagatingLambdaLazyListenerRunner(LambdaLazyListenerRunner):
    """Preserve Lambda self-invocation while propagating lazy listener errors.

    This matches the argument injection used by slack-bolt 1.31.0 without its
    ``build_runnable_function`` exception wrapper. The surrounding Bolt app
    converts the exception to a 500 response, which ``src.app.lambda_handler``
    turns into a failed async Lambda invocation for AWS retry/backoff.
    """

    def prime(self) -> None:
        if self.lambda_client is None:
            self.lambda_client = _OneRetryInvoker(build_enqueue_client())

    def start(self, function: Callable[..., None], request: BoltRequest) -> None:
        # Bolt's inherited start() builds boto3.client("lambda") with default
        # retries when lambda_client is None; preparing it here keeps the
        # payload and alias handling of the inherited implementation unchanged.
        self.prime()
        primed = self.lambda_client
        if not isinstance(primed, _OneRetryInvoker):
            super().start(function, request)
            return
        # One shared invoker, bound to this request's budget for this call only.
        # Lambda runs one request per container at a time, and start() is synchronous.
        self.lambda_client = primed.with_deadline(deadline_from_context(request.context))
        try:
            super().start(function, request)
        finally:
            self.lambda_client = primed

    def run(self, function: Callable[..., None], request: BoltRequest) -> None:
        function(
            **build_required_kwargs(
                logger=self.logger,
                required_arg_names=get_arg_names_of_callable(function),
                request=request,
                response=None,
                this_func=function,
            )
        )
