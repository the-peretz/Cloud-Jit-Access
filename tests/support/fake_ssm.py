"""A counting fake SSM client for credential-cache and rotation tests."""

from __future__ import annotations


class FakeSsm:
    """Stands in for ``boto3.client("ssm", ...)``.

    ``values`` maps a parameter name to its current value (settable between
    reads to simulate a rotation); ``calls`` counts ``get_parameter`` calls per
    name; ``error``, when set, is raised from every ``get_parameter``.
    """

    def __init__(self, values: dict[str, str] | None = None, error: Exception | None = None):
        self.values: dict[str, str] = dict(values or {})
        self.calls: dict[str, int] = {}
        self.error = error

    def __call__(self, service, **kwargs):
        assert service == "ssm"
        return self

    def get_parameter(self, Name, WithDecryption=False):  # noqa: N803
        self.calls[Name] = self.calls.get(Name, 0) + 1
        if self.error is not None:
            raise self.error
        return {"Parameter": {"Value": self.values[Name]}}
