class ProviderCredentialsMissing(Exception):
    def __init__(self, provider: str, what: str) -> None:
        self.provider = provider
        self.what = what
        self.error_code = None
        super().__init__(provider, what)


class ProviderMisconfigured(Exception):
    def __init__(self, provider: str, what: str) -> None:
        self.provider = provider
        self.what = what
        self.error_code = None
        super().__init__(provider, what)


class ProviderOperationFailed(Exception):
    def __init__(self, provider: str, operation: str, error_class: str, error_code: str | None) -> None:
        self.provider = provider
        self.operation = operation
        self.error_class = error_class
        self.error_code = error_code
        super().__init__(provider, operation, error_class, error_code)
