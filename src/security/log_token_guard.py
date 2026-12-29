"""Keep request-controlled text from spelling an alarm token in a log line.

The SCIM metric filters (alarms.tf) are substring matches on lines that begin
``cloud_access.scim.<event> <field>=``. Anonymous routes served inside the
boundary (``/oauth/*``, a refused ``/scim`` request, ...) log raw query, form and
path values, so an attacker could write the phrase into the log group: suppress
the "no SCIM traffic" alarm, or forge a lost-event page. Suffix anchoring cannot
stop a free-form echo, so the namespace is neutralised centrally instead.

``TokenNamespaceGuard`` is installed on every root HANDLER (a handler-level
filter sees records from every logger; a logger-level one does not). A record is
left alone only when the dedicated emitter marked it with ``ALARM_TOKEN_EXTRA``;
any other record has ``cloud_access.scim.`` rewritten to ``cloud_access_scim_`` in
its rendered message and its traceback text.

Lean on purpose (stdlib only): it is imported by the boundary and the revoke
worker, and the terraform import-closure pins walk every first-party import.
"""

from __future__ import annotations

import logging

NAMESPACE = "cloud_access.scim."
NEUTRALISED = "cloud_access_scim_"
MARK_ATTRIBUTE = "scim_alarm_token"
UNRENDERABLE_MESSAGE = "log record could not be rendered safely"
#: ``logger.info(..., extra=ALARM_TOKEN_EXTRA)`` -- only the dedicated emitters.
ALARM_TOKEN_EXTRA = {MARK_ATTRIBUTE: True}


class TokenNamespaceGuard(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # logging runs filters outside its own error handling, so an exception here would crash the caller's
        # log call. Fall back to a fixed text that cannot contain the namespace; never let the record through raw.
        try:
            self._neutralise(record)
        except Exception:
            record.msg = UNRENDERABLE_MESSAGE
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return True

    @staticmethod
    def _neutralise(record: logging.LogRecord) -> None:
        if getattr(record, MARK_ATTRIBUTE, False) is not True:
            try:
                text = record.getMessage()
            except Exception:
                # A malformed format/args pair: log it in a safe, fixed form.
                text = str(record.msg)
            if NAMESPACE in text or NAMESPACE in str(record.msg):
                record.msg = text.replace(NAMESPACE, NEUTRALISED)
                record.args = ()
        # A traceback can quote request-controlled text, marked record or not.
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text and NAMESPACE in record.exc_text:
            record.exc_text = record.exc_text.replace(NAMESPACE, NEUTRALISED)
        if isinstance(record.stack_info, str) and NAMESPACE in record.stack_info:
            record.stack_info = record.stack_info.replace(NAMESPACE, NEUTRALISED)


def install_token_namespace_guard() -> None:
    """Attach the guard to every handler on the root logger (idempotent).

    Call AFTER ``logging.basicConfig``: awslambdaric's pre-installed handler is
    the one that ships to CloudWatch in Lambda.
    """
    for handler in logging.getLogger().handlers:
        if not any(isinstance(f, TokenNamespaceGuard) for f in handler.filters):
            handler.addFilter(TokenNamespaceGuard())
