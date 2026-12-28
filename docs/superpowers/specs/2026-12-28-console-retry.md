# Reliable console list retries

On Requests, Explorer, Audit and both Home lists, Try again must repeat the failed operation. An initial or background failure refreshes the list. A failed Load more retries the same opaque continuation token, even when earlier pages are empty. Preserve cached rows, filters, identity recovery, admin gates and the single retry control. Keep the API, polling and successful pagination unchanged.
