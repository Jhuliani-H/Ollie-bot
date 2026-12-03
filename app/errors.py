"""Error codes, their user-facing messages, and the API error exception.

Where this sits: shared by the API (main.py), the pipeline and the database.
Every error the API returns has the shape
``{"error": {"code": "...", "message": "..."}}``.

Why codes instead of exception messages: exception text (for example from
the email library) can contain pieces of the email. We store and return only
a fixed code, and the message comes from the table below.
"""

from app.models import ErrorDetail

ERROR_MESSAGES: dict[str, str] = {
    # Problems with the request (HTTP 4xx)
    "invalid_request": "The request is missing a field or has an invalid one.",
    "unsupported_file_type": "Please upload a single .eml file.",
    "file_too_large": "The file is larger than the upload limit.",
    "empty_file": "The file is empty.",
    "not_found": "Nothing exists at this address.",
    "method_not_allowed": "This HTTP method is not allowed here.",
    "unauthorized": "A valid API token is required.",
    "too_busy": "Several emails are already being analyzed. Please try again in a minute.",
    # Why an analysis ended with status "failed"
    "not_an_email": "The file does not look like an email.",
    "too_complex": "The email's structure is nested too deeply to analyze safely.",
    "llm_unavailable": "The AI judge could not be reached. Check that the LLM provider is running and configured.",
    "judge_invalid_output": "The AI judge returned an invalid answer twice, so no report was produced.",
    "interrupted": "The server stopped before this analysis finished. Please upload the email again.",
    "internal_error": "Something went wrong on the server.",
}


def error_detail(code: str, message: str | None = None) -> ErrorDetail:
    """Build the ``{"code", "message"}`` part of an error for a known code.

    Example:
        >>> error_detail("empty_file").message
        'The file is empty.'
    """
    return ErrorDetail(code=code, message=message or ERROR_MESSAGES.get(code, ERROR_MESSAGES["internal_error"]))


class ApiError(Exception):
    """Raise inside a route to return a JSON error with the given HTTP status.

    ``headers`` are extra HTTP response headers, for example ``WWW-Authenticate``
    on a 401 or ``Retry-After`` on a 429.

    Example:
        raise ApiError(404, "not_found", "No analysis with this id exists.")
    """

    def __init__(self, status_code: int, code: str, message: str | None = None,
                 headers: dict[str, str] | None = None) -> None:
        self.status_code = status_code
        self.detail = error_detail(code, message)
        self.headers = headers
        super().__init__(self.detail.message)
