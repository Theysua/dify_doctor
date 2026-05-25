# dify_brain package
from .util import switch_to_sandbox, allow_writes_on, assert_write_verified, WriteNotVerifiedError


def status(window=10, max_apps=5):
    """Quick situational awareness. Call at the start of any session."""
    from .executor import status_payload
    return status_payload(window=window, max_apps=max_apps)
