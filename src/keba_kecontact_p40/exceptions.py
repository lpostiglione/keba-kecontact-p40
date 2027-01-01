"""Exceptions for the KEBA P40 client."""


class KebaP40Error(Exception):
    """Base error for all KEBA P40 client failures."""


class KebaP40ConnectionError(KebaP40Error):
    """Raised when the wallbox cannot be reached."""


class KebaP40AuthError(KebaP40Error):
    """Raised when the wallbox rejects the password."""


class KebaP40CertificateError(KebaP40AuthError):
    """Raised when the wallbox shows another certificate than the pinned one.

    Nothing was sent to it. A subclass of the auth error: the wallbox did not prove
    who it is, and whoever set it up has to look at it.
    """


class KebaP40RejectedError(KebaP40Error):
    """Raised when the wallbox answers a command with anything but an explicit yes."""
