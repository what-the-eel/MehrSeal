"""Project exceptions which can be shown cleanly by command line."""


class MehrSealError(Exception):
    """Base error for expected project failures."""


class ContainerFormatError(MehrSealError):
    """Container bytes are malformed or unsupported."""


class AuthenticationError(MehrSealError):
    """Password is wrong or authenticated bytes were changed."""


class VeilError(MehrSealError):
    """Veil token is malformed or does not pass its checksum."""
