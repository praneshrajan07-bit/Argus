"""argus-check: proves every sentence of a report against its table, and says what the report leaves out."""
from .judge import VERSION as __version__
from .judge import CannotRead, Result, check
from .page import make_page

__all__ = ["CannotRead", "Result", "__version__", "check", "make_page"]
