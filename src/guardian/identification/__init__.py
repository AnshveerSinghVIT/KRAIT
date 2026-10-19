from .magic import identify, FileKind, Identification
from .pe_validate import validate_pe, PEHeaderInfo

__all__ = ["identify", "FileKind", "Identification", "validate_pe", "PEHeaderInfo"]
