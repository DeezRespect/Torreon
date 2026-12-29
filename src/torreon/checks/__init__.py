"""Built-in checks. Importing this package registers all of them."""

from . import transport  # noqa: F401, I001  (registration order = execution order)
from . import headers  # noqa: F401, E402
from . import email  # noqa: F401, E402
from .base import REGISTRY, CheckSpec, ScanContext

__all__ = ["REGISTRY", "CheckSpec", "ScanContext"]
