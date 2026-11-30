"""secars — unified security research toolchain.

Four domains under one namespace:
  secars.recon   — asset reconnaissance (reconbot)
  secars.shot    — evidence screenshots & annotation (VulnShot)
  secars.droid   — Android device collection (SecDroid)
  secars.browser — browser automation bridge (SecBrowser, via JSON-RPC HTTP)

Shared capabilities live in secars.core; domains keep only specialized logic.
"""
from secars import core

__version__ = "1.5.0"
__all__ = ["core", "recon", "shot", "droid", "browser", "__version__"]
