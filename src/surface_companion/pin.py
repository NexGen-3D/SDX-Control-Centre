"""Developer-set PIN gate for full-control installs of the surface-powerd daemon.

Full control writes power limits and fan speeds straight to hardware. Upstream (linux-surface-power)
has only validated control mode on the Surface Book 3, so on every *other* device the installer
requires a developer-set PIN before enabling it. Dry-run (log-only) installs never require a PIN.

The PIN is stored **only** as a salted PBKDF2-HMAC-SHA256 hash; the plaintext never appears in this
repository. Note that a short numeric PIN can in principle be recovered from its hash by brute force,
so this is a deliberate-action gate rather than a secret against a determined attacker (who could
edit the source or call the daemon directly regardless). To change the PIN, regenerate these three
constants with:  hashlib.pbkdf2_hmac("sha256", b"<new-pin>", bytes.fromhex(SALT), ITERATIONS).hex()
"""
from __future__ import annotations

import hashlib
import hmac

_ITERATIONS = 200_000
_SALT = "497514f2bd65aa309e35210c04d122fa"
_PIN_HASH = "e445dfb2b9d18bf58fca09719f8a309723164308dba452a0cfcf3691def962d9"


def verify_pin(entered: str) -> bool:
    """Constant-time check of a user-entered PIN against the developer-set hash."""
    if not entered:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", entered.encode("utf-8"),
                                 bytes.fromhex(_SALT), _ITERATIONS).hex()
    return hmac.compare_digest(digest, _PIN_HASH)
