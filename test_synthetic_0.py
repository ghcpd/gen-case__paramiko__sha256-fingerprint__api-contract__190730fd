"""
Regression test: get_fingerprint() must return an MD5 digest.

The public API contract is that get_fingerprint() returns a 16-byte
binary MD5 fingerprint. If the underlying hash algorithm changes, any
code that stores, compares, or displays fingerprints will break.
"""

from hashlib import md5

import paramiko


def test_get_fingerprint_returns_md5_digest():
    """get_fingerprint() must return a 16-byte MD5 digest for backward
    compatibility with existing callers that rely on the digest size and
    value (e.g. host-key verification, fingerprint display, stored
    fingerprint comparison).
    """
    key = paramiko.RSAKey.generate(2048)
    fp = key.get_fingerprint()
    # MD5 produces a 16-byte (128-bit) digest
    assert len(fp) == 16, (
        f"Expected 16-byte MD5 fingerprint, got {len(fp)} bytes"
    )
    # Verify the digest matches what md5 would produce directly
    expected = md5(key.asbytes()).digest()
    assert fp == expected, "Fingerprint does not match MD5 of public key bytes"
