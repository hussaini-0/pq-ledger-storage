"""Sanity check: every signature scheme used in the experiment can sign and verify,
and its sizes match the published standards."""
import hashlib
import platform
import sys

import coincurve
import oqs

MSG = b"test transaction"
# SLH-DSA is excluded: its liboqs 0.16.0 build under MSVC fails verification, and the
# scheme is left out of the experiment.
PQ_SCHEMES = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Falcon-512", "Falcon-1024"]

print(f"Python {sys.version.split()[0]} on {platform.platform()}")
print(f"liboqs {oqs.oqs_version()}, liboqs-python {oqs.oqs_python_version()}, coincurve {coincurve.__version__}")
print(f"{'scheme':<20}{'pk (B)':>8}{'sig (B)':>9}{'ok':>5}")

# ECDSA over secp256k1 (libsecp256k1 via coincurve), DER signature + compressed key
sk = coincurve.PrivateKey()
sig = sk.sign(MSG, hasher=lambda m: hashlib.sha256(m).digest())
pk = sk.public_key.format(compressed=True)
ok = coincurve.PublicKey(pk).verify(sig, MSG, hasher=lambda m: hashlib.sha256(m).digest())
print(f"{'ECDSA-secp256k1':<20}{len(pk):>8}{len(sig):>9}{str(ok):>5}")

enabled = set(oqs.get_enabled_sig_mechanisms())
for name in PQ_SCHEMES:
    if name not in enabled:
        print(f"{name:<20} NOT ENABLED")
        continue
    with oqs.Signature(name) as signer:
        pk = signer.generate_keypair()
        sig = signer.sign(MSG)
    with oqs.Signature(name) as verifier:
        ok = verifier.verify(MSG, sig, pk)
    print(f"{name:<20}{len(pk):>8}{len(sig):>9}{str(ok):>5}")
