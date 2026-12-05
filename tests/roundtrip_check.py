"""Decompression round-trip check for the ledger experiment.

Rebuilds the ledgers of one trial (same code, seed and settings as ledger_experiment.py),
compresses them exactly as in the experiment, decompresses them, and checks that
1. every decompressed block, transaction and whole ledger is byte-identical to the original,
2. the restored ledger parses and every signature verifies again.

Usage:  python tests/roundtrip_check.py [--n-tx 10000] [--trial 0]
"""
import argparse
import lzma
import random
import sys
import zlib
from pathlib import Path

import zstandard

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import ledger_experiment as le  # noqa: E402


def roundtrip(blocks: list[bytes], txs: list[bytes]) -> list[bytes]:
    """Compress and decompress at every granularity; return the restored blocks."""
    zc = zstandard.ZstdCompressor(level=le.ZSTD_LEVEL)
    zd = zstandard.ZstdDecompressor()
    for t in txs:  # per transaction (flag + min(compressed, raw))
        c = zc.compress(t)
        stored = b"\x01" + c if len(c) < len(t) else b"\x00" + t
        restored = zd.decompress(stored[1:]) if stored[0] == 1 else stored[1:]
        assert restored == t, "per-transaction round trip failed"
    restored_blocks = []
    for b in blocks:  # per block, three codecs
        assert zlib.decompress(zlib.compress(b, le.ZLIB_LEVEL)) == b, "zlib round trip failed"
        assert lzma.decompress(lzma.compress(b, preset=le.LZMA_PRESET)) == b, "lzma round trip failed"
        restored = zd.decompress(zc.compress(b))
        assert restored == b, "zstd block round trip failed"
        restored_blocks.append(restored)
    ledger = b"".join(blocks)  # whole ledger
    assert zd.decompress(zstandard.ZstdCompressor(level=le.ZSTD_LEVEL).compress(ledger)) == ledger, \
        "whole-ledger round trip failed"
    return restored_blocks


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--n-tx", type=int, default=10_000)
    p.add_argument("--trial", type=int, default=0)
    p.add_argument("--seed", default="pq-ledger")
    args = p.parse_args()
    checked = 0
    for name in le.SCHEMES:
        scheme = le.Scheme(name)
        for reuse in le.REUSE_LEVELS:
            rng = random.Random(f"{args.seed}-{args.trial}-{reuse}")
            public_keys, per_user = le.generate_transactions(scheme, args.n_tx, reuse, rng)
            for order in le.ORDERS:
                txs = le.order_transactions(per_user, order,
                                            random.Random(f"{args.seed}-{args.trial}-{reuse}-{order}"))
                for mode in le.MODES:
                    blocks, ledger_txs, _ = le.build_ledger(public_keys, txs, mode, 100)
                    restored = roundtrip(blocks, ledger_txs)
                    assert le.validate_ledger(restored, mode, scheme) == args.n_tx
                    checked += 1
                    print(f"ok {name:<16} reuse {reuse:>3} {order:<6} {mode}", flush=True)
    print(f"ALL PASSED: {checked} ledgers restored byte-identically and re-verified")


if __name__ == "__main__":
    main()
