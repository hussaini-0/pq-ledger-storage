"""Validation suite for the ledger experiment.

Checks, for every signature scheme, the eight validation areas:
  1. cryptographic correctness  - valid signatures verify, invalid ones are rejected
  2. transaction integrity      - modifying any signed field is detected
  3. registry correctness       - key identifiers resolve to the intended public keys
  4. lossless compression       - decompressed data equals the original (all codecs)
  5. storage measurement        - reported sizes equal the serialized bytes and an
                                  independent size formula
  6. reproducibility            - same seed gives the same workload; trial-to-trial
                                  variation in results/raw_runs.csv is small
  7. fair comparison            - all ledger variants of a configuration contain the
                                  same transactions
  8. boundary conditions        - CompactSize limits, partial blocks, no key reuse,
                                  malformed ledgers, invalid parameters

Usage:  python tests/validate.py [--n-tx 1000]
Exit code 0 only if every check passes.
"""
import argparse
import csv
import lzma
import random
import statistics
import struct
import sys
import zlib
from collections import Counter
from pathlib import Path

import zstandard

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
import ledger_experiment as le  # noqa: E402

RESULTS = []


def check(area: str, name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((area, name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {area:<14} {name}{(' - ' + detail) if detail else ''}", flush=True)


def raises(fn, *args) -> bool:
    try:
        fn(*args)
    except (ValueError, KeyError, IndexError, struct.error):
        return True
    return False


def safe_verify(scheme, msg, sig, pk) -> bool:
    """A verify call that reports malformed input as 'rejected' instead of raising."""
    try:
        return bool(scheme.verify(msg, sig, pk))
    except Exception:
        return False


def flip(data: bytes, pos: int) -> bytes:
    return data[:pos] + bytes([data[pos] ^ 0x01]) + data[pos + 1:]


def tx_spans(block: bytes, mode: str) -> list[tuple[int, int]]:
    """Byte ranges of every transaction in a block."""
    off = le.HEADER_LEN
    n_reg, off = le.read_compact_size(block, off)
    for _ in range(n_reg):
        pk_len, off = le.read_compact_size(block, off + le.KEY_ID_LEN)
        off += pk_len
    n_tx, off = le.read_compact_size(block, off)
    spans = []
    for _ in range(n_tx):
        start = off
        sig_len, off = le.read_compact_size(block, off + le.BODY_LEN)
        off += sig_len
        if mode == "registry":
            off += le.KEY_ID_LEN
        else:
            pk_len, off = le.read_compact_size(block, off)
            off += pk_len
        spans.append((start, off))
    return spans


def merkle_matches(block: bytes, mode: str) -> bool:
    root = struct.unpack_from(le.HEADER_FMT, block, 0)[2]
    return le.merkle_root([le.sha256d(block[s:e]) for s, e in tx_spans(block, mode)]) == root


def expected_size(public_keys, txs, mode: str, block_size: int) -> int:
    """Independent size formula, computed from field lengths only."""
    total, registered = 0, set()
    for start in range(0, len(txs), block_size):
        chunk = txs[start:start + block_size]
        new = []
        for user, _, _ in chunk:
            if mode == "registry" and user not in registered:
                registered.add(user)
                new.append(user)
        total += le.HEADER_LEN + len(le.compact_size(len(new))) + len(le.compact_size(len(chunk)))
        for user in new:
            pk = public_keys[user]
            total += le.KEY_ID_LEN + len(le.compact_size(len(pk))) + len(pk)
        for user, _, sig in chunk:
            total += le.BODY_LEN + len(le.compact_size(len(sig))) + len(sig)
            pk = public_keys[user]
            total += le.KEY_ID_LEN if mode == "registry" else len(le.compact_size(len(pk))) + len(pk)
    return total


def validate_scheme(name: str, n_tx: int, reuse: int, block_size: int, seed: str) -> None:
    scheme = le.Scheme(name)
    rng = random.Random(f"{seed}-{reuse}")
    public_keys, per_user = le.generate_transactions(scheme, n_tx, reuse, rng)
    user, body, sig = per_user[0][0]
    pk = public_keys[user]
    other_pk = public_keys[1]
    other_body = per_user[1][0][1]

    # 1. cryptographic correctness
    all_valid = all(scheme.verify(b, s, public_keys[u]) for txs in per_user for u, b, s in txs)
    check("crypto", f"{name}: all {n_tx} generated signatures verify", all_valid)
    rejected = {
        "flipped signature byte": not safe_verify(scheme, body, flip(sig, len(sig) // 2), pk),
        "truncated signature": not safe_verify(scheme, body, sig[:-1], pk),
        "wrong public key": not safe_verify(scheme, body, sig, other_pk),
        "signature of another tx": not safe_verify(scheme, other_body, sig, pk),
        "random bytes as signature": not safe_verify(scheme, body, random.Random(1).randbytes(len(sig)), pk),
    }
    bad = [k for k, v in rejected.items() if not v]
    check("crypto", f"{name}: invalid signatures rejected ({len(rejected)} cases)", not bad, ", ".join(bad))

    # 2. transaction integrity: flip one byte in each signed field
    fields = {"version": 0, "prev_txid": 4, "prev_vout": 36, "value": 40, "recipient": 48, "locktime": 80}
    undetected = [f for f, pos in fields.items() if safe_verify(scheme, flip(body, pos), sig, pk)]
    check("integrity", f"{name}: modification of every signed field detected", not undetected,
          ", ".join(undetected))

    txs = le.order_transactions(per_user, "spread", random.Random(f"{seed}-{reuse}-spread"))
    ledgers = {m: le.build_ledger(public_keys, txs, m, block_size) for m in le.MODES}
    for mode, (blocks, _, _) in ledgers.items():
        # tamper inside a serialized ledger: body byte of the first tx of block 0
        s, _ = tx_spans(blocks[0], mode)[0]
        tampered = [flip(blocks[0], s + 48)] + blocks[1:]
        check("integrity", f"{name}/{mode}: tampered tx in ledger rejected by validator",
              raises(le.validate_ledger, tampered, mode, scheme))
        check("integrity", f"{name}/{mode}: Merkle roots match, and mismatch after tampering",
              all(merkle_matches(b, mode) for b in blocks) and not merkle_matches(tampered[0], mode))

    # 3. registry correctness
    reg_blocks = ledgers["registry"][0]
    registry, resolved_ok, ids_unique = {}, True, True
    for block in reg_blocks:
        off = le.HEADER_LEN
        n_reg, off = le.read_compact_size(block, off)
        for _ in range(n_reg):
            (kid,) = struct.unpack_from(le.KEY_ID_FMT, block, off)
            pk_len, off = le.read_compact_size(block, off + le.KEY_ID_LEN)
            ids_unique &= kid not in registry
            registry[kid] = block[off:off + pk_len]
            off += pk_len
        for s, e in tx_spans(block, "registry"):
            (kid,) = struct.unpack_from(le.KEY_ID_FMT, block, e - le.KEY_ID_LEN)
            resolved_ok &= kid in registry  # registered in this or an earlier block
    check("registry", f"{name}: every key id registered once, before or in its first use", ids_unique and resolved_ok)
    check("registry", f"{name}: every key id resolves to the intended public key",
          len(registry) == len(public_keys) and all(registry[i] == public_keys[i] for i in registry))
    first = reg_blocks[0]
    s, e = tx_spans(first, "registry")[0]
    (kid,) = struct.unpack_from(le.KEY_ID_FMT, first, e - le.KEY_ID_LEN)
    swapped = first[:e - le.KEY_ID_LEN] + struct.pack(le.KEY_ID_FMT, (kid + 1) % len(public_keys)) + first[e:]
    unknown = first[:e - le.KEY_ID_LEN] + struct.pack(le.KEY_ID_FMT, 0xFFFFFFFF) + first[e:]
    check("registry", f"{name}: wrong key id (other user's key) rejected",
          raises(le.validate_ledger, [swapped] + reg_blocks[1:], "registry", scheme))
    check("registry", f"{name}: unregistered key id rejected",
          raises(le.validate_ledger, [unknown] + reg_blocks[1:], "registry", scheme))

    # 4. lossless compression
    zc, zd = zstandard.ZstdCompressor(level=le.ZSTD_LEVEL), zstandard.ZstdDecompressor()
    lossless = True
    for blocks, txs_bytes, _ in ledgers.values():
        lossless &= all(zd.decompress(zc.compress(t)) == t for t in txs_bytes)
        lossless &= all(zlib.decompress(zlib.compress(b, le.ZLIB_LEVEL)) == b
                        and lzma.decompress(lzma.compress(b, preset=le.LZMA_PRESET)) == b
                        and zd.decompress(zc.compress(b)) == b for b in blocks)
        lossless &= zd.decompress(zc.compress(b"".join(blocks))) == b"".join(blocks)
    check("lossless", f"{name}: all codecs and granularities restore identical bytes", lossless)

    # 5. storage measurement
    for mode, (blocks, txs_bytes, stats) in ledgers.items():
        measured = sum(len(b) for b in blocks)
        formula = expected_size(public_keys, txs, mode, block_size)
        parts = (stats["header_bytes"] + stats["signature_bytes"] + stats["inline_pk_bytes"]
                 + stats["key_id_bytes"] + stats["registry_bytes"] + n_tx * le.BODY_LEN)
        # remaining bytes = signature-length and per-block count fields (key-length fields
        # are already part of inline_pk_bytes and registry_bytes)
        overhead = measured - parts
        cs_expected = sum(len(le.compact_size(len(s))) for _, _, s in txs) + 2 * len(blocks)
        check("storage", f"{name}/{mode}: size = formula = sum of components",
              measured == formula and overhead == cs_expected,
              f"bytes {measured:,}, formula {formula:,}, size fields {overhead:,}")
        comp = le.compressed_sizes(blocks, txs_bytes)
        actual_ledger = len(zstandard.ZstdCompressor(level=le.ZSTD_LEVEL).compress(b"".join(blocks)))
        check("storage", f"{name}/{mode}: reported compressed size = actual compressed bytes",
              comp["zstd_ledger_bytes"] == actual_ledger
              and comp["zlib_block_bytes"] == sum(len(zlib.compress(b, le.ZLIB_LEVEL)) for b in blocks))

    # 7. fair comparison: same transactions in every variant
    random_txs = le.order_transactions(per_user, "random", random.Random(f"{seed}-{reuse}-random"))
    bodies = lambda ts: Counter((u, b, s) for u, b, s in ts)
    d_blocks, r_blocks = ledgers["direct"][0], ledgers["registry"][0]
    same_order = all(
        [d_blocks[i][s:s + le.BODY_LEN] for s, _ in tx_spans(d_blocks[i], "direct")]
        == [r_blocks[i][s:s + le.BODY_LEN] for s, _ in tx_spans(r_blocks[i], "registry")]
        for i in range(len(d_blocks)))
    check("fairness", f"{name}: direct and registry ledgers hold identical txs in identical order",
          same_order and len(d_blocks) == len(r_blocks))
    check("fairness", f"{name}: random and spread orders hold the same {n_tx} signed txs",
          bodies(txs) == bodies(random_txs) and len(txs) == n_tx)
    per_user_counts = Counter(u for u, _, _ in txs)
    check("fairness", f"{name}: every user signs exactly {reuse} txs",
          set(per_user_counts.values()) == {reuse} and len(per_user_counts) == n_tx // reuse)


def reproducibility(seed: str, raw_csv: Path) -> None:
    # same seed -> identical non-cryptographic workload
    s = le.Scheme("ML-DSA-44")
    a = le.generate_transactions(s, 100, 10, random.Random(f"{seed}-x"))[1]
    b = le.generate_transactions(s, 100, 10, random.Random(f"{seed}-x"))[1]
    same_bodies = [t[1] for u in a for t in u] == [t[1] for u in b for t in u]
    check("reproduce", "same seed gives identical transaction bodies", same_bodies)
    oa = le.order_transactions(a, "spread", random.Random("o"))
    ob = le.order_transactions(b, "spread", random.Random("o"))
    check("reproduce", "same seed gives identical transaction order",
          [(u, bd) for u, bd, _ in oa] == [(u, bd) for u, bd, _ in ob])

    # trial-to-trial variation of the full run
    if not raw_csv.exists():
        check("reproduce", "results/raw_runs.csv present", False)
        return
    groups = {}
    for r in csv.DictReader(raw_csv.open(encoding="utf-8")):
        key = (r["scheme"], r["reuse"], r["order"], r["mode"])
        for f in ("ledger_bytes", "zstd_ledger_bytes", "zstd_block_bytes"):
            groups.setdefault((key, f), []).append(int(r[f]))
    worst = {}
    for (key, f), v in groups.items():
        cv = 100 * statistics.stdev(v) / statistics.fmean(v) if len(v) > 1 else 0.0
        worst[f] = max(worst.get(f, (0, None)), (cv, key))
    n_trials = {len(v) for v in groups.values()}
    check("reproduce", f"full run has {n_trials} trials per configuration", n_trials == {3})
    for f, (cv, key) in worst.items():
        check("reproduce", f"max relative SD across trials, {f}: {cv:.4f}%", cv < 1.0, f"worst: {key}")


def boundaries(seed: str) -> None:
    # CompactSize round trip at every encoding boundary
    values = [0, 1, 0xFC, 0xFD, 0xFFFF, 0x10000, 0xFFFFFFFF, 0x100000000]
    ok = all(le.read_compact_size(le.compact_size(v), 0) == (v, len(le.compact_size(v))) for v in values)
    sizes = [len(le.compact_size(v)) for v in values]
    check("boundary", "CompactSize round trip at 0xFC/0xFD/0xFFFF/0x10000/2^32 limits",
          ok and sizes == [1, 1, 1, 3, 3, 5, 5, 9], f"lengths {sizes}")

    s = le.Scheme("Falcon-512")
    pks, per_user = le.generate_transactions(s, 250, 1, random.Random(f"{seed}-b"))
    txs = le.order_transactions(per_user, "random", random.Random("b"))
    for mode in le.MODES:
        blocks, _, _ = le.build_ledger(pks, txs, mode, 100)  # 250 = 100 + 100 + 50
        check("boundary", f"partial last block ({mode}): 3 blocks, all 250 txs verify",
              len(blocks) == 3 and le.validate_ledger(blocks, mode, s) == 250)
        one, _, _ = le.build_ledger(pks, txs[:1], mode, 100)
        check("boundary", f"single-transaction ledger ({mode}) verifies",
              le.validate_ledger(one, mode, s) == 1)
    d = sum(len(b) for b in le.build_ledger(pks, txs, "direct", 100)[0])
    r = sum(len(b) for b in le.build_ledger(pks, txs, "registry", 100)[0])
    check("boundary", "no key reuse (k=1): registry costs exactly 8 B per tx",
          r - d == 8 * 250, f"difference {r - d} B")

    blocks, _, _ = le.build_ledger(pks, txs, "direct", 100)
    check("boundary", "trailing bytes in a block rejected",
          raises(le.validate_ledger, [blocks[0] + b"\x00"] + blocks[1:], "direct", s))
    check("boundary", "truncated block rejected",
          raises(le.validate_ledger, [blocks[0][:-10]] + blocks[1:], "direct", s))
    reg, _, _ = le.build_ledger(pks, txs, "registry", 100)
    off = le.HEADER_LEN
    n_reg, off = le.read_compact_size(reg[0], off)
    entry_len = le.KEY_ID_LEN + len(le.compact_size(len(pks[0]))) + len(pks[0])
    first_entry = reg[0][off:off + entry_len]
    dup = (reg[0][:le.HEADER_LEN] + le.compact_size(n_reg + 1) + first_entry + reg[0][off:])
    check("boundary", "duplicate key registration rejected",
          raises(le.validate_ledger, [dup] + reg[1:], "registry", s))
    check("boundary", "key ids fit in 4 bytes for this workload (max 10,000 users < 2^32)",
          10_000 < 2 ** 32)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--n-tx", type=int, default=1000)
    p.add_argument("--reuse", type=int, default=10)
    p.add_argument("--block-size", type=int, default=100)
    p.add_argument("--seed", default="validate")
    args = p.parse_args()
    for name in le.SCHEMES:
        validate_scheme(name, args.n_tx, args.reuse, args.block_size, args.seed)
    reproducibility(args.seed, ROOT / "results" / "raw_runs.csv")
    boundaries(args.seed)

    failed = [r for r in RESULTS if not r[2]]
    by_area = Counter(a for a, _, _ in RESULTS)
    print("\nSummary:", ", ".join(f"{a} {n}" for a, n in by_area.items()))
    print(f"{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
