"""Ledger storage experiment: public-key registry and lossless compression for
ECDSA, ML-DSA and Falcon.

For each scheme and each key-reuse level (transactions per user), the script
1. generates real key pairs and real signatures over UTXO-style transactions,
2. serializes the same transactions into two ledgers:
   - direct:   every transaction carries the signature and the full public key
               (direct substitution of ECDSA by the scheme),
   - registry: each public key is stored once in an on-chain registry entry
               (in the block where the key is first used) and transactions
               carry a 4-byte key identifier instead,
3. validates each ledger by parsing it back and verifying every signature,
4. measures the raw size and the size after lossless compression at three
   granularities: each transaction on its own (Zstandard; shows how compressible
   signatures and keys are by themselves), each block (zlib, LZMA, Zstandard;
   also removes keys repeated within a block) and the whole ledger (Zstandard).

The total number of transactions is fixed, so the number of users is
n_tx / reuse. All non-cryptographic transaction fields come from a seeded RNG,
so the direct and registry ledgers of one trial contain identical transactions.

Transaction order decides how often one key appears twice in the same block,
which affects block-level compression. Two orders are measured on the same
signed transactions:
   - random: all transactions shuffled,
   - spread: transactions are issued in rounds; in each round every user sends
             one transaction, in random order (a key rarely repeats in a block).

Settings are read from configs/experiment.json; command-line options override them.

Usage:
    python src/ledger_experiment.py              # full run
    python src/ledger_experiment.py --n-tx 1000 --trials 1 --out results_test
"""
import argparse
import csv
import hashlib
import json
import lzma
import platform
import random
import statistics
import struct
import sys
import time
import zlib
from pathlib import Path

import coincurve
import oqs
import zstandard

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / "configs" / "experiment.json").read_text(encoding="utf-8"))

SCHEMES = CONFIG["schemes"]
REUSE_LEVELS = CONFIG["reuse"]
MODES = ["direct", "registry"]
ORDERS = CONFIG["orders"]

# Transaction body (the signed part), 84 bytes:
# version u32 | prev_txid 32 | prev_vout u32 | value u64 | recipient 32 | locktime u32
BODY_FMT = "<I32sIQ32sI"
BODY_LEN = struct.calcsize(BODY_FMT)
# Block header, 80 bytes: version u32 | prev_hash 32 | merkle_root 32 | time u32 | bits u32 | nonce u32
HEADER_FMT = "<I32s32sIII"
HEADER_LEN = struct.calcsize(HEADER_FMT)
KEY_ID_FMT = "<I"  # 4-byte registry key identifier
KEY_ID_LEN = struct.calcsize(KEY_ID_FMT)

ZLIB_LEVEL = CONFIG["zlib_level"]
LZMA_PRESET = CONFIG["lzma_preset"]
ZSTD_LEVEL = CONFIG["zstd_level"]


# ---------------------------------------------------------------- encoding helpers

def compact_size(n: int) -> bytes:
    """Bitcoin CompactSize unsigned integer."""
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def read_compact_size(buf: bytes, off: int) -> tuple[int, int]:
    first = buf[off]
    if first < 0xFD:
        return first, off + 1
    fmt, size = {0xFD: ("<H", 2), 0xFE: ("<I", 4), 0xFF: ("<Q", 8)}[first]
    return struct.unpack_from(fmt, buf, off + 1)[0], off + 1 + size


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def merkle_root(txids: list[bytes]) -> bytes:
    level = txids or [b"\x00" * 32]
    while len(level) > 1:
        if len(level) % 2:
            level = level + [level[-1]]
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


# ---------------------------------------------------------------- signature schemes

class Scheme:
    """Uniform keygen / sign / verify interface over coincurve and liboqs."""

    def __init__(self, name: str):
        self.name = name
        self.is_ecdsa = name == "ECDSA-secp256k1"
        if not self.is_ecdsa:
            self._verifier = oqs.Signature(name)

    def keygen(self) -> tuple[object, bytes]:
        if self.is_ecdsa:
            sk = coincurve.PrivateKey()
            return sk, sk.public_key.format(compressed=True)
        with oqs.Signature(self.name) as signer:
            pk = signer.generate_keypair()
            return signer.export_secret_key(), pk

    def sign_many(self, sk, messages: list[bytes]) -> list[bytes]:
        if self.is_ecdsa:
            return [sk.sign(m, hasher=_sha256) for m in messages]  # DER encoding
        with oqs.Signature(self.name, secret_key=sk) as signer:
            return [signer.sign(m) for m in messages]

    def verify(self, msg: bytes, sig: bytes, pk: bytes) -> bool:
        if self.is_ecdsa:
            return coincurve.PublicKey(pk).verify(sig, msg, hasher=_sha256)
        return self._verifier.verify(msg, sig, pk)


def _sha256(m: bytes) -> bytes:
    return hashlib.sha256(m).digest()


# ---------------------------------------------------------------- workload

def generate_transactions(scheme: Scheme, n_tx: int, reuse: int, rng: random.Random):
    """Return (public_keys, per_user) where per_user[u] lists user u's (user, body, signature)."""
    n_users = n_tx // reuse
    public_keys, per_user = [], []
    for user in range(n_users):
        sk, pk = scheme.keygen()
        public_keys.append(pk)
        bodies = [
            struct.pack(BODY_FMT, 2, rng.randbytes(32), rng.randrange(4),
                        rng.randrange(1, 10**9), rng.randbytes(32), 0)
            for _ in range(reuse)
        ]
        per_user.append([(user, b, s) for b, s in zip(bodies, scheme.sign_many(sk, bodies))])
    return public_keys, per_user


def order_transactions(per_user: list[list], order: str, rng: random.Random) -> list:
    if order == "random":
        txs = [tx for user_txs in per_user for tx in user_txs]
        rng.shuffle(txs)
        return txs
    txs = []
    for rnd in range(len(per_user[0])):  # spread: one tx per user per round
        users = list(range(len(per_user)))
        rng.shuffle(users)
        txs.extend(per_user[u][rnd] for u in users)
    return txs


# ---------------------------------------------------------------- ledger serialization

def build_ledger(public_keys, txs, mode: str, block_size: int) -> tuple[list[bytes], list[bytes], dict]:
    """Serialize transactions into blocks.

    Block layout: header | CompactSize(n_reg) | registry entries | CompactSize(n_tx) | txs
    Registry entry: key_id u32 | CompactSize(len pk) | pk
    Transaction:    body | CompactSize(len sig) | sig | key field
    Key field: direct -> CompactSize(len pk) | pk ; registry -> key_id u32
    """
    blocks, all_txs, registered = [], [], set()
    stats = {"signature_bytes": 0, "inline_pk_bytes": 0, "key_id_bytes": 0,
             "registry_bytes": 0, "header_bytes": 0}
    prev_hash = b"\x00" * 32
    for height, start in enumerate(range(0, len(txs), block_size)):
        chunk = txs[start:start + block_size]
        reg_entries, tx_bytes, txids = [], [], []
        for user, body, sig in chunk:
            pk = public_keys[user]
            if mode == "registry":
                key_id = struct.pack(KEY_ID_FMT, user)
                if user not in registered:
                    registered.add(user)
                    entry = key_id + compact_size(len(pk)) + pk
                    reg_entries.append(entry)
                    stats["registry_bytes"] += len(entry)
                key_field = key_id
                stats["key_id_bytes"] += len(key_id)
            else:
                key_field = compact_size(len(pk)) + pk
                stats["inline_pk_bytes"] += len(key_field)
            tx = body + compact_size(len(sig)) + sig + key_field
            stats["signature_bytes"] += len(sig)
            tx_bytes.append(tx)
            all_txs.append(tx)
            txids.append(sha256d(tx))
        header = struct.pack(HEADER_FMT, 1, prev_hash, merkle_root(txids),
                             1_700_000_000 + 600 * height, 0x1D00FFFF, height)
        stats["header_bytes"] += len(header)
        blocks.append(header + compact_size(len(reg_entries)) + b"".join(reg_entries)
                      + compact_size(len(chunk)) + b"".join(tx_bytes))
        prev_hash = sha256d(header)
    return blocks, all_txs, stats


def validate_ledger(blocks: list[bytes], mode: str, scheme: Scheme) -> int:
    """Parse every block and verify every signature. Returns the number of valid txs."""
    registry: dict[int, bytes] = {}
    verified = 0
    for block in blocks:
        off = HEADER_LEN
        n_reg, off = read_compact_size(block, off)
        for _ in range(n_reg):
            (key_id,) = struct.unpack_from(KEY_ID_FMT, block, off)
            pk_len, off = read_compact_size(block, off + KEY_ID_LEN)
            if key_id in registry:
                raise ValueError(f"key id {key_id} registered twice")
            registry[key_id] = block[off:off + pk_len]
            off += pk_len
        n_tx, off = read_compact_size(block, off)
        for _ in range(n_tx):
            body = block[off:off + BODY_LEN]
            sig_len, off = read_compact_size(block, off + BODY_LEN)
            sig = block[off:off + sig_len]
            off += sig_len
            if mode == "registry":
                (key_id,) = struct.unpack_from(KEY_ID_FMT, block, off)
                pk = registry[key_id]  # KeyError = use of an unregistered key
                off += KEY_ID_LEN
            else:
                pk_len, off = read_compact_size(block, off)
                pk = block[off:off + pk_len]
                off += pk_len
            if not scheme.verify(body, sig, pk):
                raise ValueError("signature verification failed")
            verified += 1
        if off != len(block):
            raise ValueError("trailing bytes in block")
    return verified


# ---------------------------------------------------------------- compression

def compressed_sizes(blocks: list[bytes], txs: list[bytes]) -> dict:
    zstd_block = zstandard.ZstdCompressor(level=ZSTD_LEVEL)
    raw_total = sum(len(b) for b in blocks)
    sizes = {
        # per transaction: each tx is stored as min(compressed, raw) plus a 1-byte flag
        # saying which form was kept; headers and registry entries stay uncompressed,
        # so the total is still the whole ledger
        "zstd_tx_bytes": raw_total - sum(len(t) for t in txs)
                         + sum(1 + min(len(zstd_block.compress(t)), len(t)) for t in txs),
        "zlib_block_bytes": sum(len(zlib.compress(b, ZLIB_LEVEL)) for b in blocks),
        "lzma_block_bytes": sum(len(lzma.compress(b, preset=LZMA_PRESET)) for b in blocks),
        "zstd_block_bytes": sum(len(zstd_block.compress(b)) for b in blocks),
    }
    sizes["zstd_ledger_bytes"] = len(zstandard.ZstdCompressor(level=ZSTD_LEVEL).compress(b"".join(blocks)))
    return sizes


# ---------------------------------------------------------------- driver

RAW_FIELDS = ["scheme", "reuse", "n_users", "n_tx", "order", "mode", "trial", "ledger_bytes",
              "header_bytes", "signature_bytes", "inline_pk_bytes", "key_id_bytes",
              "registry_bytes", "zstd_tx_bytes", "zlib_block_bytes", "lzma_block_bytes", "zstd_block_bytes",
              "zstd_ledger_bytes", "verified_tx", "gen_seconds"]
SIZE_FIELDS = ["ledger_bytes", "zstd_tx_bytes", "zlib_block_bytes", "lzma_block_bytes", "zstd_block_bytes", "zstd_ledger_bytes"]


def run(args) -> list[dict]:
    rows = []
    for trial in range(args.trials):
        for name in args.schemes:
            scheme = Scheme(name)
            for reuse in args.reuse:
                rng = random.Random(f"{args.seed}-{trial}-{reuse}")
                t0 = time.perf_counter()
                public_keys, per_user = generate_transactions(scheme, args.n_tx, reuse, rng)
                gen_seconds = time.perf_counter() - t0
                for order, mode in [(o, m) for o in args.orders for m in MODES]:
                    txs = order_transactions(per_user, order, random.Random(f"{args.seed}-{trial}-{reuse}-{order}"))
                    blocks, ledger_txs, stats = build_ledger(public_keys, txs, mode, args.block_size)
                    verified = validate_ledger(blocks, mode, scheme)
                    assert verified == args.n_tx
                    row = {"scheme": name, "reuse": reuse, "n_users": len(public_keys),
                           "n_tx": args.n_tx, "order": order, "mode": mode, "trial": trial,
                           "ledger_bytes": sum(len(b) for b in blocks), **stats,
                           **compressed_sizes(blocks, ledger_txs), "verified_tx": verified,
                           "gen_seconds": round(gen_seconds, 2)}
                    rows.append(row)
                    print(f"trial {trial} {name:<16} reuse {reuse:>3} {order:<6} {mode:<8} "
                          f"raw {row['ledger_bytes']:>12,} B  zstd/block {row['zstd_block_bytes']:>12,} B",
                          flush=True)
    return rows


def summarize(rows: list[dict]) -> list[dict]:
    """Mean and stdev over trials, savings vs the direct-substitution ledger and ratio vs ECDSA."""
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((r["scheme"], r["reuse"], r["order"], r["mode"]), []).append(r)
    mean = {k: {f: statistics.fmean(r[f] for r in g) for f in SIZE_FIELDS + ["registry_bytes"]}
            for k, g in groups.items()}
    out = []
    for (scheme, reuse, order, mode), g in groups.items():
        m = mean[(scheme, reuse, order, mode)]
        direct_raw = mean[(scheme, reuse, order, "direct")]["ledger_bytes"]
        ecdsa_raw = mean.get(("ECDSA-secp256k1", reuse, order, "direct"), {}).get("ledger_bytes")
        for field in SIZE_FIELDS:
            values = [r[field] for r in g]
            technique = {"ledger_bytes": "none"}.get(field, field.replace("_bytes", ""))
            out.append({
                "scheme": scheme, "reuse": reuse, "order": order, "mode": mode, "compression": technique,
                "mean_bytes": round(m[field]),
                "stdev_bytes": round(statistics.stdev(values), 1) if len(values) > 1 else 0.0,
                "registry_bytes": round(m["registry_bytes"]),
                "saving_vs_direct_pct": round(100 * (1 - m[field] / direct_raw), 2),
                "x_ecdsa_direct": round(m[field] / ecdsa_raw, 2) if ecdsa_raw else "",
            })
    return out


def write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


SPLITS = {  # file name -> (ledger type, compressed?)
    "baseline.csv": ("direct", False),
    "registry.csv": ("registry", False),
    "compression.csv": ("direct", True),
    "combined.csv": ("registry", True),
}


def write_splits(out: Path, summary_rows: list[dict]) -> None:
    """Split the summary into baseline, registry, compression and combined result files."""
    for name, (mode, compressed) in SPLITS.items():
        rows = [r for r in summary_rows if r["mode"] == mode and (r["compression"] != "none") == compressed]
        write_csv(out / name, rows)


def write_verification_log(path: Path, raw_rows: list[dict]) -> None:
    """One line per ledger: how many signatures were verified when the ledger was parsed back."""
    lines = ["# Signature verification per ledger (column verified_tx of results/raw_runs.csv).",
             "# Each ledger was parsed back and every signature verified against its transaction body."]
    for r in raw_rows:
        ok = int(r["verified_tx"]) == int(r["n_tx"])
        lines.append(f"{'ok  ' if ok else 'FAIL'} trial {r['trial']} {r['scheme']:<16} reuse {int(r['reuse']):>3} "
                     f"{r['order']:<6} {r['mode']:<8} verified {int(r['verified_tx']):,}/{int(r['n_tx']):,}")
    total = sum(int(r["verified_tx"]) for r in raw_rows)
    n_ok = sum(int(r["verified_tx"]) == int(r["n_tx"]) for r in raw_rows)
    lines.append(f"{n_ok}/{len(raw_rows)} ledgers fully verified, {total:,} signatures in total")
    path.parent.mkdir(exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--n-tx", type=int, default=CONFIG["n_tx"], help="transactions per ledger")
    p.add_argument("--block-size", type=int, default=CONFIG["block_size"], help="transactions per block")
    p.add_argument("--trials", type=int, default=CONFIG["trials"])
    p.add_argument("--seed", default=CONFIG["seed"])
    p.add_argument("--schemes", nargs="+", default=SCHEMES)
    p.add_argument("--reuse", nargs="+", type=int, default=REUSE_LEVELS)
    p.add_argument("--orders", nargs="+", choices=ORDERS, default=ORDERS)
    p.add_argument("--out", default=str(ROOT / "results"))
    p.add_argument("--split-only", action="store_true",
                   help="only re-create the split result files from an existing summary.csv")
    args = p.parse_args()
    if any(args.n_tx % k for k in args.reuse):
        sys.exit("--n-tx must be divisible by every reuse level")

    out = Path(args.out)
    # the main results go with logs/; any other output folder keeps its log next to its results
    log_path = (ROOT / "logs" if out.resolve() == (ROOT / "results").resolve() else out) / "signature_verification.log"
    if args.split_only:
        write_splits(out, list(csv.DictReader((out / "summary.csv").open(encoding="utf-8"))))
        write_verification_log(log_path, list(csv.DictReader((out / "raw_runs.csv").open(encoding="utf-8"))))
        print("split files and verification log written")
        return
    out.mkdir(exist_ok=True)
    env = {"python": sys.version.split()[0], "platform": platform.platform(),
           "liboqs": oqs.oqs_version(), "liboqs_python": oqs.oqs_python_version(),
           "coincurve": coincurve.__version__, "zstandard": zstandard.__version__,
           "zlib_level": ZLIB_LEVEL, "lzma_preset": LZMA_PRESET, "zstd_level": ZSTD_LEVEL,
           **{k: v for k, v in vars(args).items() if k != "out"}}
    (out / "environment.json").write_text(json.dumps(env, indent=2))

    t0 = time.perf_counter()
    rows = run(args)
    write_csv(out / "raw_runs.csv", rows)
    summary = summarize(rows)
    write_csv(out / "summary.csv", summary)
    write_splits(out, summary)
    write_verification_log(log_path, rows)
    print(f"done in {time.perf_counter() - t0:.0f} s -> {out.resolve()}")


if __name__ == "__main__":
    main()
