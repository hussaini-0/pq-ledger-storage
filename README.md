# Post-quantum ledger storage experiment

Code and results for the paper "Reducing Ledger Growth in Post-Quantum Blockchains: A Comparative Evaluation of Storage Optimization Techniques for ML-DSA and Falcon Signatures".

The experiment serializes simplified, Bitcoin-inspired ledgers of 10,000 transactions signed with ECDSA (secp256k1), ML-DSA-44/65/87 and Falcon-512/1024. It compares a public-key registry and lossless compression (per transaction, per block with zlib/LZMA/Zstandard, and whole ledger with Zstandard) at 1, 10 and 100 transactions per user, in two transaction orders, with three trials each (216 ledgers).

## Files

| File | Purpose |
|---|---|
| `ledger_experiment.py` | Main experiment: key generation, signing, ledger serialization, validation, size measurement |
| `check_env.py` | Checks that every scheme signs and verifies and prints key and signature sizes |
| `results/raw_runs.csv` | Size of every ledger in every trial and compression setting |
| `results/summary.csv` | Means, standard deviations, savings and ratios to ECDSA |
| `results/environment.json` | Software versions and run parameters |
| `results_run.log` | Console output of the full run |

## Setup

Tested with Python 3.13.3 on Windows 11. liboqs 0.16.0 was built from source (MSVC, portable C, no AVX2).

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python check_env.py
```

## Running

```
python ledger_experiment.py                        # full run (about 1 hour)
python ledger_experiment.py --n-tx 1000 --trials 1 --out results_test   # quick test
```

Runs are seeded (`--seed pq-ledger`), so the transaction data are reproducible; key pairs and signatures are freshly generated in each run.
