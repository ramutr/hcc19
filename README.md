# HCC-19 and hexsafe

Created 14 December 2026 by DATADOCTORZ. Version 0.1 (draft).

## Status: experimental

**HCC-19 (Hexagonal Chain Cipher) is an experimental stream cipher that has had no independent security analysis.**
Do not use it as the only protection for real data. We publish it so that cryptographers can try to break it.
See `SPEC.md` for the full specification, test results and what has not been analysed.

## What is here

| File | Purpose |
| --- | --- |
| `SPEC.md` | Full specification of HCC-19 |
| `hcc19_ref.py` | Reference implementation in Python |
| `test_vectors.py` | Checks the reference against the published test vectors |
| `analyze.c` | Statistical tests used for the evidence in the spec |
| `hexsafe.c` | Command-line file encryption tool |

## hexsafe

Encrypts files with a password. The protection is AES-256-GCM (1 MiB chunks, every chunk authenticated)
with the key derived by Argon2id, both from libsodium. The optional `--hex` option adds an HCC-19 layer
outside, with its own key. If HCC-19 were weak, the AES-256-GCM layer inside still protects the data.

    sudo apt install libsodium-dev
    gcc -O2 -Wall hexsafe.c -o hexsafe -lsodium

    ./hexsafe enc secret.txt secret.hxs          # password asked twice (min 12 characters)
    ./hexsafe enc --hex secret.txt secret.hxs    # with the experimental extra layer
    ./hexsafe dec secret.hxs secret_back.txt

A forgotten password cannot be recovered. hexsafe protects files at rest. It does not protect a computer
that already has malware on it. The code overwrites keys and buffers after use and flushes them from the
CPU cache on x86.

## Check the cipher

    python3 test_vectors.py

## Report findings

Weaknesses, distinguishers and negative results are welcome: open a GitHub issue or write to
your-real-address@example.com.
