# HCC-19 Hexagonal Chain Cipher: specification for public review

Created Dec 14, 2026 · DATADOCTORZ · Version 0.1 (draft)

## Status and call for review

HCC-19 is an experimental stream cipher that has had no independent security analysis. Do not use it as the only protection for real data. This document specifies it completely so that cryptographers can try to break it.

**Security goal (unproven).** For a secret 256-bit key, and a (nonce, counter) pair that is never reused under that key, the keystream should be indistinguishable from random bytes. We make no claim beyond this goal, and we have no proof.

**Intended use.** Only as an extra outer layer on top of a standard authenticated cipher (AES-256-GCM), with its own independent key. If HCC-19 turns out to be weak, the inner layer still protects the data.

**What we ask reviewers to try.** Distinguishers on the full 20 rounds or on reduced rounds; key recovery on reduced rounds; differential, linear, algebraic and related-key analysis; weaknesses in how key, nonce and counter enter the state. Please report findings, including negative ones, to: \[contact address to be added before publication\].

Author and affiliation: DATADOCTORZ. Version 0.1, created 14 December 2026.

## Design overview

HCC-19 keeps 19 words of 32 bits (608 bits) on the cells of a honeycomb: one centre cell and two rings around it. Each round updates the cells one after another in a chain. Every cell mixes in the cell updated just before it and one grid neighbour, so a change travels through the chain within a single round.

```
    15  14  13
  16  05  04  12
17  06  00  03  11
  18  01  02  10
    07  08  09
```

Only addition, rotation and XOR are used. There are no lookup tables and no branches or memory addresses that depend on secret data, which makes cache-timing leaks unlikely. The cipher runs in counter mode: each 76-byte block depends only on key, nonce and block number, so blocks can be computed in parallel. The final state is added to the initial state, so one block cannot be run backwards.

## Parameters and notation

| Item | Value |
| --- | --- |
| State | 19 words of 32 bits, x\[0\] to x\[18\] |
| Key | 256 bits = 8 words K\[0..7\] |
| Nonce | 96 bits = 3 words N\[0..2\] |
| Counter | 32-bit block number c, starting at 0 |
| Block size | 76 bytes (19 words), so at most 2^32 blocks (about 326 GB) per key and nonce |
| Rounds | 20 |
| Rotation amounts | 16, 12, 8, 7 (used in turn by (t + i) mod 4) |
| Constants C\[0..6\] | 0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0, 0x082efa98 (hex digits of the fraction of pi) |
| Byte order | Words are read and written little-endian |

Notation: ⊞ is addition modulo 2^32, ⊕ is XOR, ⋘ is rotation left of a 32-bit word. Words of key and nonce are read from bytes in little-endian order. Round numbers t run from 0 to 19.

## Honeycomb grid and neighbour table

Cells are placed with axial coordinates (q, r). The six directions, in this fixed order, are d0 = (1, 0), d1 = (1, -1), d2 = (0, -1), d3 = (-1, 0), d4 = (-1, 1), d5 = (0, 1).

**Numbering.** Cell 0 is (0, 0). Ring 1 (cells 1 to 6): start at (-1, 1); for each direction d0 to d5 in turn, record the cell, then step once in that direction. Ring 2 (cells 7 to 18): start at (-2, 2); for each direction d0 to d5 in turn, record the cell and step in that direction, twice per direction.

**Neighbour list nb\[i\].** For cell i, go through d0 to d5 in order and keep the cells that lie inside the 19 cells. The list length is deg(i): 6 for cells 0 to 6, and 3 or 4 for cells 7 to 18.

| Cell | (q, r) | nb\[i\] |
| --- | --- | --- |
| 0 | (0, 0) | 3, 4, 5, 6, 1, 2 |
| 1 | (-1, 1) | 2, 0, 6, 18, 7, 8 |
| 2 | (0, 1) | 10, 3, 0, 1, 8, 9 |
| 3 | (1, 0) | 11, 12, 4, 0, 2, 10 |
| 4 | (1, -1) | 12, 13, 14, 5, 0, 3 |
| 5 | (0, -1) | 4, 14, 15, 16, 6, 0 |
| 6 | (-1, 0) | 0, 5, 16, 17, 18, 1 |
| 7 | (-2, 2) | 8, 1, 18 |
| 8 | (-1, 2) | 9, 2, 1, 7 |
| 9 | (0, 2) | 10, 2, 8 |
| 10 | (1, 1) | 11, 3, 2, 9 |
| 11 | (2, 0) | 12, 3, 10 |
| 12 | (2, -1) | 13, 4, 3, 11 |
| 13 | (2, -2) | 14, 4, 12 |
| 14 | (1, -2) | 13, 15, 5, 4 |
| 15 | (0, -2) | 14, 16, 5 |
| 16 | (-1, -1) | 5, 15, 17, 6 |
| 17 | (-2, 0) | 6, 16, 18 |
| 18 | (-2, 1) | 1, 6, 17, 7 |

## Keystream function, step by step

Input: key K\[0..7\], nonce N\[0..2\], block number c. Output: 76 keystream bytes.

1. **Load the state.** x\[0..7\] = K\[0..7\]; x\[8..10\] = N\[0..2\]; x\[11\] = c; x\[12..18\] = C\[0..6\]. Save a copy s = x.
2. **Run 20 rounds.** For t = 0, 1, ..., 19:
   1. x\[0\] = x\[0\] ⊕ (t + 1).
   2. For i = 0, 1, ..., 18, in this order:
      1. p = (i + 18) mod 19, the previous cell in the chain.
      2. m = nb\[i\]\[t mod deg(i)\].
      3. If m = p, use m = nb\[i\]\[(t + 1) mod deg(i)\] instead.
      4. r = the rotation amount number ((t + i) mod 4) of 16, 12, 8, 7.
      5. x\[i\] = (x\[i\] ⊕ (x\[p\] ⊞ x\[m\])) ⋘ r.
3. **Add the start back.** z\[i\] = x\[i\] ⊞ s\[i\] for every i.
4. **Serialise.** Write z\[0\], ..., z\[18\] as 32-bit little-endian words, giving 76 bytes.

Cells are updated in place and in order. When cell i is updated, x\[p\] is already new for i > 0, while for i = 0 the cell x\[18\] still holds the previous round's value. A neighbour m with m < i is already new, and one with m > i is still old.

**Encrypting data.** Block number c produces keystream bytes 76c to 76c + 75. XOR them with the data. Decryption is the same operation.

## Use inside hexsafe

The file tool hexsafe uses HCC-19 only as an optional outer layer (option --hex), around AES-256-GCM.

1. A password is turned into a 256-bit master key with Argon2id.
2. Two independent subkeys are derived from it with libsodium crypto\_kdf (context HEXSAFE1): subkey 1 for AES-256-GCM, subkey 2 as the HCC-19 key.
3. The data is cut into chunks of 1 MiB. Each chunk is encrypted and authenticated with AES-256-GCM. The file header and a last-chunk flag are authenticated data.
4. With --hex, the encrypted chunk (data plus 16-byte tag) is then XORed with the HCC-19 keystream. The nonce is N\[0\] and N\[1\] from 8 random bytes in the file header, and N\[2\] is the chunk number. The block counter starts at 0 in every chunk.

On opening, the HCC-19 layer is removed first and AES-256-GCM is checked afterwards. HCC-19 gives no integrity of its own: any change to the outer layer changes the inner data and is rejected by AES-256-GCM.

## Evidence so far

The tests found no simple bias from 3 rounds on, and clear bias at 1 and 2 rounds. They exclude only simple statistical weaknesses and prove nothing about security.

**Method.** For each round count, one random key and nonce produced 4 MiB of keystream (counters 0 upward). Separately, for each of the 256 key bits, 96 nonce bits and 32 counter bits, 20,000 random input pairs differing in that single bit were compared, and every one of the 608 output bits was checked for flipping with probability 1/2. About 234,000 bit positions are tested per round count, so pure noise gives a worst-case z-score near 4.9.

| Rounds | Keystream test | Worst bias z-score (key bit / nonce bit / counter bit) | Result |
| --- | --- | --- | --- |
| 1 | Fails: monobit z = 54, byte chi-square 3.4 million | 141 / 141 / 141 | Broken by simple tests |
| 2 | Passes: monobit z = 0.4, chi-square 234 | 141 / 140 / 84 | Some output bits always or never flip |
| 3 | Passes: z = -0.1, chi-square 298 | 5.1 / 4.3 / 4.6 | Noise level |
| 4 | Passes: z = -1.5, chi-square 302 | 4.5 / 4.2 / 4.4 | Noise level |
| 6 | Passes: z = 0.6, chi-square 279 | 4.4 / 4.0 / 4.3 | Noise level |
| 10 | Passes: z = -2.2, chi-square 263 | 4.9 / 4.3 / 3.9 | Noise level |
| 20 | Passes: z = -1.2, chi-square 263 | 4.2 / 4.4 / 3.9 | Noise level |

A chi-square value near 255 (with a spread of about 23) is expected for random bytes. A single flipped input bit changes on average 304 of the 608 output bits, exactly half, from round 3 onward.

**Implementation checks.** Three independent implementations produce identical keystream: the C program, the C vector kernel run on SoftGPU 1.4.6, and the Python reference below. The tool passed round-trip tests at all chunk boundaries and rejected every changed or truncated file in our tests.

**Margin.** Simple biases vanish at 3 rounds, and the design uses 20, about 6.7 times more.

## What has not been analysed

None of the following has been done. Any one of them could reveal a weakness.

- Searches for differential and linear trails, with bounds on their probability or correlation.
- Algebraic, SAT and MILP analysis, and integral or division-property attacks.
- Rotational and slide properties. Rotation amounts repeat with period 4, and the round constant touches only cell 0.
- Related-key and related-nonce attacks. Key, nonce and counter sit side by side in the initial state.
- Slow start of diffusion: one round changes only about 96 of 608 output bits for a single flipped input bit, and the chain is not symmetric between cells.
- The chain order: cell 0 uses the previous round's value of cell 18, so each round starts with a weaker dependency than the rest.
- Constant-time behaviour verified with a measurement tool on real hardware. The design has no secret-dependent tables or branches, but this was reasoned about and not measured.
- Key commitment and multi-key security.
- Big-endian machines. The implementations assume little-endian byte order.

Limits: at most 2^32 blocks per key and nonce, and no proof of any kind.

## Test vectors

All vectors use key bytes 00 01 02 ... 1f, which as little-endian words are K\[0\] = 0x03020100 up to K\[7\] = 0x1f1e1d1c. The nonce words are N\[0\] = 0x03020100, N\[1\] = 0x07060504, N\[2\] = 0x0b0a0908. Each line lists the 19 output words z\[0\] to z\[18\] in hexadecimal. The vectors were computed with the Python reference below and checked against the C implementation.

**Counter 0, 20 rounds**

```
af471c07 a1841de1 19445762 6c69d86e bc4f59c1 ecd381f7 f37a480f eee64ec1
369dd410 99b22213 e3208144 9dac56b4 eb4120bd 31ef0d52 e6139aba fd2fdd3a
db7364c3 ec820ec6 8d23032e
```

**Counter 1, 20 rounds**

```
9596fc6f e0b514ff 558cd967 31eddfb1 cf29781c 34a99de8 21cdf534 0a5b0b6c
38e8df71 89f6463d e06d1668 90543526 8da43f6a 91d6b2e3 03b34751 852d9791
07527593 ef5a9f2d d1e47f87
```

**Counter 0, 3 rounds (reduced, for checking implementations)**

```
2afe4c1e 963cbb5e 87ca67e5 403956f5 2cfb2e47 56bc2670 c7fcb781 24eb4501
9c2e6e2b b756aed7 9f26e2d5 ebbcfd70 9e54f077 b86abd8e 738e67a5 895d865a
0f365163 82152c07 79f2530b
```

**Counter 0, 2 rounds (reduced, known to be weak)**

```
0a7529b2 5e2addab f4f886c0 d99d77a6 ea6e2a61 2a3a962f d55883c5 ec60cbb6
c19cf352 306fad88 ffe6a5b4 50a19766 17d1bd64 e4f8ac0e c2343091 94e32346
88baed15 498cb8a4 0e5f4e77
```

**All-zero key, nonce and counter, 20 rounds**

```
7f885fd3 496e66e3 b5c74be4 73aaae91 25581156 77e1d8e1 7a8e22d2 82bf9569
adc7841c c0d87263 05c5aa3f 38ffff7c d0446bc7 9d93738d efc7a4e9 9c826816
f9ea0264 bb219d9c 0b8eb801
```

## Reference implementation

Python, written for clarity and not for speed. It builds the grid from the rules above and produces one 76-byte keystream block. Created 14 December 2026.

```python
import struct
M = 0xffffffff
def rotl(v, r): return ((v << r) | (v >> (32 - r))) & M

D = [(1, 0), (1, -1), (0, -1), (-1, 0), (-1, 1), (0, 1)]   # d0..d5
def cells():
    c = [(0, 0)]
    for k in (1, 2):                       # ring 1, then ring 2
        a, b = -k, k
        for s in range(6):
            for _ in range(k):
                c.append((a, b)); a += D[s][0]; b += D[s][1]
    return c
CELLS = cells()
NB = [[CELLS.index((q + dq, r + dr)) for dq, dr in D if (q + dq, r + dr) in CELLS]
      for q, r in CELLS]
C = [0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344,
     0xa4093822, 0x299f31d0, 0x082efa98]
ROT = [16, 12, 8, 7]

def block(key, nonce, ctr, rounds=20):
    # key: 8 words, nonce: 3 words, ctr: 32-bit block number
    x = list(key) + list(nonce) + [ctr] + C
    s = x[:]
    for t in range(rounds):
        x[0] ^= t + 1
        for i in range(19):
            p = (i + 18) % 19
            m = NB[i][t % len(NB[i])]
            if m == p:
                m = NB[i][(t + 1) % len(NB[i])]
            x[i] = rotl(x[i] ^ ((x[p] + x[m]) & M), ROT[(t + i) % 4])
    return struct.pack('<19I', *[(x[i] + s[i]) & M for i in range(19)])
```

Created 14 December 2026 by DATADOCTORZ. Version history: 0.1, first draft for public review.
