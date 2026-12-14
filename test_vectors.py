# test_vectors.py - checks hcc19_ref.py against the published vectors. Created 14 Dec 2026.
import struct, hcc19_ref as h
key = struct.unpack('<8I', bytes(range(32)))
non = (0x03020100, 0x07060504, 0x0b0a0908)
def words(b): return ' '.join('%08x' % w for w in struct.unpack('<19I', b))
V = [
 (key, non, 0, 20, "af471c07 a1841de1 19445762 6c69d86e bc4f59c1 ecd381f7 f37a480f eee64ec1 369dd410 99b22213 e3208144 9dac56b4 eb4120bd 31ef0d52 e6139aba fd2fdd3a db7364c3 ec820ec6 8d23032e"),
 (key, non, 1, 20, "9596fc6f e0b514ff 558cd967 31eddfb1 cf29781c 34a99de8 21cdf534 0a5b0b6c 38e8df71 89f6463d e06d1668 90543526 8da43f6a 91d6b2e3 03b34751 852d9791 07527593 ef5a9f2d d1e47f87"),
 (key, non, 0, 3, "2afe4c1e 963cbb5e 87ca67e5 403956f5 2cfb2e47 56bc2670 c7fcb781 24eb4501 9c2e6e2b b756aed7 9f26e2d5 ebbcfd70 9e54f077 b86abd8e 738e67a5 895d865a 0f365163 82152c07 79f2530b"),
 (key, non, 0, 2, "0a7529b2 5e2addab f4f886c0 d99d77a6 ea6e2a61 2a3a962f d55883c5 ec60cbb6 c19cf352 306fad88 ffe6a5b4 50a19766 17d1bd64 e4f8ac0e c2343091 94e32346 88baed15 498cb8a4 0e5f4e77"),
 ((0,)*8, (0, 0, 0), 0, 20, "7f885fd3 496e66e3 b5c74be4 73aaae91 25581156 77e1d8e1 7a8e22d2 82bf9569 adc7841c c0d87263 05c5aa3f 38ffff7c d0446bc7 9d93738d efc7a4e9 9c826816 f9ea0264 bb219d9c 0b8eb801"),
]
for k, n, c, r, want in V:
    got = words(h.block(k, n, c, r))
    assert got == want, (c, r, got)
print("all", len(V), "test vectors match")
