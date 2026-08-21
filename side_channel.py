"""SM4 side-channel lab: Flush+Reload → statistics → recover the key.

SM4 building blocks mirror openssl/crypto/sm4/sm4.c
(rotl, load_u32_be, store_u32_be, SM4_T_non_lin_sub, SM4_T_slow, SM4_key_sub,
ossl_sm4_set_key, ossl_sm4_encrypt).

This is a teaching lab in YOUR process. Portable Python cannot issue clflush
on every OS (Apple Silicon has no clflush). The lab runs the Flush+Reload
protocol against a direct-mapped cache in-process: each S-box index has its
own line (T-table-style spread), hit and miss do real work, and times come
from time.perf_counter_ns() on the reader's machine.

This is NOT a guide to attack other people's systems.

You implement the helpers marked with NotImplementedError.
"""

from __future__ import annotations

import math
import random
import statistics
import time
from unittest import TestCase

MASK_32 = 0xFFFFFFFF
# Typical CPU: 64-byte lines (4 for SM4_S) so a hit names a region, not a
# byte. This lab gives each S-box index its own line, the same idea as
# spreading a T-table: Flush+Reload then names the index and the math can
# finish at the master key. Hit vs miss still do real work; times come
# from perf_counter_ns() on the reader's machine.
LINE_SIZE = 1
N_LINES = 256 // LINE_SIZE
HIT_ITERS = 20
MISS_ITERS = 200
SBOX_SPACE = "sbox"
ATK_SPACE = "atk"

SM4_S = [
    0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7, 0x16, 0xB6, 0x14, 0xC2,
    0x28, 0xFB, 0x2C, 0x05, 0x2B, 0x67, 0x9A, 0x76, 0x2A, 0xBE, 0x04, 0xC3,
    0xAA, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99, 0x9C, 0x42, 0x50, 0xF4,
    0x91, 0xEF, 0x98, 0x7A, 0x33, 0x54, 0x0B, 0x43, 0xED, 0xCF, 0xAC, 0x62,
    0xE4, 0xB3, 0x1C, 0xA9, 0xC9, 0x08, 0xE8, 0x95, 0x80, 0xDF, 0x94, 0xFA,
    0x75, 0x8F, 0x3F, 0xA6, 0x47, 0x07, 0xA7, 0xFC, 0xF3, 0x73, 0x17, 0xBA,
    0x83, 0x59, 0x3C, 0x19, 0xE6, 0x85, 0x4F, 0xA8, 0x68, 0x6B, 0x81, 0xB2,
    0x71, 0x64, 0xDA, 0x8B, 0xF8, 0xEB, 0x0F, 0x4B, 0x70, 0x56, 0x9D, 0x35,
    0x1E, 0x24, 0x0E, 0x5E, 0x63, 0x58, 0xD1, 0xA2, 0x25, 0x22, 0x7C, 0x3B,
    0x01, 0x21, 0x78, 0x87, 0xD4, 0x00, 0x46, 0x57, 0x9F, 0xD3, 0x27, 0x52,
    0x4C, 0x36, 0x02, 0xE7, 0xA0, 0xC4, 0xC8, 0x9E, 0xEA, 0xBF, 0x8A, 0xD2,
    0x40, 0xC7, 0x38, 0xB5, 0xA3, 0xF7, 0xF2, 0xCE, 0xF9, 0x61, 0x15, 0xA1,
    0xE0, 0xAE, 0x5D, 0xA4, 0x9B, 0x34, 0x1A, 0x55, 0xAD, 0x93, 0x32, 0x30,
    0xF5, 0x8C, 0xB1, 0xE3, 0x1D, 0xF6, 0xE2, 0x2E, 0x82, 0x66, 0xCA, 0x60,
    0xC0, 0x29, 0x23, 0xAB, 0x0D, 0x53, 0x4E, 0x6F, 0xD5, 0xDB, 0x37, 0x45,
    0xDE, 0xFD, 0x8E, 0x2F, 0x03, 0xFF, 0x6A, 0x72, 0x6D, 0x6C, 0x5B, 0x51,
    0x8D, 0x1B, 0xAF, 0x92, 0xBB, 0xDD, 0xBC, 0x7F, 0x11, 0xD9, 0x5C, 0x41,
    0x1F, 0x10, 0x5A, 0xD8, 0x0A, 0xC1, 0x31, 0x88, 0xA5, 0xCD, 0x7B, 0xBD,
    0x2D, 0x74, 0xD0, 0x12, 0xB8, 0xE5, 0xB4, 0xB0, 0x89, 0x69, 0x97, 0x4A,
    0x0C, 0x96, 0x77, 0x7E, 0x65, 0xB9, 0xF1, 0x09, 0xC5, 0x6E, 0xC6, 0x84,
    0x18, 0xF0, 0x7D, 0xEC, 0x3A, 0xDC, 0x4D, 0x20, 0x79, 0xEE, 0x5F, 0x3E,
    0xD7, 0xCB, 0x39, 0x48,
]

FK = [0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC]
CK = [
    0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269,
    0x70777E85, 0x8C939AA1, 0xA8AFB6BD, 0xC4CBD2D9,
    0xE0E7EEF5, 0xFC030A11, 0x181F262D, 0x343B4249,
    0x50575E65, 0x6C737A81, 0x888F969D, 0xA4ABB2B9,
    0xC0C7CED5, 0xDCE3EAF1, 0xF8FF060D, 0x141B2229,
    0x30373E45, 0x4C535A61, 0x686F767D, 0x848B9299,
    0xA0A7AEB5, 0xBCC3CAD1, 0xD8DFE6ED, 0xF4FB0209,
    0x10171E25, 0x2C333A41, 0x484F565D, 0x646B7279,
]


def rotl(a, n):
    a &= MASK_32
    n %= 32
    if n == 0:
        return a
    return (((a << n) & MASK_32) | (a >> (32 - n))) & MASK_32


def load_u32_be(b, n):
    i = 4 * n
    return ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) & MASK_32


def store_u32_be(v):
    v &= MASK_32
    return bytes([(v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF])


def sm4_L(b):
    b &= MASK_32
    return (b ^ rotl(b, 2) ^ rotl(b, 10) ^ rotl(b, 18) ^ rotl(b, 24)) & MASK_32


def sm4_L_prime(b):
    b &= MASK_32
    return (b ^ rotl(b, 13) ^ rotl(b, 23)) & MASK_32


def _spin(n):
    acc = 0
    for i in range(n):
        acc ^= i
    return acc


# --- exercises: you implement these ---


def cache_line(index, line_size=64):
    """Return which cache line (0-based) contains this S-box index."""
    raise NotImplementedError("Implement cache_line")


def fastest_line(reload_times):
    """Index of the fastest reload (Flush+Reload hit)."""
    raise NotImplementedError("Implement fastest_line")


def welch_t(a, b):
    """Welch's t statistic for two samples (means difference / pooled noise)."""
    raise NotImplementedError("Implement welch_t")


def rk_byte_candidates(known_byte, observed_line, line_size=LINE_SIZE):
    """Possible round-key bytes consistent with one observed cache line.

    The S-box index is known_byte XOR rk_byte. Keep every rk_byte in 0..255
    whose index falls in observed_line.
    """
    raise NotImplementedError("Implement rk_byte_candidates")


def indices_to_word(indices4):
    """Pack 4 bytes into one 32-bit big-endian word."""
    raise NotImplementedError("Implement indices_to_word")


# --- ready: cache + SM4 + attack pipeline ---


class LabCache:
    """Direct-mapped cache: one set per S-box index (T-table-style spread).

    A tag is (space, line): SBOX_SPACE for the victim table, ATK_SPACE for
    the attacker's Prime+Probe buffer. Hit and miss run a busy loop so
    time.perf_counter_ns() records a real gap on the reader's machine.
    """

    def __init__(self, n_sets=N_LINES):
        self.n_sets = n_sets
        self.tag = [None] * n_sets

    def flush(self, line=None):
        if line is None:
            self.tag = [None] * self.n_sets
        else:
            self.tag[line] = None

    def access(self, space, line):
        hit = self.tag[line] == (space, line)
        _spin(HIT_ITERS if hit else MISS_ITERS)
        self.tag[line] = (space, line)
        return hit

    def timed_access(self, space, line):
        start = time.perf_counter_ns()
        self.access(space, line)
        return time.perf_counter_ns() - start

    def reload_sbox_times(self):
        return [self.timed_access(SBOX_SPACE, line) for line in range(self.n_sets)]

    def probe_atk_times(self):
        return [self.timed_access(ATK_SPACE, line) for line in range(self.n_sets)]


CACHE = LabCache()
_last_observed_lines: list[int] = []
_last_reload_times: list[list[int]] = []


def flush_reload_sbox(victim_index):
    """One Flush+Reload round against the S-box cache line of victim_index.

    Returns (hit_line, reload_times). Relies on cache_line and fastest_line.
    """
    line = cache_line(victim_index, LINE_SIZE)
    CACHE.flush()
    CACHE.access(SBOX_SPACE, line)
    times = CACHE.reload_sbox_times()
    return fastest_line(times), times


def prime_probe_sbox(victim_index):
    """One Prime+Probe round. Slowest probe is the evicted (victim) line."""
    line = cache_line(victim_index, LINE_SIZE)
    CACHE.flush()
    for primed in range(N_LINES):
        CACHE.access(ATK_SPACE, primed)
    CACHE.access(SBOX_SPACE, line)
    return CACHE.probe_atk_times()


def SM4_T_non_lin_sub(X):
    """tau without touching the cache (attacker-side / recovery math)."""
    X &= MASK_32
    b0 = (X >> 24) & 0xFF
    b1 = (X >> 16) & 0xFF
    b2 = (X >> 8) & 0xFF
    b3 = X & 0xFF
    return ((SM4_S[b0] << 24) | (SM4_S[b1] << 16) | (SM4_S[b2] << 8) | SM4_S[b3]) & MASK_32


def _sbox_flush_reload(index):
    if not 0 <= index <= 255:
        raise ValueError(index)
    hit_line, times = flush_reload_sbox(index)
    _last_observed_lines.append(hit_line)
    _last_reload_times.append(times)
    return SM4_S[index]


def SM4_T_non_lin_sub_observed(X):
    X &= MASK_32
    b0 = (X >> 24) & 0xFF
    b1 = (X >> 16) & 0xFF
    b2 = (X >> 8) & 0xFF
    b3 = X & 0xFF
    return (
        (_sbox_flush_reload(b0) << 24)
        | (_sbox_flush_reload(b1) << 16)
        | (_sbox_flush_reload(b2) << 8)
        | _sbox_flush_reload(b3)
    ) & MASK_32


def SM4_T_slow(X):
    return sm4_L(SM4_T_non_lin_sub(X))


def SM4_T_slow_observed(X):
    return sm4_L(SM4_T_non_lin_sub_observed(X))


def SM4_key_sub(X):
    return sm4_L_prime(SM4_T_non_lin_sub(X))


def ossl_sm4_set_key(key):
    if len(key) != 16:
        raise ValueError("key: 16 bytes")
    K0 = load_u32_be(key, 0) ^ FK[0]
    K1 = load_u32_be(key, 1) ^ FK[1]
    K2 = load_u32_be(key, 2) ^ FK[2]
    K3 = load_u32_be(key, 3) ^ FK[3]
    rk = []
    for i in range(32):
        mix = K1 ^ K2 ^ K3 ^ CK[i]
        new = (K0 ^ SM4_key_sub(mix)) & MASK_32
        rk.append(new)
        K0, K1, K2, K3 = K1, K2, K3, new
    return rk


def ossl_sm4_encrypt(in_bytes, key):
    """Encrypt one block. Side effect: Flush+Reload each enc-round S-box lookup."""
    global _last_observed_lines, _last_reload_times
    _last_observed_lines = []
    _last_reload_times = []
    rk = ossl_sm4_set_key(key)
    X = [load_u32_be(in_bytes, n) for n in range(4)]
    for i in range(32):
        mix = X[i + 1] ^ X[i + 2] ^ X[i + 3] ^ rk[i]
        X.append((X[i] ^ SM4_T_slow_observed(mix)) & MASK_32)
    return (
        store_u32_be(X[35])
        + store_u32_be(X[34])
        + store_u32_be(X[33])
        + store_u32_be(X[32])
    )


def collect_hit_miss_times(key, plaintext=None):
    """Reload times for Flush+Reload hits vs misses (one encryption)."""
    if plaintext is None:
        plaintext = LAB_PLAINTEXT
    ossl_sm4_encrypt(plaintext, key)
    hits = []
    misses = []
    for times in _last_reload_times:
        hit = fastest_line(times)
        hits.append(times[hit])
        misses.extend(times[i] for i in range(len(times)) if i != hit)
    return hits, misses


def leakage_detected(hits, misses, threshold=5.0):
    """True if hit reloads are systematically faster than miss reloads."""
    return welch_t(hits, misses) <= -threshold


def _word_bytes(word):
    word &= MASK_32
    return [(word >> 24) & 0xFF, (word >> 16) & 0xFF, (word >> 8) & 0xFF, word & 0xFF]


def _forward_state(plaintext, rk_so_far):
    X = [load_u32_be(plaintext, n) for n in range(4)]
    for i, rki in enumerate(rk_so_far):
        mix = X[i + 1] ^ X[i + 2] ^ X[i + 3] ^ rki
        X.append((X[i] ^ SM4_T_slow(mix)) & MASK_32)
    return X


def recover_rk_from_traces(traces):
    """Recover 32 round keys from (plaintext, 128 observed lines) traces."""
    rk = []
    for i in range(32):
        cands = [set(range(256)) for _ in range(4)]
        for plaintext, lines in traces:
            if len(lines) != 128:
                raise ValueError(f"expected 128 lines, got {len(lines)}")
            X = _forward_state(plaintext, rk)
            known = _word_bytes(X[i + 1] ^ X[i + 2] ^ X[i + 3])
            for b in range(4):
                cands[b] &= set(rk_byte_candidates(known[b], lines[4 * i + b]))
        recovered = []
        for b in range(4):
            if len(cands[b]) != 1:
                raise ValueError(
                    f"round {i} byte {b}: {len(cands[b])} candidates left"
                )
            recovered.append(next(iter(cands[b])))
        rk.append(indices_to_word(recovered))
    return rk


def reverse_key_schedule(rk):
    """From rk[0..31], recover the 16-byte master key."""
    K0, K1, K2, K3 = rk[28], rk[29], rk[30], rk[31]
    for i in range(31, -1, -1):
        new = K3
        old_K1, old_K2, old_K3 = K0, K1, K2
        old_K0 = (new ^ SM4_key_sub(old_K1 ^ old_K2 ^ old_K3 ^ CK[i])) & MASK_32
        K0, K1, K2, K3 = old_K0, old_K1, old_K2, old_K3

    mk0 = (K0 ^ FK[0]) & MASK_32
    mk1 = (K1 ^ FK[1]) & MASK_32
    mk2 = (K2 ^ FK[2]) & MASK_32
    mk3 = (K3 ^ FK[3]) & MASK_32
    return store_u32_be(mk0) + store_u32_be(mk1) + store_u32_be(mk2) + store_u32_be(mk3)


def collect_line_traces(key, n_traces=1, seed=0):
    rng = random.Random(seed)
    traces = []
    for _ in range(n_traces):
        plaintext = bytes(rng.getrandbits(8) for _ in range(16))
        ossl_sm4_encrypt(plaintext, key)
        traces.append((plaintext, list(_last_observed_lines)))
    return traces


def attack_recover_key(key, n_traces=1, seed=0):
    """Flush+Reload several known plaintexts → round keys → master key.

    `key` is the victim secret (unknown to a real attacker; known here so the
    victim can encrypt). The attacker only uses observed cache lines + plaintext.
    """
    traces = collect_line_traces(key, n_traces=n_traces, seed=seed)
    rk = recover_rk_from_traces(traces)
    return reverse_key_schedule(rk)


LAB_KEY = b"minha-senha-sm4!"
LAB_PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")


class SideChannelTest(TestCase):
    def test_cache_line(self):
        self.assertEqual(cache_line(0, 64), 0)
        self.assertEqual(cache_line(63, 64), 0)
        self.assertEqual(cache_line(64, 64), 1)
        self.assertEqual(cache_line(0xA1, 64), 2)
        self.assertEqual(cache_line(255, 64), 3)
        self.assertEqual(cache_line(0xA1, 1), 0xA1)

    def test_fastest_line(self):
        self.assertEqual(fastest_line([90, 10, 80, 70]), 1)
        self.assertEqual(fastest_line([5, 40, 40, 40]), 0)

    def test_welch_t(self):
        a = [10.0, 11.0, 9.0, 10.5, 10.2]
        b = [20.0, 21.0, 19.0, 20.5, 20.2]
        t = welch_t(a, b)
        self.assertLess(t, -5.0)
        self.assertAlmostEqual(welch_t(a, a), 0.0, places=9)

    def test_rk_byte_candidates(self):
        known = 0x11
        line = cache_line(0xA1, LINE_SIZE)
        cands = rk_byte_candidates(known, line)
        self.assertIn(known ^ 0xA1, cands)
        self.assertEqual(len(cands), LINE_SIZE)
        for k in cands:
            self.assertEqual(cache_line(known ^ k, LINE_SIZE), line)

    def test_indices_to_word(self):
        self.assertEqual(indices_to_word([0xA1, 0xB2, 0xC3, 0xD4]), 0xA1B2C3D4)

    def test_detect_leakage(self):
        hits, misses = collect_hit_miss_times(LAB_KEY)
        self.assertTrue(leakage_detected(hits, misses, threshold=5.0))

    def test_recover_password(self):
        recovered = attack_recover_key(LAB_KEY, n_traces=1, seed=1)
        self.assertEqual(recovered, LAB_KEY)
