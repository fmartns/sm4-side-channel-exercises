"""Reference answers for the SM4 side-channel exercises.

Look at these only after you have tried on your own.
"""

import math
import statistics

from side_channel import LINE_SIZE


# Exercise 1

def cache_line(index, line_size=64):
    return index // line_size


# Exercise 2

def fastest_line(reload_times):
    return min(range(len(reload_times)), key=lambda i: reload_times[i])


# Exercise 3

def welch_t(a, b):
    mean_a = statistics.mean(a)
    mean_b = statistics.mean(b)
    err = math.sqrt(statistics.variance(a) / len(a) + statistics.variance(b) / len(b))
    return (mean_a - mean_b) / err


# Exercise 4

def rk_byte_candidates(known_byte, observed_line, line_size=LINE_SIZE):
    return [
        rk_byte
        for rk_byte in range(256)
        if (known_byte ^ rk_byte) // line_size == observed_line
    ]


# Exercise 5

def indices_to_word(indices4):
    return (
        (indices4[0] << 24)
        | (indices4[1] << 16)
        | (indices4[2] << 8)
        | indices4[3]
    ) & 0xFFFFFFFF
