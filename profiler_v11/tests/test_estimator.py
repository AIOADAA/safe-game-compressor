import math
import os
import random
import unittest
import zlib
from unittest.mock import patch

from sgc_profiler import estimator as e
from tests.support import GameCase

JAVA = bytes.fromhex("cafebabe0000003d00110a00020003")
FAT = bytes.fromhex("cafebabe00000002010000070100000c")


class Entropy(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(e.shannon_entropy(b""), 0.0)

    def test_constant(self):
        self.assertEqual(e.shannon_entropy(b"\xff" * 20000), 0)

    def test_binary(self):
        self.assertEqual(e.shannon_entropy(b"ABBA"), 1.0)

    def test_all_symbols(self):
        self.assertEqual(e.shannon_entropy(bytes(range(256)) * 3), 8.0)

    def test_unequal(self):
        self.assertAlmostEqual(e.shannon_entropy(b"aaab"), 2 - 0.75 * math.log2(3))

    def test_permutation(self):
        data = random.Random(42).randbytes(10003)
        self.assertEqual(e.shannon_entropy(data), e.shannon_entropy(data[::-1]))


class Magic(unittest.TestCase):
    def test_mz(self):
        self.assertEqual(e.detect_magic(b"MZany"), "mz")

    def test_elf(self):
        self.assertTrue(e.is_executable_magic(b"\x7fELF"))

    def test_script(self):
        self.assertTrue(e.is_executable_magic(b"#!/bin/example"))

    def test_thin_mach_all_byte_orders(self):
        for sig in ("feedface", "cefaedfe", "feedfacf", "cffaedfe"):
            with self.subTest(sig=sig):
                self.assertEqual(e.detect_magic(bytes.fromhex(sig)), "mach_o")

    def test_fat_32(self):
        self.assertEqual(e.detect_magic(FAT), "mach_o_fat")
        self.assertTrue(e.is_executable_magic(FAT))

    def test_fat_64_and_swapped(self):
        for sig in ("cafebabf", "bfbafeca", "bebafeca"):
            self.assertTrue(e.is_executable_magic(bytes.fromhex(sig) + bytes(30)))

    def test_truncated_fat(self):
        for size in range(4, 8):
            self.assertTrue(e.is_executable_magic(JAVA[:size]))

    def test_java_versions(self):
        for major in [45, 52, 61, 65, 69]:
            head = JAVA[:6] + major.to_bytes(2, "big") + JAVA[8:]
            self.assertEqual(e.detect_magic(head), "java_class")
            self.assertFalse(e.is_executable_magic(head))

    def test_preview_java_version(self):
        self.assertFalse(e.is_executable_magic(JAVA[:4] + b"\xff\xff" + JAVA[6:]))

    def test_52_slices_not_java(self):
        self.assertTrue(e.is_executable_magic(FAT[:7] + b"\x34" + FAT[8:]))

    def test_implausible_version(self):
        self.assertTrue(e.is_executable_magic(JAVA[:6] + b"\xff\xfe" + JAVA[8:]))

    def test_ordinary_short_data(self):
        for head in (b"", b"M", b"text", b"MxZ", b"not #!"):
            self.assertIsNone(e.detect_magic(head))


class Planning(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(e.sample_plan(0), ())

    def test_full(self):
        self.assertEqual(e.sample_plan(85, 85), ((0, 85),))

    def test_three_equal_windows(self):
        self.assertEqual(e.sample_plan(1200, 300), ((0, 100), (550, 100), (1100, 100)))

    def test_tiny_budget_fails_closed(self):
        with self.assertRaisesRegex(e.Refused, "header_budget"):
            e.sample_plan(256, 8)

    def test_invalid_budgets(self):
        for cap in (True, False, 0, -1, 1.5, e.MAX_BYTES + 1):
            with self.assertRaises(ValueError):
                e.sample_plan(2, cap)

    def test_negative_size(self):
        with self.assertRaises(ValueError):
            e.sample_plan(-1, 12)

    def test_exhaustive_nonoverlap(self):
        for size in (*range(1, 140), 2**62):
            for cap in range(12, 150):
                plan = e.sample_plan(size, cap)
                self.assertEqual(sum(n for _, n in plan), min(size, cap))
                self.assertEqual(plan[0][0], 0)
                end = 0
                for start, length in plan:
                    self.assertGreaterEqual(start, end)
                    self.assertGreater(length, 0)
                    end = start + length
                    self.assertLessEqual(end, size)


class Estimation(GameCase):
    def mixed(self, n):
        data = bytes(n) + random.Random(44).randbytes(65536 - n)
        return e.estimate_file(self.asset(data=data))

    def test_high_gain(self):
        r = self.mixed(65536)
        self.assertEqual(r.category, e.HIGH_GAIN)
        self.assertLess(0, r.estimated_savings_bytes[0])
        self.assertLess(r.estimated_savings_bytes[0], r.estimated_savings_bytes[1])
        self.assertLess(r.estimated_savings_bytes[1], r.size_bytes)

    def test_medium_gain(self):
        self.assertEqual(self.mixed(19660).category, e.MEDIUM_GAIN)

    def test_low_gain(self):
        self.assertEqual(self.mixed(11796).category, e.LOW_GAIN)

    def test_no_gain(self):
        r = self.mixed(0)
        self.assertEqual(r.category, e.SKIP_INCOMPRESSIBLE)
        self.assertEqual(r.estimated_savings_bytes, (0, 0))

    def test_empty_data(self):
        r = e.estimate_file(self.asset(data=b""))
        self.assertEqual(r.category, e.SKIP_INCOMPRESSIBLE)
        self.assertEqual(r.zlib_ratios, (1, 1))
        self.assertEqual(r.entropy, 0)

    def test_small_sample_no_savings(self):
        result = e.estimate_file(self.asset(), 63)
        self.assertEqual(result.estimated_savings_bytes, (0, 0))

    def test_java_class_profiled(self):
        r = e.estimate_file(self.asset("asset.class", JAVA + bytes(256)))
        self.assertEqual(r.sampled_bytes, len(JAVA) + 256)

    def test_fat_with_class_suffix_refused(self):
        with self.assertRaisesRegex(e.Refused, "executable_magic"):
            e.estimate_file(self.asset("asset.class", FAT))

    def test_magic_refusal_stops_after_header(self):
        path = self.asset(data=b"MZ" + bytes(65536))
        with patch("os.read", wraps=os.read) as read:
            with self.assertRaisesRegex(e.Refused, "executable_magic"):
                e.estimate_file(path)
        self.assertEqual([c.args[1] for c in read.call_args_list], [e.HEADER])

    def test_window_entropy_and_independent_compression(self):
        data = b"a" * 100 + b"x" * 350 + b"b" * 100 + b"x" * 350 + b"c" * 100
        result = e.estimate_file(self.asset(data=data), 300)
        self.assertAlmostEqual(result.entropy, math.log2(3), places=6)
        for level, total in ((1, result.zlib1_bytes), (6, result.zlib6_bytes)):
            self.assertEqual(total, sum(len(zlib.compress(bytes([x]) * 100, level)) for x in b"abc"))

    def test_huge_logical_file_bounded_reads(self):
        path = self.asset()
        with path.open("r+b") as stream:
            stream.truncate(32 * 1024 * 1024)
        with patch("os.read", wraps=os.read) as read:
            result = e.estimate_file(path, 500003)
        sizes = [c.args[1] for c in read.call_args_list]
        self.assertLessEqual(max(sizes), 65536)
        self.assertEqual(sum(sizes), 500003)
        self.assertEqual(result.sampled_bytes, 500003)

    def test_short_read_refused_and_charged(self):
        self.asset()
        with patch("os.read", return_value=b"test"):
            coverage = self.scan()["coverage"]
        self.assertEqual(coverage["refusals"], {"short_read": 1})
        self.assertEqual(coverage["bytes_read"], 4)

    def test_repeatable_result(self):
        path = self.asset()
        self.assertEqual(e.estimate_file(path), e.estimate_file(path))

    def test_caveat_verbatim(self):
        self.assertEqual(e.estimate_file(self.asset()).caveat,
                         "estimate only, NOT measured NTFS WOF savings")
