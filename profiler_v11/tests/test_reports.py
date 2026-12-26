import json
import os
import random
from unittest.mock import patch

from sgc_profiler import reporters
from sgc_profiler.benchmark import MIB, profile_directory
from sgc_profiler.estimator import CATEGORIES, CAVEAT, HEADER
from tests.support import GameCase


class Budgets(GameCase):
    def test_zero_negative_and_oversized_limits(self):
        for name, value in (("max_files", 0), ("max_entries", 100001), ("max_depth", -1),
                            ("max_samples_mb", 0), ("max_samples_mb", "1.2.3"),
                            ("max_bytes_per_file", True), ("max_samples_mb", "65536.1")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.scan(**{name: value})

    def test_empty_tree(self):
        report = self.scan()
        self.assertEqual(report["summary"]["estimated_savings_bytes"], [0, 0])
        self.assertEqual(report["summary"]["categories"], dict.fromkeys(CATEGORIES, 0))
        self.assertFalse(report["extensions"])

    def test_file_limit_lexical_order(self):
        for name in ("z.ogg", "b.dat", "a.txt"):
            self.asset(name)
        result = self.scan(max_files=1)
        self.assertEqual(list(result["extensions"]), [".txt"])
        self.assertEqual(result["coverage"]["limited_by"], ["max_files"])

    def test_refused_files_charge_file_budget(self):
        self.asset("a.exe")
        self.asset("b.dat")
        report = self.scan(max_files=1)
        self.assertEqual(report["summary"]["files"], 0)
        self.assertEqual(report["coverage"]["candidates_considered"], 1)

    def test_exact_fit_no_truncation(self):
        self.asset()
        self.assertEqual(self.scan(max_files=1, max_entries=1)["coverage"]["limited_by"], [])

    def test_per_file_byte_cap(self):
        for i in range(5):
            self.asset(f"{i}.dat")
        result = self.scan(max_bytes_per_file=127)
        self.assertEqual(result["summary"]["sampled_bytes"], 635)
        self.assertEqual(result["coverage"]["bytes_read"], 635)

    def test_global_limit_across_files(self):
        for i in range(7):
            self.asset(f"{i}.dat", bytes(300000))
        report = self.scan(max_samples_mb=1)
        self.assertEqual(report["coverage"]["bytes_read"], MIB)
        self.assertEqual(report["coverage"]["limited_by"], ["max_sample_bytes"])
        self.assertEqual(report["summary"]["sampled_bytes"], MIB)

    def test_read_limit_includes_rejected_headers(self):
        self.asset("a.dat", b"#!bad" * 4096)
        self.asset("b.dat", b"hello" * 4096)
        report = self.scan(max_samples_mb="0.001")
        self.assertEqual(report["coverage"]["bytes_read"], 1048)
        self.assertEqual(report["summary"]["sampled_bytes"], 1048 - HEADER)

    def test_budget_less_than_header(self):
        self.asset()
        report = self.scan(max_samples_mb="0.000005")
        self.assertEqual(report["coverage"]["bytes_read"], 0)
        self.assertEqual(report["coverage"]["limited_by"], ["max_sample_bytes"])

    def test_last_file_shortened_by_whole_scan_budget(self):
        self.asset()
        report = self.scan(max_samples_mb="0.001")
        self.assertEqual(report["summary"]["sampled_bytes"], 1048)
        self.assertEqual(report["coverage"]["limited_by"], ["max_sample_bytes"])

    def test_bounded_directory_enumeration(self):
        for i in range(5):
            self.asset(f"asset{i}.dat")
        report = self.scan(max_entries=4)
        self.assertEqual(report["summary"]["files"], 0)
        self.assertEqual(report["coverage"]["limited_by"], ["max_entries"])
        self.assertEqual(report["coverage"]["entries_collected"], 4)

    def test_depth_cap(self):
        self.asset("a/b/c/data")
        self.asset("a/ok.dat")
        report = self.scan(max_depth=1)
        self.assertEqual(report["coverage"]["limited_by"], ["max_depth"])
        self.assertEqual(report["summary"]["files"], 1)

    def test_bounded_extension_buckets(self):
        for i in range(275):
            self.asset(f"level.{i}", b"")
        report = self.scan()
        self.assertLessEqual(len(report["extensions"]), 257)
        self.assertEqual(report["extensions"]["(other)"]["files"], 19)
        self.assertEqual(report["summary"]["files"], 275)

    def test_random_input_order_independence(self):
        names = ["entry" + str(i) + ".x" for i in range(15)]
        for i, name in enumerate(names):
            self.asset(name, bytes(1000 + i))
        second = self.base / "second"
        second.mkdir()
        for i in reversed(range(len(names))):
            (second / names[i]).write_bytes(bytes(1000 + i))
        self.assertEqual(self.scan(max_files=4), profile_directory(second, max_files=4))

    def test_failed_read_cannot_leak_filename(self):
        self.asset("private.dat")
        with patch.object(os, "read", side_effect=PermissionError("sensitive")):
            result = self.scan()
        self.assertEqual(result["coverage"]["io_errors"], 1)
        self.assertNotIn("sensitive", str(result))
        self.assertNotIn("private", str(result))


class Reports(GameCase):
    def setUp(self):
        super().setUp()
        self.asset("private_name.DAT", b"SECRET_MARKER" * 83000)
        self.asset("other.dat", bytes(42))
        self.asset("compressed.ogg", random.Random(125).randbytes(MIB))
        self.asset("blocked.exe")
        self.report = self.scan()

    def test_json_fields(self):
        obj = json.loads(reporters.render_json(self.report))
        self.assertEqual(obj["schema"], "sgc-profile/v1")
        self.assertEqual(obj["tool"]["version"], "1.1.0")
        self.assertEqual(obj["caveat"], CAVEAT)
        self.assertEqual(obj, self.report)
        self.assertEqual(set(obj["summary"]["categories"]), set(CATEGORIES))

    def test_totals_reconcile(self):
        rows = self.report["extensions"].values()
        summary = self.report["summary"]
        self.assertEqual(sum(summary["categories"].values()), summary["files"])
        for field in ("files", "size_bytes", "sampled_bytes"):
            self.assertEqual(sum(r[field] for r in rows), summary[field])
        for i in range(2):
            self.assertEqual(sum(r["estimated_savings_bytes"][i] for r in rows),
                             summary["estimated_savings_bytes"][i])

    def test_case_fold_extensions(self):
        self.assertEqual(self.report["extensions"][".dat"]["files"], 2)
        self.assertEqual(set(self.report["extensions"]), {".dat", ".ogg"})

    def test_markdown_unsafe_extension_bucket(self):
        self.asset("x.[link](private)")
        self.asset("another")
        result = self.scan()
        self.assertIn("(other)", result["extensions"])
        self.assertIn("(none)", result["extensions"])
        self.assertNotIn("[link]", reporters.render_markdown(result))

    def test_deterministic_all_formats(self):
        original = reporters.render_json(self.report)
        again = self.scan()
        for fmt in reporters.FORMATS:
            with self.subTest(fmt=fmt):
                self.assertEqual(reporters.render(self.report, fmt), reporters.render(again, fmt))
        self.assertEqual(reporters.render_json(self.report), original)

    def test_redaction_all_formats(self):
        for fmt in reporters.FORMATS:
            data = reporters.render(self.report, fmt)
            self.assertIn(CAVEAT, data)
            self.assertTrue(data.endswith("\n"))
            for secret in ("private_name", "SECRET_MARKER", "blocked.exe", "Example Game", str(self.base)):
                self.assertNotIn(secret, data)

    def test_sarif_notes(self):
        obj = json.loads(reporters.render_sarif(self.report))
        self.assertEqual(obj["version"], "2.1.0")
        self.assertIn("sarif-schema-2.1.0.json", obj["$schema"])
        run, = obj["runs"]
        self.assertEqual(run["properties"]["profile"], self.report)
        self.assertEqual(run["tool"]["driver"]["name"], "sgc_profiler")
        rules = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(rules, {"SGC001", "SGC002"})
        self.assertEqual({r["ruleId"] for r in run["results"]}, rules)
        for note in run["results"]:
            self.assertEqual(note["level"], "note")
            self.assertNotIn("locations", note)
            self.assertIn(CAVEAT, note["message"]["text"])

    def test_grouped_hotspots(self):
        self.asset("more.dat", bytes(MIB))
        notes = self.scan()["hotspots"]
        self.assertEqual(len(notes), 2)
        self.assertEqual(notes[0]["files"], 2)
        self.assertEqual(notes[1]["kind"], "possibly_precompressed")

    def test_small_files_no_notes(self):
        tiny = self.base / "tiny"
        tiny.mkdir()
        (tiny / "a.txt").write_bytes(bytes(256))
        obj = json.loads(reporters.render_sarif(profile_directory(tiny)))
        self.assertEqual(obj["runs"][0]["results"], [])

    def test_markdown_tables(self):
        text = reporters.render_markdown(self.report)
        self.assertTrue(text.startswith("## Game asset profile"))
        for phrase in ("| Category | Files |", "| HIGH_GAIN | 1 |", "### Extensions",
                       "### Large assets", "| .ogg |", "Refused entries", "> " + CAVEAT):
            self.assertIn(phrase, text)

    def test_text_columns(self):
        text = reporters.render_text(self.report)
        self.assertIn("Save min", text)
        self.assertIn("Save max", text)
        self.assertIn("SKIP_INCOMPRESSIBLE", text)
        self.assertNotIn("###", text)

    def test_bad_format(self):
        with self.assertRaises(ValueError):
            reporters.render(self.report, "html")
