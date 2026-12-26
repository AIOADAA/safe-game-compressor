"""Opt-in native smoke test. Run from the extracted project with Python 3.11+."""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from safe_game_compressor.engine import analyze_folder, compress_folder
from safe_game_compressor.journal import digest, restore_session
from safe_game_compressor.windows import ALGORITHMS, require_ntfs, wof_state


def ensure(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--apply", action="store_true", help="use compact.exe on synthetic data only")
    parser.add_argument("--dir", type=Path, default=Path.cwd(), help="parent directory for synthetic fixture")
    args = parser.parse_args()
    if args.apply and os.name != "nt":
        parser.error("Native smoke test requires Windows NTFS")
    args.dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sgc-smoke-", dir=args.dir) as temp:
        base = Path(temp)
        db = base / "state/.sgc_journal.sqlite3"
        for algorithm in ALGORITHMS:
            root = base / algorithm
            root.mkdir()
            data = root / "test asset & sample.raw"
            data.write_bytes(bytes(range(256)) * 16384)
            excluded = [root / "simulation.dll", root / "NGS" / "metadata.dat", root / "image.png"]
            for sample in excluded:
                sample.parent.mkdir(exist_ok=True)
                sample.write_bytes(b"Sample" * 16384)
            hashes = {p: digest(p) for p in [data, *excluded]}
            plan = analyze_folder(root, algorithm=algorithm)
            ensure(plan["planned_files"] == 1 and plan["preview"][0]["path"] == data.name,
                   f"Unexpected plan. Choose a normal uncompressed local directory. {plan}")
            print(algorithm, "preview OK, 1 eligible, 3 excluded")
            if not args.apply:
                continue
            require_ntfs(root)
            ensure(not any(wof_state(p) for p in hashes), "Fixture was already WOF compressed")
            result = compress_folder(root, algorithm, dry_run=False, verify_sha256=True,
                                     expected_fingerprint=plan["fingerprint"], journal_path=db)
            ensure(result["compressed"] == 1 and result["failed"] == 0, str(result))
            ensure(wof_state(data), "Expected WOF backing after compression")
            ensure(not any(wof_state(p) for p in excluded), "An excluded file changed state")
            ensure(all(digest(p) == h for p, h in hashes.items()), "Hash mismatch after compression")
            restored = restore_session(result["session_id"], journal_path=db, dry_run=False)
            ensure(restored["restored"] == 1 and restored["failed"] == 0, str(restored))
            ensure(not any(wof_state(p) for p in hashes), "Unexpected backing after restore")
            ensure(all(digest(p) == h for p, h in hashes.items()), "Hash mismatch after restore")
            print(algorithm, "native round trip OK, measured savings", result["saved_bytes"], "bytes")
    if not args.apply:
        print("Preview only. Pass --apply on Windows to exercise compact.exe.")


if __name__ == "__main__":
    main()
