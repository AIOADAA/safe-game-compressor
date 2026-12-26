# sgc_profiler 1.1.0

Offline, read-only asset profiling for safe-game-compressor. Runs on Python 3.11+ with the standard library. No game client, compressor installation, administrator rights, network access or API key is needed.

> estimate only, NOT measured NTFS WOF savings

Use the results to prioritize further testing. The profiler never launches a game, invokes `compact.exe`, enables WOF, edits an asset or creates a cache in the game folder. It only opens eligible assets for reading. The OS may update access timestamps or maintain its own caches.

## Quick start

Extract this archive to a trusted folder **outside the game directory**. From that folder run the following commands in PowerShell. Substitute your local game directory. Use a different, existing local folder for reports.

```powershell
python -m sgc_profiler profile "D:\Games\Example Game"
python -m sgc_profiler profile "D:\Games\Example Game" --format json --max-files 2000 --max-samples-mb 32 --output "D:\Reports\game.json"
python -m sgc_profiler profile "D:\Games\Example Game" --format markdown --output "D:\Reports\profile.md"
python -m sgc_profiler profile "D:\Games\Example Game" --format sarif --output "D:\Reports\profile.sarif"
```

On a POSIX host you can try a local asset directory with `python -B -m sgc_profiler profile ./assets --format text`. The `-B` option suppresses Python's import cache writes. Avoid shell redirection into the scan tree. A shell may open or truncate its destination before the profiler starts.

### Optional offline installation

Use this command in your chosen Python environment. The wheel contains the same package sources plus distribution metadata. The source checkout works without installation.

```console
python -m pip install --no-index --no-deps wheels/sgc_profiler-1.1.0-py3-none-any.whl
sgc-profiler profile --help
```

Only rebuilding the wheel from the project metadata needs build tooling (setuptools). The runtime and test suite use the standard library, including zlib.

## Limits and coverage

| Option | Default | Accepted range or behavior |
| --- | ---: | --- |
| `--max-files` | 4096 | 1 to 100000 candidates, including refused entries |
| `--max-samples-mb` | 64 | Positive MiB up to 65536, at most six decimals, rounded down to bytes |
| `--max-bytes-per-file` | 196608 | 1 to 16777216 bytes including the header |
| `--max-entries` | 50000 | 1 to 100000 names collected across directories |
| `--max-depth` | 32 | 1 to 64 subdirectory levels, root at 0 |
| `--format` | text | text, markdown, json or sarif |
| `--output` | stdout | New report in an existing directory outside the scan tree |

The walk is depth first in Unicode code point order. It counts refused entries against the candidate limit to bound work on denied trees. A refused directory contributes one refusal. Its contents are never enumerated. If a directory exceeds the remaining name budget, one extra name detects overflow. The entire unsorted directory is omitted and traversal stops. This preserves reproducibility when enumeration order differs. A depth cutoff prunes only the deeper subtree.

Inspect `coverage.limited_by`, `coverage.refusals` and `coverage.io_errors` before interpreting a report. A shortened final sample can trigger the global byte limit. Read errors and rejected headers still consume the bytes already read. A cap too small to inspect the first 12 bytes of a larger file causes a `header_budget` refusal. A smaller file can be examined in full. Use at least 64 bytes per file for gain estimates.

## How to read a report

JSON uses `schema = "sgc-profile/v1"`. All sizes and savings are integer bytes.

| Field | Meaning |
| --- | --- |
| `summary.files`, `summary.size_bytes` | Successfully profiled files and their logical length |
| `summary.sampled_bytes` | Bytes used in successful estimates |
| `summary.categories` | Counts in the four gain categories, including zero counts |
| `summary.estimated_savings_bytes` | Sum of each profiled file's heuristic lower and upper estimates as `[low, high]` |
| `coverage.bytes_read` | All asset bytes read, including bytes discarded on refusal |
| `extensions` | Same aggregates by lowercase extension, without file stems |
| `hotspots` | Counts and logical bytes grouped by kind and extension |
| `limits` | Effective numeric limits, including the total byte cap |

Only 1 to 12 ASCII letters and digits after the final dot are reported as extensions. Missing extensions use `(none)`. Unusual or excess suffixes use `(other)`. There are at most 256 distinct buckets plus overflow. Review extensions and aggregate sizes before sharing if these are sensitive. Reports omit paths, file contents, per-file hashes and timestamps.

SARIF 2.1.0 stores the JSON aggregate in `runs[0].properties.profile`. Its informational results have no file locations. SGC001 groups high and medium gain files of at least 1 MiB. SGC002 groups skipped files of at least 1 MiB with at least 4096 sampled bytes and entropy of 7.8 bits per byte or higher. High entropy can have several causes, including precompression or random data. The Markdown tables can be pasted into a GitHub issue or pull request.

## Estimation method

1. Read a file once if it fits the cap. Otherwise split the cap across nonoverlapping head, centered middle and tail windows. Reserve enough space in the head for the magic check. Very small caps can leave fewer than three windows.
2. Stream chunks up to 64 KiB through a shared 256-symbol histogram and independent zlib level 1 and 6 streams. Restart both streams at each window. Measure Shannon entropy in bits per byte over the combined sample. No full-file buffers are allocated.
3. For each level compute the positive fraction saved in basis points, rounded down and clipped at zero. Deduct 800 basis points per entropy bit above 7 from the mean gain, rounding the penalty to the nearest integer. Entropy is rounded to six decimals first.
4. Use the following bands. A sample smaller than 64 bytes always gets a zero range.

| Category | Adjusted score |
| --- | ---: |
| HIGH_GAIN | At least 50% |
| MEDIUM_GAIN | 20% to below 50% |
| LOW_GAIN | 4% to below 20% |
| SKIP_INCOMPRESSIBLE | Below 4% or too little sample data |

For a gain category, subtract the entropy penalty from each level's gain and clip at zero. Multiply the smaller adjusted gain by 0.50 and the larger by 0.90. Round each down to whole basis points and apply to logical file length, rounding down to bytes. Skipped files contribute zero. No extrapolation is made to unvisited or refused files.

These weights are uncalibrated heuristics. Real savings can fall outside the range. zlib does not model WOF block layout, XPRESS or LZX. Sparse regions, existing compression, allocation units, file metadata and uneven asset layouts can produce large errors. A sparse file filled with logical zeroes may occupy almost no disk space already. Repeated scans assume stable input, settings and Python/zlib versions.

## File safety and report publication

- Provide a local directory below a volume root. The profiler rejects traversal components, UNC and device paths, drive-relative paths, ADS syntax, reserved Windows names and ambiguous characters before opening assets. Paths to the scan root or output parent may have up to 128 components. Hidden ancestors are refused.
- Symlinks, reparse points (including junctions and WOF entries), multiply linked files, special files, hidden/system markers and common anti-cheat names are excluded. Marker matching covers names such as BattlEye, Easy Anti-Cheat, GameGuard and Vanguard. Name matching can miss unfamiliar products or exclude unrelated names. It does not certify that a game is safe to modify.
- Common executable extensions are refused before sampling. Other files, including `.bin`, undergo MZ, ELF, shebang, thin Mach-O and universal Mach-O checks. Both byte orders and 32/64-bit fat headers are recognized. A shared CAFEBABE prefix is treated as Java when the version is plausible and available constant-pool bytes agree. Ambiguous or conflicting prefixes default to fat Mach-O. Java bytecode is sampled as data and never loaded or executed. This is a header heuristic, not a binary validator.
- POSIX uses directory descriptors and no-follow opens. Windows uses local-drive checks, pinned handles opened with reparse processing disabled, handle attributes and final-path comparisons. Active writers may cause access failures. The profiler rechecks identity, size and modification time before accepting an estimate.
- With `--output`, the existing parent must be outside the source. The profiler creates a random sibling staging file with `O_CREAT | O_EXCL`, flushes it with `fsync` and publishes without replacement. POSIX uses a hard link followed by staging cleanup. Windows uses a no-replace rename. No overwrite fallback is attempted. If hard links are unsupported on POSIX, choose another destination. An abrupt process or power failure can leave a staging file.
- Use trusted local storage, a private report directory and a stable tree. Avoid network mounts, bind aliases and concurrent filesystem changes. The checks cannot provide a filesystem snapshot or defend against a privileged mount replacement. The profiler does not run any software found in the tree.

| Exit | Meaning |
| ---: | --- |
| 0 | Report completed, possibly bounded or with policy refusals |
| 1 | I/O failure, existing report or partial scan with read errors. A partial report can still be emitted. |
| 2 | Invalid usage, limits or rejected input/output path |
| 130 | Interrupted during profiling or publication |

## Python API

```python
from sgc_profiler.benchmark import profile_directory
from sgc_profiler.estimator import estimate_file
from sgc_profiler.reporters import render_markdown

result = estimate_file("assets/level.dat", max_bytes_per_file=98304)
print(result.category, result.zlib_ratios, result.estimated_savings_bytes)
report = profile_directory("assets", max_files=500, max_samples_mb=16)
print(render_markdown(report))
```

The single-file API raises `ValueError` (including policy refusals) or `OSError` on failure. Its zlib ratios are compressed bytes divided by sample bytes, in level 1 and 6 order. The directory API returns a JSON-compatible aggregate and never writes a report. Application callers should avoid exposing raw OS exceptions if paths are sensitive.

## Verification

Run from the extracted project root with `python -m unittest discover -s tests -v`. Tests create disposable fixtures under the project directory. Creating test symlinks on Windows may require Developer Mode. See `TEST_REPORT.txt` for executed checks and platform limits.

`MANIFEST_SHA256.json` maps relative paths to lowercase SHA-256 digests for every packaged file except itself. Check a clean extraction with the following command.

```console
python -B -c "import hashlib,json,pathlib as p,sys; m=json.loads(p.Path('MANIFEST_SHA256.json').read_text()); a={f.as_posix():hashlib.sha256(f.read_bytes()).hexdigest() for f in p.Path('.').rglob('*') if f.is_file() and f.as_posix()!='MANIFEST_SHA256.json'}; print('OK' if m==a else 'Mismatch'); sys.exit(m!=a)"
```

Run the manifest check before importing or testing the package, since Python may add bytecode caches. The manifest detects accidental changes and does not authenticate the publisher.

MIT license. Copyright (c) 2026 Dohyeon Kim / AIOADAA.
