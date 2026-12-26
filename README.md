# Safe Game Compressor

**English** · [한국어](#한국어)

A local, per-file storage tool for game **data** on Windows 10/11 NTFS. The CLI and dashboard use the same planner, exclusions, verification and SQLite journal. Python 3.11+ with the standard library is sufficient. No account, CDN, telemetry, third-party runtime package or external compression library is required.

Written from scratch for this project. MIT © 2026 Dohyeon Kim / AIOADAA. Microsoft supplies Windows and compact.exe separately. No Windows executable is distributed here.

## What's new in v1.1.0 — Read-only `profiler_v11` (`sgc_profiler`)

Added `profiler_v11/` (`sgc_profiler`), a standalone zero-dependency, read-only directory profiler that samples bounded head/middle/tail chunks using `zlib` (levels 1/6) + Shannon entropy to estimate compressibility (`HIGH_GAIN`, `MEDIUM_GAIN`, `LOW_GAIN`, `SKIP_INCOMPRESSIBLE`) and emit `sgc-profile/v1` JSON, SARIF 2.1.0, Markdown, or plain text reports — **zero writes to scanned directories**. *(Estimates only, NOT measured NTFS WOF savings.)*

```sh
cd profiler_v11
python -B -m sgc_profiler profile "C:\Path\To\GameData" --format markdown
```

## Before you start

- Extract the ZIP into its own trusted, writable folder, **outside the game**. Open a terminal there. Use a standard user account. Close the game, launcher, updater and sync software before applying changes or restoring.
- Keep a backup and leave enough free space to expand the files. Begin with a disposable sample. A journal can reverse compression, but it cannot recreate lost bytes.
- SGC uses the official Windows NTFS WOF utility at **C:\Windows\system32\compact.exe**. It never patches executable bytes or anti-cheat modules. Its filters exclude known names, extensions and binary signatures. No name-based filter can identify every possible vendor component. Skip a game if its publisher restricts filesystem changes or if you are uncertain.
- Already-compressed games may save almost nothing. **There is no 300 GB → 100 GB guarantee.** Reads, updates and loading times can change. A patch may remove compression.
- A detected dstorage.dll or dstoragecore.dll sets **directstorage_warning=true**. The safest choice is **SKIP**. If you proceed, prefer **XPRESS16K** over LZX and test loading. This filename check cannot establish actual DirectStorage use or performance.

## Quick start

Double-click **run_sgc_webui.bat**. Keep its console open. If the browser does not open, visit [the local dashboard](http://127.0.0.1:8765/). The native folder dialog uses the optional Tk component bundled with many Python installations. You can always paste an absolute folder path.

1. Choose **Find installed games**, browse, or paste the path to one game. Select XPRESS16K for a first trial.
2. Click **Analyze**. Check the warning, eligible count, file names and estimate. The colored bar measures logical bytes. The legend shows counts. The table displays up to 100 entries, eligible first. A folder may contain more eligible files than the preview displays.
3. Enable **Verify SHA-256** for a full read before and after each operation. It is off by default. Click **Apply compression** and review the confirmation. Changing the path or algorithm requires a fresh analysis. A preview is single-use.
4. **Stop safely** requests cancellation between files. **Session history → Restore** asks for confirmation and retries remaining entries. Stop the local server with Ctrl+C after work is complete.

### CLI reference

Run from the extracted folder. Substitute py -3 for python if needed. Quotes protect paths with spaces. The first group only reads data.

~~~powershell
python -m safe_game_compressor scan
python -m safe_game_compressor scan --steam "D:\Steam" --nexon "E:\Nexon" --epic "D:\Epic Games" --custom "D:\Games\Example" --json
python -m safe_game_compressor analyze "D:\Games\Example" --algo xpress16k --json
python -m safe_game_compressor compress "D:\Games\Example" --algo lzx --min-size-bytes 65536 --max-files 3 --verify-sha256 --json
python -m safe_game_compressor sessions --json
python -m safe_game_compressor sessions --export
python -m safe_game_compressor restore SESSION_ID --json
python -m safe_game_compressor webui --port 8765 --open
~~~

Replace SESSION_ID with the ID from sessions. To save an audit export, redirect sessions --export SESSION_ID to a new file outside the game. Exports include local paths and optional hashes. Keep them private.

**The following two examples change storage.** Run only after previewing the same settings. Start with a small cap. Remove --max-files only when ready to process every eligible file.

~~~powershell
python -m safe_game_compressor compress "D:\Games\Example" --algo xpress16k --max-files 3 --verify-sha256 --apply
python -m safe_game_compressor restore SESSION_ID --apply
~~~

Both compress and restore default to **dry-run**. Only the full --apply flag authorizes writes. Dry runs do not invoke compact or create a journal. Verification is performed only on apply. The first Ctrl+C during CLI compression requests a stop, a second interrupts. Check session history after an interruption. CLI exit codes are 0 for success, 1 for partial work or scan errors, 2 for invalid input or environment errors, 3 for an integrity alert and 130 for cancellation.

## What is eligible

Steam discovery reads modern and legacy libraryfolders.vdf, steamapps/common and local appmanifest_*.acf files. It checks the user Steam registry entry and the standard installation directory on Windows. Epic discovery reads local .item manifests and a default installation root. Nexon uses common installation roots. Repeat --steam, --epic and --nexon for other library roots. Each --custom value is a single game directory. Explicit roots replace that source's default directory list. Discovery never invokes a launcher.

| Classification | Policy |
| --- | --- |
| COMPRESS | Regular local data passing every guard. Default minimum is 65,536 bytes, inclusive. |
| SKIP_ANTICHEAT | Known anti-cheat directory or filename marker, case-insensitive, with normalized separators. |
| SKIP_EXECUTABLE | Executables, drivers, modules, installers, scripts, all .bin files and recognized PE, ELF or shebang signatures. |
| SKIP_PRECOMPRESSED | Listed media, image and archive suffixes or ordinary NTFS compression attributes. |
| SKIP_TOO_SMALL | Below the selected minimum. |
| SKIP_SYSTEM_OR_HIDDEN | Hidden, protected, unreadable or ambiguous items. |
| SKIP_LINK | Links, junctions, reparse points, multiple hard links and special files. |

Anti-cheat markers cover EasyAntiCheat, BattlEye, Vanguard, Riot Vanguard, nProtect, GameGuard, NGS, Nexon Game Security, XIGNCODE, PunkBuster, FACEIT, EQU8, Ricochet, EA AntiCheat, mhyprot, ACE-BASE and AntiCheat. NGS uses token/prefix matching to avoid ordinary words like “settings”. All .bin files are excluded without trying to inspect signatures. See safety.py for the complete extension sets. These conservative rules can skip legitimate data.

Drive roots, UNC/device paths, parent traversal, wildcard patterns, alternate data streams, Windows, WindowsApps, $Recycle.Bin and System Volume Information are refused or pruned. A skipped directory link or protected subtree counts as one entry with zero bytes. The scanner does not follow it to look for DirectStorage. Other hidden and anti-cheat subtrees are inspected for names only. An incomplete directory scan prevents apply. Use a normal, local, unaliased path. Apply requires Windows on C:\Windows and a local NTFS volume. Other platforms support planning and simulated tests only.

### Estimation and measurement

The estimates are illustrative heuristics, **not benchmarks or promises**. For each eligible file, multiply logical size by the LZX planning percentage below. XPRESS16K uses 80% of that percentage. Round down per file. Exclusions contribute zero. The cap limits estimated totals to the selected files, while category counts cover the entire scan.

| Suffix | .uasset | .umap | .upk | .raw | .bmp | .wav | .tga | .xml | .json | .log | .txt | .pak | Other |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Savings estimate | 15% | 18% | 12% | 25% | 35% | 18% | 30% | 55% | 50% | 60% | 45% | 3% | 8% |

A file's logical length comes from stat. On apply, GetCompressedFileSizeW measures its reported disk bytes before and after. The difference may be zero or negative and can differ from whole-volume free-space changes. The portable test fallback uses allocated blocks where available and otherwise uses logical length. Never interpret simulated runs as Windows savings measurements.

## Rollback and integrity

- The default journal lives at **%LOCALAPPDATA%\SafeGameCompressor\.sgc_journal.sqlite3**. The fallback is ~/.local/state/SafeGameCompressor/.sgc_journal.sqlite3. Preserve it. A sibling lock serializes writers. SQLite commits each intent and result independently. A filesystem operation and a database transaction cannot be committed as a single atomic unit.
- Each invocation uses an argument list, shell=False, one absolute file, a 300-second timeout and a checked exit code. No recursive switch or wildcard is passed. Compression uses /c /exe:xpress16k /q or /c /exe:lzx /q. The program checks WOF status before and after native compression and records a successful no-op as UNCHANGED.
- Restore uses /u /q first. Windows distinguishes ordinary compression from /EXE compression. If WofIsExternalFile still reports file backing, restore also issues /u /exe /q and verifies again. Only a matching journal file identity can pass the special WOF reparse check. Other links remain excluded. A successful restore changes the entry to RESTORED. Missing, unsafe or replaced paths and command failures are reported. Review the JSON export before retrying.
- A verified SHA-256 mismatch stops the batch, raises an integrity alert and attempts immediate decompression of that file. The original digest is checked again. **Decompression cannot repair altered content.** If bytes differ or verification is unavailable, stop and recover from backup or use the launcher's file verification feature. Inspect the alert even if decompression succeeded. Earlier completed files remain in the session.
- PENDING or UNCERTAIN means a command may have been interrupted or its result could not be established. A restore preview includes those entries as well as COMPRESSED, RESTORE_FAILED and ROLLBACK_FAILED. Check the paths before recovery. Already restored entries are ignored on retry.
- The dashboard is bound only to 127.0.0.1, validates Host and Origin, requires a per-process CSRF token on every POST and loads no external assets. It is for a trusted, single-user desktop. Local processes may access the dashboard. Do not forward the port. Avoid elevated privileges, untrusted writable trees and concurrent updates. The app rechecks file identity, size, time and policy, but a path-based Windows command cannot eliminate all races.

## Developer notes

~~~python
from threading import Event
from safe_game_compressor.engine import analyze_folder, compress_folder
from safe_game_compressor.journal import Journal, restore_session

stop = Event()
plan = analyze_folder(r"D:\Games\Example", max_files=3)
preview = compress_folder(plan["game_path"], max_files=3, progress=print, cancel=stop,
                          expected_fingerprint=plan["fingerprint"], verify_sha256=True)
print(Journal().list_sessions())
# restore_session("session id") previews eligible entries.
~~~

Both Python mutation APIs require dry_run=False for application. Call stop.set() to request cancellation. The progress hook accepts a dictionary. A test runner must accept the same arguments as subprocess.run and return a CompletedProcess. Injecting one switches to simulation and bypasses native NTFS and WOF checks. Never supply an untrusted runner.

No installation is needed. The optional wheel build uses setuptools as a build tool only. A pip installation provides the sgc command. Tests from the project directory use only the standard library.

~~~powershell
python -m unittest discover -s tests -v
python tests/windows_smoke.py
~~~

On a Windows NTFS workstation, use **python tests/windows_smoke.py --apply** for a real two-algorithm round trip in a new disposable directory under the current working directory. That script takes no game path and removes its synthetic fixtures on exit. Run it in an ordinary, writable, uncompressed project folder. It checks WOF state, exclusions, SHA-256 and restore. The bundled Linux run does not certify native Windows behavior. Some Windows symlink tests require Developer Mode or the appropriate permission.

## 한국어

**Safe Game Compressor**는 Windows 10/11의 로컬 NTFS 드라이브에서 게임 데이터 파일을 개별적으로 압축하고 해제하는 도구입니다. Python 3.11 이상과 표준 라이브러리만으로 실행됩니다. 소스는 이 프로젝트를 위해 새로 작성했으며 MIT 라이선스로 배포합니다.

### 시작하기

1. 게임 폴더 밖의 쓰기 가능한 일반 폴더에 ZIP을 풉니다. 게임, 런처, 업데이트 프로그램을 종료하고 중요한 자료를 백업하세요. 압축 해제에 필요한 여유 공간도 확보하세요.
2. **run_sgc_webui.bat**를 더블클릭하고 사용하는 동안 검은 창을 열어 두세요. 브라우저가 자동으로 열리지 않으면 [로컬 화면](http://127.0.0.1:8765/)으로 접속하세요.
3. **Find installed games**에서 게임을 고르거나 폴더 버튼으로 설치 폴더를 지정합니다. Tk가 없는 환경에서는 전체 경로를 입력할 수 있습니다. 게임 하나의 폴더만 선택하세요.
4. 처음에는 **XPRESS16K**를 선택하고 **Analyze**를 누르세요. 분석만으로는 파일이 바뀌지 않습니다. 색상 막대는 논리 용량 비중을, 범례는 항목 수를 보여줍니다. 표에는 대상 파일부터 최대 100개가 표시됩니다. 전체 적용 대상 수를 꼭 확인하세요.
5. **Verify SHA-256**을 켜면 압축 전후에 파일 전체를 읽어 비교합니다. 기본값은 꺼짐이며 검사에는 시간이 더 걸립니다. **Apply compression**을 누르고 확인 창에서 적용을 승인하면 압축이 시작됩니다.
6. 중지하려면 **Stop safely**를 누르세요. 현재 파일 처리가 끝나면 멈춥니다. 해제하려면 **Session history → Restore**에서 세션을 확인하고 승인하세요. 서버는 작업 종료 후 콘솔에서 Ctrl+C로 끌 수 있습니다.

### 안전 기준과 한계

Windows에 포함된 공식 NTFS WOF 도구 **C:\Windows\system32\compact.exe**를 사용합니다. 실행 파일의 바이트나 안티치트 모듈을 직접 수정하지 않습니다. 알려진 안티치트 경로, 실행 파일, 드라이버, 모듈, 모든 .bin 파일, 압축된 미디어와 아카이브, 숨김·시스템 파일, 링크와 재분석 지점은 건너뜁니다. 기본 크기 하한은 65,536바이트입니다. 알려지지 않은 구성 요소까지 모두 식별할 수는 없습니다. 게임사 정책이 불분명하다면 적용을 건너뛰세요.

이미 압축된 게임은 절약 효과가 거의 없을 수 있습니다. **300GB를 100GB로 줄일 수 있다고 보장하지 않습니다.** 위 표의 값은 확장자별 추정치입니다. 실제 적용 시에는 Windows의 GetCompressedFileSizeW로 파일별 전후 차이를 측정합니다. 전체 드라이브의 여유 공간 변화와 다를 수 있습니다.

dstorage.dll 또는 dstoragecore.dll을 발견하면 **directstorage_warning=true**가 표시됩니다. 해당 게임은 건너뛰는 것을 권장합니다. 그래도 진행한다면 LZX보다 XPRESS16K를 먼저 시험하고 로딩 시간을 확인하세요. 파일명만으로 실제 사용 여부나 성능을 판단할 수는 없습니다.

### 명령줄과 복구

앞의 CLI 예시에서 경로와 SESSION_ID를 바꿔 사용하세요. Steam은 libraryfolders.vdf와 appmanifest_*.acf를 읽고, Epic과 넥슨은 기본 설치 위치 또는 지정한 경로를 확인합니다. --custom은 게임 하나의 경로입니다. **compress와 restore 모두 --apply가 없으면 미리보기만 실행합니다.** 처음에는 --max-files 3으로 대상 수를 제한하세요. --json은 결과를 JSON으로 출력합니다.

저널은 기본적으로 **%LOCALAPPDATA%\SafeGameCompressor\.sgc_journal.sqlite3**에 보관합니다. sessions 명령으로 기록을 보고 sessions --export SESSION_ID로 세부 내역을 확인할 수 있습니다. 내보낸 자료에 개인 폴더 경로가 포함되므로 공개하지 마세요.

해제 시 /u /q를 먼저 실행하고 WOF 압축이 남아 있으면 /u /exe /q를 추가로 실행한 뒤 상태를 다시 확인합니다. 누락되거나 교체된 파일은 실패로 보고합니다. PENDING 또는 UNCERTAIN은 작업 결과를 확정할 수 없었다는 뜻입니다. 중단 후에는 세션과 경로를 검토하세요. 복구를 다시 실행하면 이미 해제된 항목은 건너뜁니다.

**SHA-256이 다르면 전체 작업을 중단하고 해당 파일의 압축 해제를 즉시 시도합니다.** 저널에는 원본 데이터가 저장되지 않습니다. 압축을 풀어도 바이트가 다르면 백업에서 복구하거나 게임 런처의 무결성 검사를 이용하세요. 앞서 압축된 파일은 같은 세션에서 별도로 해제할 수 있습니다.

UI는 127.0.0.1에서만 열리며 외부 CDN을 호출하지 않습니다. 같은 컴퓨터의 다른 프로그램은 접근할 수 있으므로 포트를 외부에 공개하지 마세요. 경로를 재검사해도 다른 프로그램의 동시 변경을 완전히 차단할 수 없습니다. 관리자 권한 실행은 피하세요.

기본 테스트는 Windows 명령을 모의 실행합니다. 실제 NTFS 검증은 Windows에서 **python tests/windows_smoke.py --apply**로 실행하세요. 현재 작업 폴더 아래에 임시 예제만 만들고 두 알고리즘의 압축·검증·해제를 확인한 뒤 정리합니다. Linux 검증 결과만으로 실제 게임의 정상 동작을 보장할 수 없습니다.

## Microsoft documentation / 공식 참고 문서

- [compact command and /EXE restore behavior](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/compact)
- [GetCompressedFileSizeW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getcompressedfilesizew)
- [WofIsExternalFile](https://learn.microsoft.com/en-us/windows/win32/api/wofapi/nf-wofapi-wofisexternalfile)
