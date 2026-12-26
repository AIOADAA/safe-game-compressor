"""Read-only discovery for Steam libraries and local installation directories."""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from .safety import (
    directory_chain,
    is_link,
    is_system_path,
    literal_path,
    validate_root,
)

_TOKEN = re.compile(r'\s+|//[^\n]*|"(?:\\.|[^"\\])*"|[{}]|[^\s{}"]+')
_LIMIT = 4 * 1024 * 1024


def parse_vdf(text: str) -> dict:
    """Read the nested subset of Valve KeyValues used in manifests."""
    stack = [{}]
    key = None
    pos = 0
    text = text.lstrip("\ufeff")
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        if not match:
            raise ValueError("Malformed VDF string")
        token = match[0]
        pos = match.end()
        if token.isspace() or token.startswith("//"):
            continue
        if token == "{":
            if key is None or len(stack) > 64:
                raise ValueError("Bad VDF object")
            stack[-1][key] = child = {}
            stack.append(child)
            key = None
        elif token == "}":
            if len(stack) < 2 or key is not None:
                raise ValueError("Unexpected closing brace")
            stack.pop()
        else:
            if token.startswith('"'):
                token = re.sub(r'\\(["\\])', r'\1', token[1:-1])
            if key is None:
                key = token.casefold()
            else:
                stack[-1][key] = token
                key = None
    if len(stack) != 1 or key is not None:
        raise ValueError("Incomplete VDF")
    return stack[0]


def _read(path: Path) -> str:
    path = literal_path(path)
    directory_chain(path.parent, private=True)
    st = path.lstat()
    if is_link(st) or not stat.S_ISREG(st.st_mode):
        raise ValueError("Linked or non-regular metadata")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Non-regular metadata")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(_LIMIT + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > _LIMIT:
        raise ValueError("Oversized manifest")
    return data.decode("utf-8-sig")


def _metadata(path):
    try:
        return parse_vdf(_read(Path(path)))
    except (OSError, ValueError):
        return {}


def parse_libraryfolders(path) -> list[Path]:
    data = _metadata(path)
    result = {}
    libraries = data.get("libraryfolders", data)
    if isinstance(libraries, dict):
        for k, entry in libraries.items():
            if k.isdigit():
                raw = entry.get("path") if isinstance(entry, dict) else entry
                if isinstance(raw, str) and raw.strip():
                    result.setdefault(os.path.normcase(os.path.normpath(raw)), Path(raw))
    return list(result.values())


def _children(path, pattern="*"):
    try:
        p = literal_path(path)
        if is_system_path(p):
            return []
        directory_chain(p, private=True)
        return sorted(p.glob(pattern), key=lambda q: q.name.casefold())
    except (OSError, ValueError):
        return []


def _manifest_names(directory):
    names = {}
    for acf in _children(directory, "appmanifest_*.acf"):
        app = _metadata(acf).get("appstate")
        if isinstance(app, dict) and isinstance(app.get("installdir"), str):
            names[app["installdir"].casefold()] = app.get("name")
    return names


def _steam_roots():
    if os.name != "nt":
        return [Path.home() / ".steam/steam", Path.home() / ".local/share/Steam"]
    import winreg
    roots = [Path(os.getenv("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Steam"]
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam") as key:
            roots.append(Path(winreg.QueryValueEx(key, "SteamPath")[0]))
    except OSError:
        pass
    return roots


def discover_games(*, steam_roots=None, nexon_roots=None, epic_roots=None,
                   custom_paths=(), epic_manifests=None) -> list[dict]:
    """Root lists override defaults. Each custom path denotes one game."""
    found = {}
    local_manifests = {}

    def add(p, source, name=None):
        try:
            p = validate_root(p)
        except (ValueError, OSError):
            return
        key = os.path.normcase(str(p))
        if key in found:
            return
        if source != "Steam" and not name:
            locations = [p, p.parent]
            if p.parent.name.casefold() == "common":
                locations.append(p.parent.parent)
            for directory in locations:
                if directory not in local_manifests:
                    local_manifests[directory] = _manifest_names(directory)
                name = local_manifests[directory].get(p.name.casefold())
                if name:
                    break
        label = name.strip() if isinstance(name, str) else ""
        found.setdefault(key, {"source": source, "name": label or p.name, "path": str(p)})

    libraries = {}
    for base in _steam_roots() if steam_roots is None else steam_roots:
        try:
            base = literal_path(base)
        except (OSError, ValueError):
            continue
        for library in [base, *parse_libraryfolders(base / "steamapps/libraryfolders.vdf")]:
            if library.is_absolute():
                libraries[os.path.normcase(str(library))] = library
    for library in libraries.values():
        apps = library / "steamapps"
        names = _manifest_names(apps)
        for folder in _children(apps / "common"):
            add(folder, "Steam", names.get(folder.name.casefold()))

    if os.name == "nt":
        pf = Path(os.getenv("ProgramFiles", r"C:\Program Files"))
        if epic_manifests is None:
            epic_manifests = Path(os.getenv("ProgramData", r"C:\ProgramData")) / (
                "Epic/EpicGamesLauncher/Data/Manifests")
        if nexon_roots is None:
            nexon_roots = [Path("C:/Nexon"), pf / "Nexon", pf / "Nexon/Nexon Launcher/games"]
        if epic_roots is None:
            epic_roots = [pf / "Epic Games"]
    if epic_manifests is not None:
        for manifest in _children(epic_manifests, "*.item"):
            try:
                info = json.loads(_read(manifest))
                if (isinstance(info, dict) and isinstance(info.get("InstallLocation"), str)
                        and Path(info["InstallLocation"]).is_absolute()):
                    add(info["InstallLocation"], "Epic", info.get("DisplayName"))
            except (OSError, ValueError, RecursionError):
                continue
    for source, roots in (("Nexon", nexon_roots), ("Epic", epic_roots)):
        for base in roots or ():
            for folder in _children(base):
                if folder.name.casefold() not in {"launcher", "nexon launcher", "directxredist"}:
                    add(folder, source)
    for p in custom_paths:
        add(p, "Custom")
    return sorted(found.values(), key=lambda g: (g["name"].casefold(), g["path"]))
