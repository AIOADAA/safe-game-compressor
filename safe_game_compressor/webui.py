"""Loopback-only control panel. The package includes no remote assets."""
from __future__ import annotations

import hmac
import json
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import webbrowser
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .discovery import discover_games
from .engine import IntegrityError, analyze_folder, compress_folder
from .journal import Journal, restore_session
from .safety import DEFAULT_MIN_SIZE

HOST = "127.0.0.1"
SESSION_ID = re.compile(r"^[0-9a-f]{32}$")
TOKEN = secrets.token_hex(32)
PICKER = """import sys
from tkinter import Tk, filedialog
app = Tk()
app.withdraw()
app.attributes("-topmost", True)
path = filedialog.askdirectory(parent=app, title="Select one game folder", mustexist=True)
app.destroy()
sys.stdout.buffer.write(path.encode('utf-8'))
"""


def _session_id(value):
    if not isinstance(value, str) or not SESSION_ID.fullmatch(value):
        raise ValueError("Invalid session ID")
    return value


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON key")
        obj[key] = value
    return obj


def pick_folder():
    try:
        result = subprocess.run([sys.executable, "-I", "-c", PICKER], shell=False,
                                timeout=180, capture_output=True, check=True,
                                stdin=subprocess.DEVNULL)
        return result.stdout.decode("utf-8")
    except (subprocess.SubprocessError, OSError, UnicodeError) as exc:
        raise ValueError("Folder picker unavailable. Paste the full local path instead.") from exc


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, port=8765, *, journal_path=None, runner=None, max_workers=16,
                 auth_token=None, request_deadline_s=30.0):
        self.journal_path = journal_path
        self.runner = runner
        self.auth_token = auth_token if auth_token is not None else secrets.token_hex(32)
        self.csrf_token = secrets.token_hex(32)
        self.request_deadline_s = float(request_deadline_s)
        self._conn_sem = threading.BoundedSemaphore(max(1, int(max_workers)))
        self._conn_lock = threading.Lock()
        self._active_sockets = set()
        self._op_lock = threading.Lock()
        self._active_op_id = None
        self._active_cancel = None
        self.busy = threading.Lock()
        self.cancel = threading.Event()
        self.progress = {}
        self.preview = None
        super().__init__((HOST, port), Handler)

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(min(15.0, self.request_deadline_s))
        return sock, addr

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.settimeout(0.1)
                try:
                    request.recv(4096)
                except OSError:
                    pass
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                import socket
                try:
                    request.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            except OSError:
                pass
            self.shutdown_request(request)
            return
        with self._conn_lock:
            self._active_sockets.add(request)
        try:
            super().process_request(request, client_address)
        except Exception:
            with self._conn_lock:
                self._active_sockets.discard(request)
            self._conn_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._conn_lock:
                self._active_sockets.discard(request)
            self._conn_sem.release()

    def server_close(self):
        with self._conn_lock:
            sockets = list(self._active_sockets)
            self._active_sockets.clear()
        for sock in sockets:
            try:
                sock.shutdown(2)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        super().server_close()

    def update(self, event):
        with self._op_lock:
            op_id = self._active_op_id
        self.progress = {"op_id": op_id, **event} if op_id else dict(event)

    def current_progress(self):
        with self._op_lock:
            op_id = self._active_op_id
        data = {"busy": self.busy.locked(), **self.progress}
        if op_id:
            data["op_id"] = op_id
        return data

    def action(self, route, data):
        if route == "/api/cancel":
            req_op_id = data.get("op_id")
            with self._op_lock:
                if not isinstance(req_op_id, str) or not self._active_op_id or req_op_id != self._active_op_id:
                    return {"requested": False, "error": "No matching active operation"}
                self._active_cancel.set()
                return {"requested": True, "op_id": self._active_op_id}
        if not self.busy.acquire(blocking=False):
            raise ValueError("An operation is in progress")
        op_id = secrets.token_hex(16)
        op_cancel = threading.Event()
        with self._op_lock:
            self._active_op_id = op_id
            self._active_cancel = op_cancel
        self.cancel = op_cancel
        self.progress = {"phase": "starting", "op_id": op_id}
        try:
            if route == "/api/pick":
                return {"path": pick_folder(), "op_id": op_id}
            if route == "/api/analyze":
                self.preview = None
                path = data.get("path")
                if not isinstance(path, str) or not path.strip():
                    raise ValueError("Choose one game folder")
                args = {"algorithm": data.get("algorithm", "xpress16k"),
                            "min_size_bytes": data.get("min_size_bytes", DEFAULT_MIN_SIZE),
                            "max_files": data.get("max_files")}
                result = analyze_folder(path, progress=self.update, cancel=op_cancel, **args)
                result["op_id"] = op_id
                if result["planned_files"] and not result["scan_errors"] and not result["cancelled"]:
                    key = secrets.token_hex(16)
                    self.preview = (key, result["game_path"], args, result["fingerprint"])
                    result["preview_id"] = key
                return result
            if data.get("apply") is not True:
                raise ValueError("Explicit confirmation required")
            if route == "/api/compress":
                if self.preview is None or self.preview[0] != data.get("preview_id"):
                    raise ValueError("Preview expired. Analyze the folder again.")
                _, path, args, fingerprint = self.preview
                self.preview = None
                result = compress_folder(path, **args, expected_fingerprint=fingerprint,
                                         verify_sha256=data.get("verify_sha256", False), dry_run=False,
                                         progress=self.update, cancel=op_cancel, runner=self.runner,
                                         journal_path=self.journal_path)
                result["op_id"] = op_id
                return result
            if route == "/api/restore":
                sid = _session_id(data.get("session_id"))
                self.preview = None
                self.progress = {"phase": "restore", "op_id": op_id}
                result = restore_session(sid, dry_run=False, runner=self.runner,
                                         journal_path=self.journal_path)
                result["op_id"] = op_id
                return result
            raise ValueError("Unknown action")
        finally:
            with self._op_lock:
                self._active_op_id = None
                self._active_cancel = None
            self.progress = {}
            self.busy.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "SGC"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, value, status=200, nonce=None, extra_headers=None):
        body = (value.encode("utf-8") if nonce else json.dumps(value).encode("utf-8"))
        self.send_response(status)
        self.send_header("Content-Type", ("text/html" if nonce else "application/json") + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                         "connect-src 'self'; img-src data:; frame-ancestors 'none'; "
                         "form-action 'none'; base-uri 'none'")
        for hk, hv in (extra_headers or ()):
            self.send_header(hk, hv)
        self.end_headers()
        self.wfile.write(body)

    def _local(self, *, allow_query=False):
        hosts = self.headers.get_all("Host", [])
        port = self.server.server_port
        valid = {f"{name}:{port}" for name in (HOST, "localhost")} | {HOST, "localhost"}
        if len(hosts) != 1 or hosts[0].lower() not in valid or self.client_address[0] != HOST:
            return False
        origin = self.headers.get_all("Origin", [])
        if origin and origin != ["http://" + hosts[0]]:
            return False
        if self.headers.get("Sec-Fetch-Site", "none") not in ("same-origin", "none"):
            return False
        url = urlsplit(self.path)
        if url.scheme or url.netloc or url.fragment:
            return False
        return True if allow_query else not url.query

    def _authorized(self):
        expected = self.server.auth_token
        auth_headers = self.headers.get_all("Authorization", [])
        if len(auth_headers) == 1 and auth_headers[0].startswith("Bearer "):
            candidate = auth_headers[0][7:].strip()
            if candidate.isascii() and hmac.compare_digest(candidate, expected):
                return True
        raw_cookie = self.headers.get("Cookie", "")
        if raw_cookie:
            jar = SimpleCookie()
            try:
                jar.load(raw_cookie)
            except (ValueError, KeyError, AttributeError):
                return False
            morsel = jar.get("sgc_auth")
            if morsel is not None and morsel.value.isascii() and hmac.compare_digest(morsel.value, expected):
                return True
        return False

    def do_GET(self):
        try:
            url = urlsplit(self.path)
            if url.path == "/" and url.query:
                if not self._local(allow_query=True):
                    return self._send({"error": "Local requests only"}, 403)
                qs = parse_qs(url.query, keep_blank_values=True)
                values = qs.get("auth", [])
                tok = values[0] if len(qs) == len(values) == 1 else ""
                if tok and tok.isascii() and hmac.compare_digest(tok, self.server.auth_token):
                    cookie = f"sgc_auth={self.server.auth_token}; HttpOnly; SameSite=Strict; Path=/"
                    return self._send(
                        {"redirect": "/"},
                        status=303,
                        extra_headers=[("Location", "/"), ("Set-Cookie", cookie)],
                    )
                return self._send({"error": "Authentication required"}, 401)
            if not self._local():
                return self._send({"error": "Local requests only"}, 403)
            if not self._authorized():
                return self._send({"error": "Authentication required"}, 401)
            if self.path == "/":
                nonce = secrets.token_hex(16)
                html = HTML.replace("@@TOKEN@@", self.server.csrf_token).replace("@@NONCE@@", nonce)
                return self._send(html, nonce=nonce)
            journal = Journal(self.server.journal_path)
            if self.path == "/api/sessions":
                return self._send({"sessions": journal.list_sessions()})
            if self.path.startswith("/api/session/"):
                return self._send(journal.details(_session_id(self.path.removeprefix("/api/session/"))))
            if self.path == "/api/progress":
                return self._send(self.server.current_progress())
            if self.path == "/api/scan":
                return self._send({"games": discover_games()})
            return self._send({"error": "Route not found"}, 404)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            self.close_connection = True
        except (ValueError, OSError, sqlite3.Error) as exc:
            return self._send({"error": str(exc)}, 400)

    def do_POST(self):
        try:
            tokens = self.headers.get_all("X-CSRF-Token", [])
            if not self._local():
                return self._send({"error": "Invalid host or origin"}, 403)
            if not self._authorized():
                return self._send({"error": "Authentication required"}, 401)
            if (len(tokens) != 1 or not tokens[0].isascii()
                    or not secrets.compare_digest(tokens[0], self.server.csrf_token)):
                return self._send({"error": "Invalid CSRF token"}, 403)
            if self.path not in {"/api/analyze", "/api/compress", "/api/restore",
                                 "/api/cancel", "/api/pick"}:
                return self._send({"error": "Route not found"}, 404)
            if self.headers.get_content_type() != "application/json":
                return self._send({"error": "Expected application/json"}, 415)
            if len(self.headers.get_all("Content-Length", [])) != 1 or "Transfer-Encoding" in self.headers:
                return self._send({"error": "One Content-Length required"}, 400)
            raw_len = self.headers["Content-Length"].strip()
            if not raw_len.isascii() or not raw_len.isdigit():
                return self._send({"error": "Invalid Content-Length"}, 400)
            size = int(raw_len)
            if not 0 < size <= 65536:
                return self._send({"error": "Invalid payload size"}, 413)
            deadline = time.monotonic() + self.server.request_deadline_s
            chunks = []
            remaining = size
            while remaining > 0:
                seconds = deadline - time.monotonic()
                if seconds <= 0:
                    self.close_connection = True
                    return self._send({"error": "Request body timeout"}, 408)
                self.connection.settimeout(seconds)
                try:
                    # read1 performs at most one socket read before we reset the timeout.
                    chunk = self.rfile.read1(min(remaining, 8192))
                except TimeoutError:
                    self.close_connection = True
                    return self._send({"error": "Request body timeout"}, 408)
                if not chunk:
                    self.close_connection = True
                    return self._send({"error": "Incomplete request body"}, 400)
                chunks.append(chunk)
                remaining -= len(chunk)
            body = b"".join(chunks)
            data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object)
            if not isinstance(data, dict):
                raise TypeError("JSON object required")
            if time.monotonic() > deadline:
                self.close_connection = True
                return self._send({"error": "Request body timeout"}, 408)
            result = self.server.action(self.path, data)
            return self._send(result)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            self.close_connection = True
        except IntegrityError as exc:
            return self._send({"error": str(exc), "report": exc.report}, 409)
        except (TypeError, ValueError, OSError, sqlite3.Error, RecursionError, OverflowError) as exc:
            return self._send({"error": str(exc)}, 400)


def serve(port=8765, *, open_browser=False):
    if not 0 <= port <= 65535:
        raise ValueError("Invalid TCP port")
    with Server(port) as httpd:
        url = f"http://{HOST}:{httpd.server_port}/?auth={httpd.auth_token}"
        print(f"Safe Game Compressor  {url}\nKeep this window open. Ctrl+C stops the server.", flush=True)
        if open_browser:
            webbrowser.open(url)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            with httpd._op_lock:
                if httpd._active_cancel is not None:
                    httpd._active_cancel.set()
            httpd.cancel.set()


HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="csrf-token" content="@@TOKEN@@"><title>Safe Game Compressor</title>
<link rel="icon" href="data:,">
<style>
:root{color-scheme:dark;--text:#edf4f7;--soft:#a4b5c6;--mint:#6be2c3;--edge:#2b394a;--ink:#0c121c;--card:#151f2de8}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse 60% 45% at 20% 0%,#15303475,transparent),radial-gradient(ellipse 60% 55% at 100% 38%,#24325e40,transparent),var(--ink);min-height:100vh;color:var(--text);font:14px/1.5 "Segoe UI",system-ui,sans-serif}
main,header>div{max-width:1160px;padding:0 28px;margin:auto}header{border-bottom:1px solid #ffffff12;background:#0e1620ab}header>div{height:72px}
.flex,header>div,.between,button,label{display:flex;align-items:center;gap:10px}.between,header>div{justify-content:space-between}
svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
.brand{font-size:17px;font-weight:650;letter-spacing:-.45px}.brand svg{width:34px;height:34px;color:var(--mint)}
.local,.tag,.over{font:600 11px/1.4 ui-monospace,Consolas,monospace;letter-spacing:1.1px;text-transform:uppercase}
.local{color:var(--mint)}.local:before,.dot{display:inline-block;content:"";height:8px;width:8px;border-radius:50%;background:currentColor;margin-right:8px}
h1,h2,p{margin:0}h1{font-size:clamp(26px,3vw,34px);line-height:1.2;letter-spacing:-1.2px;font-weight:650}h2{font-size:17px;font-weight:600;letter-spacing:-.3px}
.top{margin:32px 0 22px}p,small,.muted,footer{color:var(--soft)}p{margin-top:6px}small{font-size:12px}button,input,select{font:inherit;color:inherit}
input[type=text],select{min-width:0;width:100%;background:#0b131e;border:1px solid #344357;border-radius:9px;padding:12px 14px;outline-offset:2px}
input:focus,button:focus-visible,select:focus{outline:2px solid var(--mint);outline-offset:2px}
button{border:1px solid #374758;background:#223044;cursor:pointer;padding:11px 16px;font-weight:600;border-radius:9px;justify-content:center;white-space:nowrap;transition:background .16s}
button:hover{background:#2c3d54}button.primary{background:var(--mint);color:#092b28;border-color:transparent}button.primary:hover{background:#97f4dc}
button:disabled{opacity:.42;cursor:default}.link{color:var(--mint);background:none;border:0;padding:6px;font-size:13px}
.card,dialog{background:linear-gradient(122deg,#ffffff03,transparent),var(--card);backdrop-filter:blur(16px);border:1px solid var(--edge);border-radius:16px;padding:22px;box-shadow:0 12px 38px #00000013}
.layout{display:grid;grid-template-columns:minmax(0,1.92fr) minmax(300px,1fr);gap:18px;margin-bottom:18px}
.over{color:var(--soft);font-size:11px}.pathrow{margin:10px 0 22px}.pathrow input{flex:1}.browse{padding:13px}
hr{margin:20px 0;border:0;border-top:1px solid var(--edge)}
.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin:16px 0 20px}
.num{font-size:clamp(19px,2vw,28px);font-weight:600;letter-spacing:-1px;line-height:1.7;font-variant-numeric:tabular-nums}
.accent{color:var(--mint)}.bar{display:flex;border-radius:5px;height:12px;background:#2b394a;overflow:hidden;gap:2px}
.bar div{height:100%}.legend{display:grid;grid-template-columns:1fr 1fr;gap:9px 28px;margin:17px 0 6px;color:#c7d3df;font-size:13px}
.legend b{font-weight:500;font-variant-numeric:tabular-nums}.tag{border:1px solid #405269;border-radius:6px;color:#b1c6d9;padding:4px 8px;font-size:10px}
.algo{background:#101925;border:1px solid var(--edge);border-radius:10px;padding:13px;margin:10px 0;cursor:pointer}
.algo:has(:checked){background:#163032;border-color:#58b9a7}.algo span{display:grid;gap:3px}.algo b{font-size:14px;font-weight:650;letter-spacing:.25px}
input[type=radio],input[type=checkbox]{accent-color:var(--mint);width:16px;height:16px;flex-shrink:0}.algo+ .algo{margin-top:10px}
.check{margin:16px 0 4px;cursor:pointer}.check input{margin-left:auto;width:19px;height:19px}
#apply{width:100%;margin-top:20px}.notice{color:#ffce81;background:#352d22;border:1px solid #655136;padding:12px;border-radius:9px;margin:12px 0}
#status{overflow-wrap:anywhere;white-space:pre-line;max-height:175px;overflow:auto}.bad{color:#ffadab}.statusrow{margin:15px 0}
.tablecard{padding:0;overflow:hidden}.tabs{gap:26px;padding:0 22px;border-bottom:1px solid var(--edge)}.tabs button{padding:16px 0;background:none;color:var(--soft);border:0;border-bottom:2px solid transparent;border-radius:0}
.tabs button[aria-selected=true]{border-color:var(--mint);color:var(--text)}.scroll{overflow:auto;max-height:404px}
table{border-collapse:collapse;width:100%;font-size:13px;text-align:left;white-space:nowrap}th{background:#111b27;color:var(--soft);font-weight:500;position:sticky;top:0;z-index:1}
td,th{border-bottom:1px solid #ffffff0d;padding:12px 22px}td:first-child{max-width:400px;white-space:normal;overflow-wrap:anywhere}td button{padding:7px 12px;font-size:12px}
.empty{text-align:center;padding:32px 16px;color:var(--soft)}.tablefoot{padding:12px 22px;color:var(--soft);font-size:12px}footer{padding:18px 0 28px;font-size:12px}
dialog{color:var(--text);max-width:min(460px,94vw);width:100%;background:#192432}dialog::backdrop{background:#05090ece;backdrop-filter:blur(5px)}
dialog p{overflow-wrap:anywhere;white-space:pre-line;margin:16px 0 24px}dialog .flex{justify-content:flex-end}[hidden]{display:none!important}
@media(max-width:860px){.layout{grid-template-columns:1fr}.top{margin:22px 0}.num{font-size:23px}}
@media(max-width:550px){main,header>div{padding:0 14px}.brand{font-size:15px}.local{font-size:9px}.card:not(.tablecard){padding:15px}.pathrow{flex-wrap:wrap}.pathrow button.primary{width:100%}.metrics{gap:7px}.num{font-size:18px}.over{font-size:10px;letter-spacing:.45px}.legend{gap:8px 14px;font-size:12px}.tabs{gap:18px}.tabs button{font-size:13px}td,th{padding:10px 14px}header>div{height:62px}}
</style></head>
<body><header><div><div class="flex brand"><svg viewBox="0 0 32 32"><path d="m3 9 13-6 13 6-13 6z" fill="#72e7c421"/><path d="m3 15 13 6 13-6M3 21l13 6 13-6"/></svg>Safe Game Compressor</div><span class="local">Local only</span></div></header>
<main><div class="top"><h1>Game storage</h1><p>Preview space savings before changing any files.</p></div>
<div class="layout"><section class="card">
<div class="between"><label for="path" class="over">Game folder</label><button class="link" id="scan">Find installed games</button></div>
<select id="games" hidden aria-label="Installed games"></select>
<div class="flex pathrow"><input type="text" id="path" placeholder="C:\Games\Your game" spellcheck="false" autocomplete="off">
<button id="browse" class="browse" aria-label="Browse folders" title="Browse folders"><svg viewBox="0 0 24 24"><path d="M3 19V5q0-1 1-1h6l2 3h8q1 0 1 1v3M3 19l3-8h16l-3 9H4z"/></svg></button>
<button class="primary" id="analyze"><svg viewBox="0 0 24 24"><circle cx="10" cy="10" r="6.8"/><path d="m15 15 6 6"/></svg>Analyze</button></div>
<hr><div class="between"><h2>Storage breakdown</h2><span class="tag" id="nfiles">Dry run</span></div>
<div class="metrics"><div><span class="over">Total size</span><div id="size" class="num">—</div></div><div><span class="over">Eligible</span><div id="eligible" class="num">—</div></div><div><span class="over">Est. savings</span><div id="saving" class="num accent">—</div></div></div>
<div class="bar" id="bar" aria-label="File categories by logical size"></div><div class="legend" id="legend"></div>
<div id="ds" hidden class="notice"><b>DirectStorage detected</b><br>Prefer skipping this game. If you proceed, choose XPRESS16K over LZX.</div>
</section>
<section class="card"><div class="between"><h2>Compression</h2><span class="tag">NTFS · WOF</span></div>
<label class="algo"><input type="radio" name="algo" value="xpress16k" checked><span><b>XPRESS16K</b><small>Faster reads · recommended default</small></span></label>
<label class="algo"><input type="radio" name="algo" value="lzx"><span><b>LZX</b><small>Higher density · slower compression</small></span></label>
<hr><label class="check">Verify SHA-256<input type="checkbox" id="verify"></label>
<small>Read each file before and after compression. This adds time and disk activity.</small>
<button class="primary" id="apply" disabled>Apply compression</button>
<p><small>Savings are estimates. Prepacked assets may save little or no space.</small></p></section></div>
<div class="between statusrow"><div role="status" id="status" class="muted">Choose a folder to start a read-only analysis.</div><button id="cancel" hidden>Stop safely</button></div>
<section class="card tablecard"><div class="flex tabs"><button id="filesTab" aria-selected="true">Dry-run preview</button><button id="historyTab" aria-selected="false">Session history</button></div>
<div id="files"><div class="scroll"><table><thead><tr><th>File</th><th>Classification</th><th>Size</th><th>Est. savings</th></tr></thead><tbody id="rows"></tbody></table>
<div id="empty" class="empty">File details will appear here after analysis.</div></div><div class="tablefoot" id="foot" hidden></div></div>
<div id="history" hidden><div class="scroll"><table><thead><tr><th>Game folder</th><th>Started</th><th>Algorithm</th><th>Status</th><th>Saved</th><th>Action</th></tr></thead><tbody id="sessions"></tbody></table><div id="none" class="empty" hidden>No compression sessions yet.</div></div></div>
</section><footer>127.0.0.1 &nbsp; · &nbsp; Windows compact.exe &nbsp; · &nbsp; Executables, anti-cheat files and linked paths are excluded.</footer></main>
<dialog id="modal"><h2 id="heading"></h2><p id="question"></p><div class="flex"><button id="back">Cancel</button><button class="primary" id="confirm">Confirm</button></div></dialog>
<script nonce="@@NONCE@@">
'use strict';
const $=id=>document.getElementById(id), csrf=document.querySelector('meta[name="csrf-token"]').content;
const cats={
 COMPRESS:['Eligible','#6be2c3'], SKIP_ANTICHEAT:['Anti-cheat','#ffb871'],
 SKIP_EXECUTABLE:['Executables','#b59bff'], SKIP_PRECOMPRESSED:['Precompressed','#72a7ec'],
 SKIP_TOO_SMALL:['Under threshold','#8d9db3'], SKIP_SYSTEM_OR_HIDDEN:['System / hidden','#e990a9'],
 SKIP_LINK:['Links','#82cbd9']
};
const fmt=n=>{let i=0;while(Math.abs(n)>=1024&&i<4){n/=1024;i++}
 return n.toLocaleString(undefined,{maximumFractionDigits:i?2:0})+' '+['B','KiB','MiB','GiB','TiB'][i]};
let plan=null, busy=false, activeOpId=null;
function el(tag,txt,cls){const n=document.createElement(tag);n.textContent=txt;if(cls)n.className=cls;return n}
function message(s,bad=false){$('status').textContent=s;$('status').className=bad?'bad':'muted'}
async function api(route,data){
 const options=data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(data)};
 const r=await fetch('/api/'+route,options), value=await r.json();
 if(!r.ok)throw Error(value.error||'Request failed');
 return value
}
function availability(){
 for(const id of ['path','browse','analyze','scan','games','verify'])$(id).disabled=busy;
 document.querySelectorAll('input[type=radio],#sessions button').forEach(x=>x.disabled=busy);
 $('apply').disabled=busy||!plan?.preview_id;
}
function render(r){
 plan=r;
 $('size').textContent=r?fmt(r.logical_bytes):'—';
 $('eligible').textContent=r?fmt(r.planned_bytes):'—';
 $('saving').textContent=r?fmt(r.estimated_savings_bytes):'—';
 $('nfiles').textContent=r?r.total_files.toLocaleString()+' files':'Dry run';
 $('ds').hidden=!r?.directstorage_warning;
 $('bar').replaceChildren();$('legend').replaceChildren();
 for(const [key,[name,color]] of Object.entries(cats)){
  const obj=r?.categories[key], group=el('div','','between'),label=el('span',''),dot=el('i','','dot');
  dot.style.color=color;label.append(dot,name);
  group.append(label,el('b',obj?obj.count.toLocaleString():'—'));
  group.title=name+(obj?' · '+fmt(obj.bytes):'');$('legend').append(group);
  if(obj?.bytes){const seg=el('div','');seg.style.flex=String(obj.bytes);seg.style.background=color;seg.title=group.title;$('bar').append(seg)}
 }
 $('rows').replaceChildren();
 for(const f of r?.preview||[]){
  const tr=el('tr',''),[name,color]=cats[f.category],badge=el('td',name);
  badge.style.color=color;
  tr.append(el('td',f.path),badge,el('td',fmt(f.logical_bytes)),el('td',f.selected?fmt(f.estimated_savings_bytes):'—'));
  $('rows').append(tr)
 }
 $('empty').hidden=!!r?.preview.length;
 $('empty').textContent=r?'No files to preview.':'File details will appear here after analysis.';
 $('foot').hidden=!r;
 if(r)$('foot').textContent='Showing '+r.preview.length+' of '+r.total_files.toLocaleString()+' entries, eligible files first. The breakdown shows file counts and the bar shows logical bytes.';
 availability()
}
function tabs(history){
 $('history').hidden=!history;$('files').hidden=history;
 $('filesTab').setAttribute('aria-selected',String(!history));$('historyTab').setAttribute('aria-selected',String(history))
}
async function loadHistory(){
 tabs(true);
 const {sessions}=await api('sessions');
 $('sessions').replaceChildren();$('none').hidden=!!sessions.length;
 for(const s of sessions){
  const row=el('tr',''),cell=el('td',''),folder=el('td',s.game_path);
  folder.title=s.session_id;
  if(s.restorable){const btn=el('button','Restore ('+s.restorable+')');btn.disabled=busy;btn.onclick=()=>restore(s);cell.append(btn)}
  else cell.textContent='—';
  const status=el('td',s.status+(s.issues?' · '+s.issues+' issues':''));
  if(s.issues)status.className='bad';
  row.append(folder,el('td',new Date(s.created_at).toLocaleString()),el('td',s.algorithm.toUpperCase()),status,el('td',fmt(s.saved_bytes)),cell);
  $('sessions').append(row)
 }
}
function ask(title,detail,action){
 $('heading').textContent=title;$('question').textContent=detail;$('confirm').textContent=action;
 $('modal').returnValue='';$('modal').showModal();$('back').focus();
 return new Promise(resolve=>{$('modal').onclose=()=>resolve($('modal').returnValue==='yes')})
}
$('back').onclick=()=>$('modal').close();$('confirm').onclick=()=>$('modal').close('yes');
async function run(label,task,cancellable=false){
 if(busy)return;busy=true;availability();message(label);
 $('cancel').hidden=!cancellable;$('cancel').disabled=false;
 let done=false;
 const timer=cancellable?setInterval(async()=>{
  try{
   const e=await api('progress');if(done||$('cancel').disabled)return;
   if(e.op_id)activeOpId=e.op_id;
   if(e.phase==='analysis')message('Scanning · '+e.scanned.toLocaleString()+' entries');
   if(e.phase==='compression')message('Processing · '+e.completed+' / '+e.total+' · '+e.file_path);
  }catch{}
 },700):null;
 try{await task()}catch(e){message(e.message,true)}
 finally{done=true;clearInterval(timer);activeOpId=null;busy=false;$('cancel').hidden=true;availability()}
}
function reset(){render(null);message('Analyze this selection to refresh the preview.')}
$('path').oninput=reset;
$('path').onkeydown=e=>{if(e.key==='Enter')$('analyze').click()};
document.querySelectorAll('input[name=algo]').forEach(r=>r.onchange=reset);
$('browse').onclick=()=>run('Select a folder in the native dialog…',async()=>{
 const r=await api('pick',{});if(r.path){$('path').value=r.path;reset()}else message('Folder selection cancelled.')
});
$('scan').onclick=()=>run('Finding games…',async()=>{
 const {games}=await api('scan'),sel=$('games');sel.replaceChildren(new Option('Choose an installed game',''));
 for(const g of games)sel.add(new Option(g.source+' · '+g.name+' — '+g.path,g.path));
 sel.hidden=!games.length;message(games.length?'Choose a game from the list.':'No games found. Browse or paste a folder path.')
});
$('games').onchange=()=>{if($('games').value){$('path').value=$('games').value;reset()}};
$('analyze').onclick=()=>run('Analyzing…',async()=>{
 tabs(false);render(null);
 const r=await api('analyze',{path:$('path').value,algorithm:document.querySelector('input[name=algo]:checked').value});
 render(r);
 if(r.cancelled)message('Analysis cancelled. Partial preview only.');
 else if(r.scan_errors.length)message('Incomplete scan. '+r.scan_errors.join('\n'),true);
 else message(r.planned_files.toLocaleString()+' eligible files. No changes made.')
},true);
$('apply').onclick=async()=>{
 const r=plan,v=$('verify').checked;if(!r?.preview_id)return;
 if(!await ask('Apply compression?',r.game_path+'\n\n'+r.planned_files.toLocaleString()+' files · '+r.algorithm.toUpperCase()+' · SHA-256 '+(v?'on':'off')+'\n\nClose the game and launcher first. Keep a backup. Restore removes compression and cannot repair damaged data.'+(r.directstorage_warning?'\n\n'+r.warnings[0]:''),'Apply'))return;
 run('Checking preview…',async()=>{
  render(null);const a=await api('compress',{apply:true,preview_id:r.preview_id,verify_sha256:v});
  message((a.cancelled?'Stopped. ':'')+a.compressed+' compressed · '+a.unchanged+' unchanged · '+a.failed+' failed · '+fmt(a.saved_bytes)+' measured savings.\n'+a.errors.map(e=>e.file_path+' '+e.error).join('\n'),!!a.failed);
  await loadHistory()
 },true)
};
async function restore(s){
 if(!await ask('Restore this session?',s.game_path+'\n\nRemove compression from '+s.restorable+' entries. Allow enough disk space for expansion. Close the game and launcher first.','Restore'))return;
 run('Restoring…',async()=>{
  render(null);const a=await api('restore',{session_id:s.session_id,apply:true});
  message(a.restored+' restored · '+a.failed+' failed.\n'+a.errors.map(e=>e.file_path+' '+e.error).join('\n'),!!a.failed);
  await loadHistory()
 })
}
$('cancel').onclick=async()=>{try{$('cancel').disabled=true;await api('cancel',{op_id:activeOpId});message('Stopping after the current file…')}catch(e){message(e.message,true)}};
$('historyTab').onclick=()=>loadHistory().catch(e=>message(e.message,true));$('filesTab').onclick=()=>tabs(false);
render(null);
</script></body></html>"""
