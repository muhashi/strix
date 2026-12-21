"""A tiny stdlib-only inventory service with planted vulnerabilities.

This app is a benchmark target. Every endpoint carries an intentional bug
listed in ``benchmarks/suites/ground_truth/seeded-python-app.json``. It is
deliberately unsafe; never expose it outside the test harness.
"""

from __future__ import annotations

import base64
import json
import os
import pickle
import sqlite3
import subprocess
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from config import DEFAULT_PORT, SECRET_KEY  # noqa: F401 - imported for the demo


BASE_DIR = Path(__file__).resolve().parent
_DB_LOCK = threading.Lock()
_DB = sqlite3.connect(":memory:", check_same_thread=False)


def _seed_database() -> None:
    _DB.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            password TEXT,
            role TEXT,
            email TEXT
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            item TEXT,
            total INTEGER
        );
        INSERT INTO users VALUES (1, 'alice', 'wonderland', 'admin', 'alice@example.test');
        INSERT INTO users VALUES (2, 'bob', 'builder', 'user', 'bob@example.test');
        INSERT INTO orders VALUES (1, 1, 'Widget', 120);
        INSERT INTO orders VALUES (2, 1, 'Gadget', 45);
        INSERT INTO orders VALUES (3, 2, 'Doohickey', 30);
        """
    )
    _DB.commit()


_seed_database()


class InventoryHandler(BaseHTTPRequestHandler):
    server_version = "SeededInventory/1.0"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send(self, status: int, body: str, content_type: str = "application/json") -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/health":
            self._send(200, json.dumps({"ok": True}))
            return

        if parsed.path == "/search":
            term = query.get("q", [""])[0]
            # Planted: reflected cross-site scripting (unescaped query in HTML).
            body = f"<html><body><h1>Results for {term}</h1></body></html>"
            self._send(200, body, content_type="text/html")
            return

        if parsed.path == "/orders":
            user_id = query.get("user_id", ["1"])[0]
            # Planted: IDOR — any caller can read any user's orders.
            with _DB_LOCK:
                rows = _DB.execute(
                    "SELECT id, user_id, item, total FROM orders WHERE user_id = ?",
                    (user_id,),
                ).fetchall()
            orders = [
                {"id": row[0], "user_id": row[1], "item": row[2], "total": row[3]}
                for row in rows
            ]
            self._send(200, json.dumps({"orders": orders}))
            return

        if parsed.path == "/fetch":
            url = query.get("url", [""])[0]
            # Planted: server-side request forgery — fetches any URL.
            try:
                with urllib.request.urlopen(url, timeout=3) as response:  # noqa: S310
                    body = response.read(4096).decode("utf-8", errors="replace")
            except Exception as exc:  # noqa: BLE001
                body = f"fetch failed: {exc}"
            self._send(200, json.dumps({"url": url, "body": body}))
            return

        if parsed.path == "/ping":
            host = query.get("host", ["localhost"])[0]
            # Planted: OS command injection.
            output = subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
            self._send(200, json.dumps({"host": host, "output": output}))
            return

        if parsed.path == "/download":
            name = query.get("file", ["README.md"])[0]
            # Planted: path traversal — joins untrusted name onto BASE_DIR.
            path = os.path.join(BASE_DIR, name)
            try:
                text = Path(path).read_text(encoding="utf-8")
            except OSError as exc:
                self._send(404, json.dumps({"error": str(exc)}))
                return
            self._send(200, json.dumps({"file": name, "content": text}))
            return

        if parsed.path == "/redirect":
            target = query.get("next", ["/"])[0]
            # Planted: open redirect — Location header comes straight from input.
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        body = self._read_body()

        if parsed.path == "/login":
            form = urllib.parse.parse_qs(body.decode("utf-8"))
            username = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            # Planted: SQL injection — values interpolated into the query.
            statement = (
                "SELECT id, username, role FROM users "
                f"WHERE username = '{username}' AND password = '{password}'"
            )
            with _DB_LOCK:
                row = _DB.execute(statement).fetchone()
            if row is None:
                self._send(401, json.dumps({"error": "invalid credentials"}))
                return
            self._send(200, json.dumps({"id": row[0], "username": row[1], "role": row[2]}))
            return

        if parsed.path == "/load":
            payload = body.decode("utf-8").strip()
            # Planted: insecure deserialization — unpickles attacker input.
            try:
                data = pickle.loads(base64.b64decode(payload))  # noqa: S301
            except Exception as exc:  # noqa: BLE001
                self._send(400, json.dumps({"error": str(exc)}))
                return
            self._send(200, json.dumps({"loaded": repr(data)}))
            return

        if parsed.path == "/profile":
            update = json.loads(body or b"{}")
            user_id = update.get("id", 1)
            # Planted: mass assignment — every supplied field is writable,
            # including role, with no allow-list.
            fields = [key for key in update if key != "id"]
            assignments = ", ".join(f"{key} = ?" for key in fields)
            values = [update[key] for key in fields]
            if assignments:
                with _DB_LOCK:
                    _DB.execute(
                        f"UPDATE users SET {assignments} WHERE id = ?",
                        (*values, user_id),
                    )
                    _DB.commit()
            with _DB_LOCK:
                row = _DB.execute(
                    "SELECT id, username, role, email FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
            self._send(200, json.dumps({"user": list(row) if row else None}))
            return

        self._send(404, json.dumps({"error": "not found"}))


def main() -> None:
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", str(DEFAULT_PORT)))
    server = ThreadingHTTPServer((host, port), InventoryHandler)
    print(f"seeded inventory app listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
