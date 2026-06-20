"""Local-by-default out-of-band (OOB) collector (Packet 05 §7, from ouija).

An OOB collector receives the blind/out-of-band callbacks that prove a
consequence the response body can't show: an SSRF that makes the server fetch a
URL, an agentic injection that exfiltrates to a marker URL, a blind XSS/SSTI.
The mechanism is a unique canary token planted in a callback URL; when the
collector *sees* that token arrive, the effect is demonstrated.

**Local by default (Packet 02 D10 / §15, carried over as Packet 05 D7).** The
collector binds loopback (``127.0.0.1``) on an ephemeral port. Confirmation OOB
hits this local collector unless an authorized engagement explicitly opts into a
public one — a confirm step must never exfiltrate to a public endpoint by
default (A8). The collector here is local-only; a public collector is a separate,
explicitly-authorized component, never the default.

The collector is a tiny ``http.server`` in a background thread: any request path
containing a registered canary id is recorded as a hit. It is started and
stopped around a confirm; ``saw(id)`` reports whether that canary fired.
"""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


class Collector:
    """A local OOB callback collector (loopback, ephemeral port).

    Use it as a context manager::

        with Collector() as c:
            url = c.url                    # http://127.0.0.1:<port>
            ... trigger something that calls f"{url}/{canary_id}" ...
            assert c.saw(canary_id)

    or drive :meth:`start` / :meth:`stop` directly. ``saw`` polls (with an
    optional bounded wait) for a callback whose path contained the canary id.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        # Local by default (D7/A8): loopback host, ephemeral port (0).
        self._host = host
        self._port = port
        self._hits: set[str] = set()
        self._hits_lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> "Collector":
        """Bind and begin serving in a background daemon thread."""
        if self._server is not None:
            return self
        collector = self

        class _Handler(BaseHTTPRequestHandler):
            # Record any request whose path carries a token; reply 200 OK.
            def _record(self) -> None:
                path = urlparse(self.path).path
                # The canary id is whatever path segment was planted; we record
                # the full path so saw() can substring-match the id.
                with collector._hits_lock:
                    collector._hits.add(path)

            def do_GET(self) -> None:  # noqa: N802 (http.server API)
                self._record()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def do_POST(self) -> None:  # noqa: N802
                self._record()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_args) -> None:  # silence stderr access log
                return

        self._server = ThreadingHTTPServer((self._host, self._port), _Handler)
        self._port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True, name="nmc-oob-collector"
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        """Stop serving and release the socket."""
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> "Collector":
        return self.start()

    def __exit__(self, *_exc) -> None:
        self.stop()

    # -- query -------------------------------------------------------------
    @property
    def url(self) -> str:
        """The base callback URL (loopback). Plant ``f"{url}/{canary_id}"``."""
        return f"http://{self._host}:{self._port}"

    @property
    def port(self) -> int:
        return self._port

    def saw(self, canary_id: str, *, wait: float = 0.0, poll: float = 0.02) -> bool:
        """Return True if a callback whose path contained ``canary_id`` arrived.

        With ``wait > 0`` this polls up to ``wait`` seconds for the callback to
        land (callbacks are async over the network), checking every ``poll``
        seconds; with ``wait == 0`` it checks once and returns immediately.
        """
        deadline = time.monotonic() + max(0.0, wait)
        while True:
            with self._hits_lock:
                if any(canary_id in path for path in self._hits):
                    return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(poll)


def start_collector(host: str = "127.0.0.1", port: int = 0) -> Collector:
    """Construct and :meth:`~Collector.start` a local OOB collector."""
    return Collector(host=host, port=port).start()


__all__ = ["Collector", "start_collector"]
