"""Serve scan progress and results on the local loopback interface."""

import json
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from secrets import token_urlsafe
from threading import Lock, Thread
from typing import Any, Dict


ASSETS = {
    'index.html': 'text/html; charset=utf-8',
    'style.css': 'text/css; charset=utf-8',
    'app.js': 'text/javascript; charset=utf-8',
    'logos.svg': 'image/svg+xml',
}


def _encode_collection(value):
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


@dataclass
class StageResult:
    """Results to publish when a scan stage finishes."""

    data: Dict[str, Any] = field(default_factory=dict)
    failed: bool = False


class ResultsView:
    """Manage the server and publish complete stage snapshots to its readers."""

    def __init__(self, target: str, takeover: bool = False, on_stage_complete=None):
        stages = [('discovery', 'Subdomain discovery'), ('web', 'Web service scan')]
        if takeover:
            stages.append(('takeover', 'Takeover check'))
        stages.append(('save', 'Save results'))
        self._stages = {
            stage_id: {'id': stage_id, 'label': label, 'status': 'pending'}
            for stage_id, label in stages
        }
        self._state = {
            'target': target,
            'revision': 0,
            'status': 'running',
            'stages': list(self._stages.values()),
            'results': {},
        }
        self._lock = Lock()
        self._snapshot = self._encode_state()
        self._on_stage_complete = on_stage_complete

    def _encode_state(self) -> bytes:
        return json.dumps(self._state, default=_encode_collection, separators=(',', ':')).encode('utf-8')

    def snapshot(self) -> bytes:
        """Return the latest published snapshot without sharing mutable scan data."""
        with self._lock:
            return self._snapshot

    def _publish(self, stage_id: str, status: str, data=None) -> None:
        self._stages[stage_id]['status'] = status
        if data:
            self._state['results'].update(data)
        if status == 'failed':
            self._state['status'] = 'failed'
        elif all(stage['status'] == 'complete' for stage in self._stages.values()):
            self._state['status'] = 'complete'
        self._state['revision'] += 1
        snapshot = self._encode_state()
        with self._lock:
            self._snapshot = snapshot

    @contextmanager
    def stage(self, stage_id: str):
        """Publish the stage's start, followed by its result or failure."""
        self._publish(stage_id, 'running')
        result = StageResult()
        try:
            yield result
        except BaseException:
            result.failed = True
            raise
        finally:
            status = 'failed' if result.failed else 'complete'
            self._publish(stage_id, status, None if result.failed else result.data)
            if self._on_stage_complete:
                self._on_stage_complete(self._stages[stage_id]['label'], status, self.url)

    def __enter__(self):
        package = files(__package__)
        assets = {
            name: (content_type, package.joinpath(name).read_bytes())
            for name, content_type in ASSETS.items()
        }
        path = f"/{token_urlsafe(18)}/"
        view = self

        class ResultsHandler(BaseHTTPRequestHandler):
            timeout = 5

            def do_GET(self):
                if self.headers.get('Host') != host or not self.path.startswith(path):
                    self.send_error(404)
                    return

                name = self.path[len(path):] or 'index.html'
                if name == 'state.json':
                    content_type, body = 'application/json; charset=utf-8', view.snapshot()
                elif name in assets:
                    content_type, body = assets[name]
                else:
                    self.send_error(404)
                    return

                self.send_response(200)
                self.send_header('Content-Type', content_type)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Referrer-Policy', 'no-referrer')
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
                self.send_header(
                    'Content-Security-Policy',
                    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
                )
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, format, *args):
                pass

        self._server = ThreadingHTTPServer(('127.0.0.1', 0), ResultsHandler)
        host = f"127.0.0.1:{self._server.server_port}"
        self.url = f"http://{host}{path}"
        self._thread = Thread(target=self._server.serve_forever, kwargs={'poll_interval': 0.1}, daemon=True)
        try:
            self._thread.start()
        except BaseException:
            self._server.server_close()
            raise
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()
