"""รับ syslog แบบ real-time จาก FortiGate/FortiAnalyzer (UDP, รูปแบบ key=value ของ FortiOS)"""
import logging
import queue
import socketserver
import threading
import time

from .. import db
from ..config import settings
from ..normalize import normalize, parse_fortios_syslog

log = logging.getLogger("aisoc.syslog")
_q: "queue.Queue[str]" = queue.Queue(maxsize=200_000)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request[0]
        try:
            _q.put_nowait(data.decode("utf-8", "replace"))
        except queue.Full:
            pass


def _flusher():
    while True:
        batch, deadline = [], time.time() + 2
        while len(batch) < 1000 and time.time() < deadline:
            try:
                batch.append(_q.get(timeout=0.5))
            except queue.Empty:
                pass
        if not batch:
            continue
        rows = []
        for line in batch:
            kv = parse_fortios_syslog(line)
            if kv:
                rows.append(normalize(kv, "syslog"))
        try:
            db.insert_events(rows)
        except Exception as e:  # noqa: BLE001
            log.error("syslog insert failed: %s", e)


def start() -> None:
    srv = socketserver.ThreadingUDPServer(("0.0.0.0", settings.syslog_port), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True, name="syslog").start()
    threading.Thread(target=_flusher, daemon=True, name="syslog-flush").start()
    log.info("syslog listening on udp/%d", settings.syslog_port)
