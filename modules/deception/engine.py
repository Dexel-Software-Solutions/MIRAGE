"""
MIRAGE Framework – Deception Engine
Orchestrates all honeypot services and tracks active deployments.
"""

import threading
import logging
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from modules.honeypot.ssh_trap  import start_ssh_honeypot
from modules.honeypot.http_trap import start_http_honeypot
from modules.honeypot.ftp_trap  import start_ftp_honeypot

log = logging.getLogger("mirage.engine")


class DeceptionEngine:
    """
    Central orchestrator. Start / stop individual honeypot services.
    Tracks threads and stop events for clean shutdown.
    """

    def __init__(self, session_id: int = 0):
        self.session_id  = session_id
        self._services   = {}        # name → {"stop": Event, "thread": Thread}
        self._lock       = threading.Lock()

    # ── Public API ────────────────────────────────────────────────────────────

    def deploy(self, services: list[str], ports: dict | None = None):
        """
        Deploy one or more honeypot services.

        services : list of service names  e.g. ["ssh", "http", "ftp"]
        ports    : optional override  e.g. {"ssh": 2222, "http": 8080, "ftp": 2121}
        """
        default_ports = {"ssh": 2222, "http": 8080, "ftp": 2121}
        ports = {**default_ports, **(ports or {})}

        for svc in services:
            svc = svc.lower()
            if svc in self._services:
                log.warning(f"[Engine] {svc.upper()} honeypot already running.")
                continue

            stop_ev = threading.Event()
            port    = ports.get(svc, 0)

            if svc == "ssh":
                t = threading.Thread(
                    target=start_ssh_honeypot,
                    kwargs={"port": port, "session_id": self.session_id, "stop_event": stop_ev},
                    daemon=True,
                )
            elif svc == "http":
                t = start_http_honeypot(port=port, session_id=self.session_id, stop_event=stop_ev)
                # http returns thread directly
                with self._lock:
                    self._services[svc] = {"stop": stop_ev, "thread": t}
                log.info(f"[Engine] HTTP honeypot deployed on :{port}")
                continue
            elif svc == "ftp":
                t = start_ftp_honeypot(port=port, session_id=self.session_id, stop_event=stop_ev)
                with self._lock:
                    self._services[svc] = {"stop": stop_ev, "thread": t}
                log.info(f"[Engine] FTP honeypot deployed on :{port}")
                continue
            else:
                log.error(f"[Engine] Unknown service: {svc}")
                continue

            t.start()
            with self._lock:
                self._services[svc] = {"stop": stop_ev, "thread": t}
            log.info(f"[Engine] {svc.upper()} honeypot deployed on :{port}")

    def stop(self, service: str):
        svc = service.lower()
        with self._lock:
            entry = self._services.pop(svc, None)
        if entry:
            entry["stop"].set()
            log.info(f"[Engine] {svc.upper()} honeypot stopped.")
        else:
            log.warning(f"[Engine] {svc.upper()} is not running.")

    def stop_all(self):
        with self._lock:
            services = list(self._services.keys())
        for svc in services:
            self.stop(svc)

    def active_services(self) -> list[str]:
        with self._lock:
            return [k for k, v in self._services.items() if v["thread"].is_alive()]

    def status(self) -> dict:
        with self._lock:
            return {
                k: "running" if v["thread"].is_alive() else "stopped"
                for k, v in self._services.items()
            }
