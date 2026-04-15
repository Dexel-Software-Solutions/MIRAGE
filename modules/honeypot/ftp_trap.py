"""
MIRAGE Framework – FTP Honeypot
Raw-socket FTP server that captures authentication attempts.
"""

import socket
import threading
import logging
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from modules.profiler.attacker import upsert_attacker

log = logging.getLogger("mirage.ftp")

FTP_BANNER = b"220 FileServer FTP Service Ready\r\n"


def _handle_ftp(conn, addr, session_id, stop_event):
    ip = addr[0]
    try:
        conn.sendall(FTP_BANNER)
        username = ""
        while not stop_event.is_set():
            conn.settimeout(30)
            try:
                data = conn.recv(1024)
            except socket.timeout:
                break
            if not data:
                break
            line = data.decode(errors="replace").strip()
            if line.upper().startswith("USER"):
                username = line[5:].strip()
                conn.sendall(b"331 Password required for " + username.encode() + b"\r\n")
            elif line.upper().startswith("PASS"):
                password = line[5:].strip()
                payload = f"username={username} password={password}"
                upsert_attacker(ip, "ftp", payload, 21, session_id)
                conn.sendall(b"530 Login incorrect.\r\n")
                log.info(f"[FTP] {ip} tried {username}:{password}")
            elif line.upper().startswith("QUIT"):
                conn.sendall(b"221 Goodbye.\r\n")
                break
            else:
                conn.sendall(b"500 Unknown command.\r\n")
    except Exception as e:
        log.debug(f"FTP error ({ip}): {e}")
    finally:
        conn.close()


def start_ftp_honeypot(port: int = 2121, session_id: int = 0, stop_event=None):
    if stop_event is None:
        stop_event = threading.Event()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(32)
    srv.settimeout(1.0)
    log.info(f"[FTP Honeypot] Listening on port {port}")

    def _run():
        while not stop_event.is_set():
            try:
                conn, addr = srv.accept()
                threading.Thread(
                    target=_handle_ftp,
                    args=(conn, addr, session_id, stop_event),
                    daemon=True,
                ).start()
            except socket.timeout:
                continue
            except Exception as e:
                log.debug(f"FTP accept error: {e}")
        srv.close()
        log.info("[FTP Honeypot] Stopped.")

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return t
