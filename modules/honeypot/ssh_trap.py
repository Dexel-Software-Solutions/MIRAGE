"""
MIRAGE Framework – SSH Honeypot
Real Paramiko-based SSH server that captures credentials and session commands.
"""

import socket
import threading
import paramiko
import logging
import os
import sys

# Allow imports from project root
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from modules.profiler.attacker import upsert_attacker

HOST_KEY_PATH = os.path.join(os.path.dirname(__file__), "../../workspace/ssh_host_rsa.key")

log = logging.getLogger("mirage.ssh")


def _ensure_host_key():
    if not os.path.exists(HOST_KEY_PATH):
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(HOST_KEY_PATH)
    return paramiko.RSAKey(filename=HOST_KEY_PATH)


class MirageSSHInterface(paramiko.ServerInterface):
    """Paramiko server interface — captures every credential attempt."""

    def __init__(self, client_ip: str, session_id: int, live_cb):
        self.client_ip  = client_ip
        self.session_id = session_id
        self.live_cb    = live_cb        # callback(ip, service, payload, port)
        self.event      = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username: str, password: str):
        payload = f"username={username} password={password}"
        self.live_cb(self.client_ip, "ssh", payload, 22, self.session_id)
        # Always reject — we are a honeypot
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        payload = f"username={username} pubkey={key.get_name()}"
        self.live_cb(self.client_ip, "ssh", payload, 22, self.session_id)
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True


def _handle_client(client_sock, client_addr, host_key, session_id, live_cb, stop_event):
    client_ip = client_addr[0]
    transport = None
    try:
        transport = paramiko.Transport(client_sock)
        transport.add_server_key(host_key)
        server = MirageSSHInterface(client_ip, session_id, live_cb)
        transport.start_server(server=server)

        chan = transport.accept(timeout=20)
        if chan is None:
            return

        server.event.wait(10)
        # If attacker gets a shell (shouldn't happen but capture any commands)
        if server.event.is_set():
            try:
                while not stop_event.is_set():
                    data = chan.recv(1024)
                    if not data:
                        break
                    payload = f"shell_cmd={data.decode(errors='replace').strip()}"
                    live_cb(client_ip, "ssh", payload, 22, session_id)
                    chan.send(b"bash: command not found\n")
            except Exception:
                pass
    except Exception as e:
        log.debug(f"SSH session error ({client_ip}): {e}")
    finally:
        if transport:
            transport.close()
        client_sock.close()


def start_ssh_honeypot(port: int = 2222, session_id: int = 0, live_cb=None, stop_event=None):
    """
    Start SSH honeypot on *port*.
    live_cb(ip, service, payload, port, session_id) called on every interaction.
    stop_event: threading.Event — set it to shut down.
    """
    if live_cb is None:
        live_cb = upsert_attacker
    if stop_event is None:
        stop_event = threading.Event()

    host_key = _ensure_host_key()

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(("0.0.0.0", port))
    server_sock.listen(64)
    server_sock.settimeout(1.0)

    log.info(f"[SSH Honeypot] Listening on port {port}")

    while not stop_event.is_set():
        try:
            client_sock, client_addr = server_sock.accept()
            t = threading.Thread(
                target=_handle_client,
                args=(client_sock, client_addr, host_key, session_id, live_cb, stop_event),
                daemon=True,
            )
            t.start()
        except socket.timeout:
            continue
        except Exception as e:
            log.debug(f"SSH accept error: {e}")

    server_sock.close()
    log.info("[SSH Honeypot] Stopped.")
