"""
MIRAGE Framework - Attacker Profiler
Real-time IP intelligence, geolocation, and MITRE ATT&CK technique mapping.
"""

import socket
import requests
from datetime import datetime
from core.database import get_session, AttackerProfile, HoneypotEvent


# MITRE ATT&CK technique heuristics based on behaviour signals
TECHNIQUE_MAP = {
    "ssh_brute":        ("T1110.001", "Brute Force: Password Guessing"),
    "ssh_default_cred": ("T1078.001", "Valid Accounts: Default Accounts"),
    "http_scan":        ("T1595.002", "Active Scanning: Vulnerability Scanning"),
    "http_exploit":     ("T1190",     "Exploit Public-Facing Application"),
    "ftp_anon":         ("T1078.001", "Valid Accounts: Default Accounts"),
    "smtp_relay":       ("T1071.003", "Application Layer Protocol: Mail Protocols"),
    "telnet_login":     ("T1021.004", "Remote Services: SSH (Telnet variant)"),
    "dir_traversal":    ("T1083",     "File and Directory Discovery"),
    "sql_injection":    ("T1190",     "Exploit Public-Facing Application"),
    "xss_probe":        ("T1059.007", "Command and Scripting: JavaScript"),
    "port_knock":       ("T1046",     "Network Service Discovery"),
    "credential_dump":  ("T1003",     "OS Credential Dumping"),
}

RISK_WEIGHTS = {
    "ssh_brute":        30,
    "ssh_default_cred": 40,
    "http_exploit":     50,
    "sql_injection":    60,
    "dir_traversal":    35,
    "credential_dump":  80,
    "http_scan":        15,
    "ftp_anon":         20,
    "smtp_relay":       25,
    "telnet_login":     35,
    "xss_probe":        30,
    "port_knock":       10,
}


def geolocate_ip(ip: str) -> dict:
    """Query ipinfo.io for real geolocation data (no API key required for basic use)."""
    try:
        r = requests.get(f"https://ipinfo.io/{ip}/json", timeout=5)
        if r.status_code == 200:
            data = r.json()
            return {
                "country": data.get("country", "Unknown"),
                "org":     data.get("org", "Unknown"),
                "city":    data.get("city", ""),
                "region":  data.get("region", ""),
            }
    except Exception:
        pass
    return {"country": "Unknown", "org": "Unknown", "city": "", "region": ""}


def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def classify_technique(service: str, payload: str) -> str:
    """Heuristically classify attacker technique from service + payload."""
    payload_lower = payload.lower()
    svc = service.lower()

    if svc == "ssh":
        if any(k in payload_lower for k in ["admin", "root", "password", "123456", "pass"]):
            return "ssh_default_cred"
        return "ssh_brute"
    if svc in ("http", "https"):
        if any(k in payload_lower for k in ["select", "union", "drop", "insert"]):
            return "sql_injection"
        if any(k in payload_lower for k in ["<script", "onerror", "alert("]):
            return "xss_probe"
        if any(k in payload_lower for k in ["../", "..\\", "%2e%2e"]):
            return "dir_traversal"
        if any(k in payload_lower for k in ["nmap", "nikto", "zgrab", "masscan", "sqlmap"]):
            return "http_scan"
        return "http_exploit"
    if svc == "ftp":
        if "anonymous" in payload_lower:
            return "ftp_anon"
    if svc == "smtp":
        return "smtp_relay"
    if svc == "telnet":
        return "telnet_login"
    return "port_knock"


def upsert_attacker(ip: str, service: str, payload: str, port: int, session_id: int = 0):
    """Insert or update an attacker profile and log the honeypot event."""
    db = get_session()
    try:
        technique_key  = classify_technique(service, payload)
        mitre_id, mitre_label = TECHNIQUE_MAP.get(technique_key, ("T0000", "Unknown"))
        risk_delta     = RISK_WEIGHTS.get(technique_key, 5)

        # ── Upsert attacker profile ──
        profile = db.query(AttackerProfile).filter_by(ip_address=ip).first()
        if profile:
            profile.last_seen  = datetime.utcnow()
            profile.hit_count += 1
            existing_techs     = set(profile.techniques.split(",")) if profile.techniques else set()
            existing_techs.add(mitre_id)
            profile.techniques = ",".join(filter(None, existing_techs))
            profile.risk_score = min(100.0, profile.risk_score + risk_delta)
        else:
            geo     = geolocate_ip(ip)
            hostname= resolve_hostname(ip)
            profile = AttackerProfile(
                ip_address = ip,
                techniques = mitre_id,
                risk_score = float(risk_delta),
                hostname   = hostname,
                country    = geo["country"],
                org        = geo["org"],
            )
            db.add(profile)

        # ── Log event ──
        event = HoneypotEvent(
            attacker_ip = ip,
            service     = service,
            port        = port,
            payload     = payload[:2000],   # cap at 2 KB
            technique   = f"{mitre_id} – {mitre_label}",
            session_id  = session_id,
        )
        db.add(event)
        db.commit()

        return profile, mitre_id, mitre_label

    finally:
        db.close()


def get_all_profiles():
    db = get_session()
    try:
        return db.query(AttackerProfile).order_by(AttackerProfile.risk_score.desc()).all()
    finally:
        db.close()


def get_recent_events(limit: int = 50):
    db = get_session()
    try:
        return (
            db.query(HoneypotEvent)
            .order_by(HoneypotEvent.timestamp.desc())
            .limit(limit)
            .all()
        )
    finally:
        db.close()
