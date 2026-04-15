"""
MIRAGE Framework - Database Layer
SQLAlchemy ORM for sessions, events, attackers, and findings.
"""

import os
from datetime import datetime
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, Float, Boolean
from sqlalchemy.orm import declarative_base, sessionmaker, Session

Base = declarative_base()

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "workspace", "mirage.db")


class AttackerProfile(Base):
    __tablename__ = "attacker_profiles"

    id         = Column(Integer, primary_key=True, autoincrement=True)
    ip_address = Column(String(64), nullable=False, index=True)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen  = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    hit_count  = Column(Integer, default=1)
    techniques = Column(Text, default="")          # comma-separated MITRE ATT&CK IDs
    risk_score = Column(Float, default=0.0)        # 0.0 – 100.0
    user_agent = Column(Text, default="")
    hostname   = Column(String(256), default="")
    country    = Column(String(64), default="Unknown")
    org        = Column(String(256), default="Unknown")
    is_banned  = Column(Boolean, default=False)


class HoneypotEvent(Base):
    __tablename__ = "honeypot_events"

    id           = Column(Integer, primary_key=True, autoincrement=True)
    timestamp    = Column(DateTime, default=datetime.utcnow)
    attacker_ip  = Column(String(64), nullable=False, index=True)
    service      = Column(String(64))              # ssh / http / ftp / smtp / telnet
    port         = Column(Integer)
    payload      = Column(Text, default="")        # raw captured data
    technique    = Column(String(128), default="") # MITRE technique label
    session_id   = Column(Integer, default=0)


class DeceptionSession(Base):
    __tablename__ = "deception_sessions"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    name        = Column(String(128), nullable=False)
    target_env  = Column(String(128), default="")  # e.g. "corporate LAN", "cloud VPC"
    created_at  = Column(DateTime, default=datetime.utcnow)
    status      = Column(String(32), default="active")  # active | paused | closed
    notes       = Column(Text, default="")


# ── engine & helpers ──────────────────────────────────────────────────────────

def get_engine():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    return create_engine(f"sqlite:///{DB_PATH}", echo=False)

def init_db():
    engine = get_engine()
    Base.metadata.create_all(engine)
    return engine

def get_session() -> Session:
    engine = init_db()
    SessionLocal = sessionmaker(bind=engine)
    return SessionLocal()
