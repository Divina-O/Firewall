#!/usr/bin/env python3
"""
PulseWall Advanced v3.0 — Cross-Platform AI-Powered Personal Firewall
======================================================================
Author:   Open Source Security Community
Platform: Windows, Linux, macOS
License:  MIT
Requires: Python 3.10+

Major subsystems
────────────────
• Stateful connection tracking (SYN / ESTABLISHED / FIN / RST)
• Deep packet inspection with protocol fingerprinting & JA3 hashing
• Sliding-window rate limiter (token-bucket per IP / per process)
• Per-process / per-IP bandwidth monitor with configurable quotas
• Dynamic IP reputation engine (scores evolve over time)
• Declarative rule engine with time-based schedules
• Multi-event correlation engine (port scans, brute-force, exfil)
• Process integrity checker (SHA-256 of executables)
• PCAP exporter for suspicious traffic
• Multi-channel alert manager (webhook / file / console) with dedup
• Behavioural session profiler (per-process baseline)
• Hook-based plugin system
• Automatic log rotation and compression
• Periodic scheduler (feed refresh, model retrain, DB vacuum)
• Expanded HTTP REST API with token auth and per-client rate limits
• WebSocket real-time event stream
• Isolation-Forest + Local-Outlier-Factor ensemble anomaly detector
"""

from __future__ import annotations

import sys
import os
import platform
import ctypes
import subprocess
import psutil
import time
import socket
import asyncio
import json
import threading
import queue
import hashlib
import hmac
import re
import struct
import sqlite3
import gzip
import shutil
import signal
import secrets
import logging
import traceback
import functools
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, unquote, parse_qs
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import (
    Any, Callable, Dict, Optional, Set, List, Tuple, NamedTuple, Union,
)
from collections import defaultdict, deque, OrderedDict
from dataclasses import dataclass, field, asdict
from enum import Enum, auto, IntEnum
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import io
import math
import copy
import uuid
import abc

# ────────────────────────────────────────────────────────────────
# Optional dependency probes
# ────────────────────────────────────────────────────────────────
try:
    from scapy.all import (
        sniff, IP, TCP, UDP, DNS, ICMP, Raw, wrpcap, Ether, IPv6,
        DNSQR, DNSRR, conf as scapy_conf,
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    import geoip2.database
    GEOIP_AVAILABLE = True
except ImportError:
    GEOIP_AVAILABLE = False

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from sklearn.neighbors import LocalOutlierFactor
    from sklearn.preprocessing import StandardScaler
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False

try:
    import websockets
    WS_AVAILABLE = True
except ImportError:
    WS_AVAILABLE = False

try:
    import requests as _requests_lib
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


# ────────────────────────────────────────────────────────────────
# Constants & helpers
# ────────────────────────────────────────────────────────────────
VERSION = "3.0.0"
EPOCH = datetime(2020, 1, 1, tzinfo=timezone.utc)
_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _sha256_file(path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def _monotonic_ms() -> int:
    return int(time.monotonic() * 1000)


class Colors:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE = "\033[97m"
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"


# ────────────────────────────────────────────────────────────────
# Enums
# ────────────────────────────────────────────────────────────────
class Action(str, Enum):
    ALLOWED = "ALLOWED"
    BLOCKED = "BLOCKED"
    BLOCKED_THREAT = "BLOCKED_THREAT"
    BLOCKED_RATE = "BLOCKED_RATE"
    BLOCKED_RULE = "BLOCKED_RULE"
    BLOCKED_BANDWIDTH = "BLOCKED_BANDWIDTH"
    BLOCKED_REPUTATION = "BLOCKED_REPUTATION"
    BLOCKED_INTEGRITY = "BLOCKED_INTEGRITY"
    SUSPICIOUS = "SUSPICIOUS"
    PENDING = "PENDING"


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class ConnState(Enum):
    NEW = auto()
    SYN_SENT = auto()
    SYN_RECV = auto()
    ESTABLISHED = auto()
    FIN_WAIT = auto()
    CLOSE_WAIT = auto()
    CLOSED = auto()
    RST = auto()


class Protocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    DNS = "DNS"
    UNKNOWN = "UNKNOWN"


# ────────────────────────────────────────────────────────────────
# Data classes
# ────────────────────────────────────────────────────────────────
@dataclass
class NetworkEvent:
    timestamp: datetime
    action: str
    process_name: str
    pid: int
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    bytes_sent: int = 0
    bytes_recv: int = 0
    country: str = "Unknown"
    asn: str = ""
    threat_score: float = 0.0
    threat_indicators: List[str] = field(default_factory=list)
    reputation_score: float = 50.0
    conn_state: str = ""
    ja3_hash: str = ""
    dns_query: str = ""
    rule_id: str = ""
    session_id: str = ""
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d


@dataclass
class ConnectionEntry:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    state: ConnState
    process_name: str
    pid: int
    created: float
    last_seen: float
    bytes_sent: int = 0
    bytes_recv: int = 0
    packets: int = 0
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])


@dataclass
class FirewallRule:
    rule_id: str
    name: str
    enabled: bool = True
    priority: int = 100
    direction: str = "outbound"          # inbound | outbound | both
    action: str = "block"                # allow | block | alert
    protocols: List[str] = field(default_factory=list)
    src_ips: List[str] = field(default_factory=list)
    dst_ips: List[str] = field(default_factory=list)
    src_ports: List[int] = field(default_factory=list)
    dst_ports: List[int] = field(default_factory=list)
    processes: List[str] = field(default_factory=list)
    countries: List[str] = field(default_factory=list)
    min_threat_score: Optional[float] = None
    max_bandwidth_mbps: Optional[float] = None
    schedule_start: Optional[str] = None  # HH:MM
    schedule_end: Optional[str] = None
    schedule_days: List[int] = field(default_factory=list)  # 0=Mon
    created: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    hit_count: int = 0
    last_hit: Optional[str] = None
    description: str = ""
    tags: List[str] = field(default_factory=list)


@dataclass
class Alert:
    alert_id: str
    severity: Severity
    title: str
    message: str
    timestamp: str
    event_id: str = ""
    source: str = ""
    acknowledged: bool = False
    tags: List[str] = field(default_factory=list)


# ────────────────────────────────────────────────────────────────
# Thread-safe SQLite helper
# ────────────────────────────────────────────────────────────────
class Database:
    def __init__(self, path: str):
        self._path = path
        self._local = threading.local()
        self._lock = threading.Lock()
        self._init_schema()
        self._system_rules: List[str] = []  # track OS-level rules we create

    def _conn(self) -> sqlite3.Connection:
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self._local.conn = sqlite3.connect(self._path, timeout=10)
            self._local.conn.row_factory = sqlite3.Row
            self._local.conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn.execute("PRAGMA synchronous=NORMAL")
        return self._local.conn

    @contextmanager
    def cursor(self):
        conn = self._conn()
        cur = conn.cursor()
        try:
            yield cur
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            cur.close()

    def _init_schema(self):
        with self.cursor() as cur:
            cur.executescript("""
                CREATE TABLE IF NOT EXISTS malicious_ips (
                    ip            TEXT PRIMARY KEY,
                    source        TEXT,
                    added_date    TEXT,
                    category      TEXT,
                    severity      INTEGER DEFAULT 5
                );
                CREATE TABLE IF NOT EXISTS malicious_domains (
                    domain   TEXT PRIMARY KEY,
                    source   TEXT,
                    added_date TEXT,
                    category TEXT
                );
                CREATE TABLE IF NOT EXISTS events (
                    event_id   TEXT PRIMARY KEY,
                    timestamp  TEXT NOT NULL,
                    action     TEXT,
                    process    TEXT,
                    pid        INTEGER,
                    protocol   TEXT,
                    src_ip     TEXT,
                    src_port   INTEGER,
                    dst_ip     TEXT,
                    dst_port   INTEGER,
                    bytes_sent INTEGER,
                    country    TEXT,
                    threat_score REAL,
                    indicators TEXT,
                    raw_json   TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);
                CREATE INDEX IF NOT EXISTS idx_events_dst ON events(dst_ip);

                CREATE TABLE IF NOT EXISTS reputation (
                    ip         TEXT PRIMARY KEY,
                    score      REAL DEFAULT 50.0,
                    hits       INTEGER DEFAULT 0,
                    last_seen  TEXT,
                    tags       TEXT
                );
                CREATE TABLE IF NOT EXISTS process_hashes (
                    exe_path   TEXT PRIMARY KEY,
                    sha256     TEXT,
                    first_seen TEXT,
                    last_seen  TEXT,
                    trusted    INTEGER DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS rules (
                    rule_id  TEXT PRIMARY KEY,
                    data     TEXT
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id  TEXT PRIMARY KEY,
                    data      TEXT,
                    timestamp TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp);
            """)

    def execute(self, sql: str, params: tuple = ()):
        with self.cursor() as cur:
            cur.execute(sql, params)

    def fetchall(self, sql: str, params: tuple = ()) -> list:
        with self.cursor() as cur:
            cur.execute(sql, params)
            return [dict(r) for r in cur.fetchall()]

    def fetchone(self, sql: str, params: tuple = ()) -> Optional[dict]:
        with self.cursor() as cur:
            cur.execute(sql, params)
            r = cur.fetchone()
            return dict(r) if r else None

    def vacuum(self):
        self._conn().execute("VACUUM")


# ────────────────────────────────────────────────────────────────
# Rate Limiter  (sliding window + token bucket hybrid)
# ────────────────────────────────────────────────────────────────
class RateLimiter:
    def __init__(
        self,
        window_seconds: int = 60,
        max_requests: int = 300,
        burst: int = 50,
    ):
        self._window = window_seconds
        self._max = max_requests
        self._burst = burst
        self._buckets: Dict[str, deque] = defaultdict(deque)
        self._tokens: Dict[str, float] = defaultdict(lambda: float(burst))
        self._last_refill: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._refill_rate = max_requests / window_seconds

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            # sliding window
            dq = self._buckets[key]
            while dq and dq[0] < now - self._window:
                dq.popleft()
            if len(dq) >= self._max:
                return False

            # token bucket
            last = self._last_refill.get(key, now)
            elapsed = now - last
            self._tokens[key] = min(
                self._burst, self._tokens[key] + elapsed * self._refill_rate
            )
            self._last_refill[key] = now
            if self._tokens[key] < 1.0:
                return False
            self._tokens[key] -= 1.0

            dq.append(now)
            return True

    def get_stats(self, key: str) -> dict:
        now = time.monotonic()
        with self._lock:
            dq = self._buckets.get(key, deque())
            while dq and dq[0] < now - self._window:
                dq.popleft()
            return {
                "key": key,
                "window_count": len(dq),
                "tokens": round(self._tokens.get(key, self._burst), 2),
            }

    def cleanup(self):
        cutoff = time.monotonic() - self._window * 2
        with self._lock:
            dead = [k for k, v in self._buckets.items() if not v or v[-1] < cutoff]
            for k in dead:
                del self._buckets[k]
                self._tokens.pop(k, None)
                self._last_refill.pop(k, None)


# ────────────────────────────────────────────────────────────────
# Connection State Table  (stateful tracking)
# ────────────────────────────────────────────────────────────────
class ConnectionStateTable:
    def __init__(self, timeout: int = 300):
        self._table: Dict[str, ConnectionEntry] = {}
        self._lock = threading.RLock()
        self._timeout = timeout

    @staticmethod
    def _key(src_ip, src_port, dst_ip, dst_port, proto) -> str:
        return f"{proto}:{src_ip}:{src_port}->{dst_ip}:{dst_port}"

    def update(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        proto: str,
        tcp_flags: int = 0,
        pkt_len: int = 0,
        process_name: str = "",
        pid: int = 0,
    ) -> ConnectionEntry:
        key = self._key(src_ip, src_port, dst_ip, dst_port, proto)
        now = time.monotonic()
        with self._lock:
            entry = self._table.get(key)
            if entry is None:
                state = ConnState.NEW
                if proto == "TCP" and (tcp_flags & 0x02):  # SYN
                    state = ConnState.SYN_SENT
                entry = ConnectionEntry(
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    protocol=proto,
                    state=state,
                    process_name=process_name,
                    pid=pid,
                    created=now,
                    last_seen=now,
                    bytes_sent=pkt_len,
                    packets=1,
                )
                self._table[key] = entry
            else:
                entry.last_seen = now
                entry.packets += 1
                entry.bytes_sent += pkt_len
                if process_name:
                    entry.process_name = process_name
                    entry.pid = pid
                # TCP state machine
                if proto == "TCP":
                    entry.state = self._tcp_transition(entry.state, tcp_flags)
                self._table[key] = entry
            return entry

    @staticmethod
    def _tcp_transition(current: ConnState, flags: int) -> ConnState:
        syn = bool(flags & 0x02)
        ack = bool(flags & 0x10)
        fin = bool(flags & 0x01)
        rst = bool(flags & 0x04)
        if rst:
            return ConnState.RST
        if current == ConnState.SYN_SENT and syn and ack:
            return ConnState.SYN_RECV
        if current == ConnState.SYN_RECV and ack:
            return ConnState.ESTABLISHED
        if current == ConnState.NEW and syn:
            return ConnState.SYN_SENT
        if current == ConnState.ESTABLISHED and fin:
            return ConnState.FIN_WAIT
        if current == ConnState.FIN_WAIT and ack:
            return ConnState.CLOSED
        return current

    def get_all(self) -> List[dict]:
        now = time.monotonic()
        with self._lock:
            return [
                {
                    "key": k,
                    "src": f"{e.src_ip}:{e.src_port}",
                    "dst": f"{e.dst_ip}:{e.dst_port}",
                    "proto": e.protocol,
                    "state": e.state.name,
                    "process": e.process_name,
                    "pid": e.pid,
                    "bytes_sent": e.bytes_sent,
                    "packets": e.packets,
                    "age_s": round(now - e.created, 1),
                    "idle_s": round(now - e.last_seen, 1),
                    "session_id": e.session_id,
                }
                for k, e in self._table.items()
            ]

    def count(self) -> int:
        with self._lock:
            return len(self._table)

    def sweep(self):
        now = time.monotonic()
        with self._lock:
            dead = [
                k
                for k, e in self._table.items()
                if now - e.last_seen > self._timeout
                or e.state in (ConnState.CLOSED, ConnState.RST)
            ]
            for k in dead:
                del self._table[k]

    def get_by_process(self, process_name: str) -> List[dict]:
        pn = process_name.lower()
        return [c for c in self.get_all() if c["process"].lower() == pn]


# ────────────────────────────────────────────────────────────────
# Deep Packet Inspector  (protocol fingerprinting, JA3, payload)
# ────────────────────────────────────────────────────────────────
class DeepPacketInspector:
    # Well-known application-layer signatures (first bytes)
    _SIGNATURES = {
        b"HTTP/": "HTTP_RESPONSE",
        b"GET ": "HTTP_GET",
        b"POST ": "HTTP_POST",
        b"PUT ": "HTTP_PUT",
        b"DELETE ": "HTTP_DELETE",
        b"SSH-": "SSH",
        b"\x16\x03": "TLS",
        b"\x15\x03": "TLS_ALERT",
    }

    # Suspicious payload patterns
    _SUSPICIOUS_PATTERNS = [
        (re.compile(rb"(?i)/etc/passwd"), "Path traversal /etc/passwd"),
        (re.compile(rb"(?i)cmd\.exe|powershell"), "Shell reference in payload"),
        (re.compile(rb"(?i)<script[^>]*>"), "Script injection attempt"),
        (re.compile(rb"\x00{20,}"), "NOP sled detected"),
        (re.compile(rb"(?i)select\s.+from\s"), "Possible SQL injection"),
        (re.compile(rb"(?i)union\s+select"), "Possible SQL union injection"),
        (re.compile(rb"(?i)base64_decode|eval\("), "Code execution pattern"),
    ]

    def inspect(self, packet) -> dict:
        result: dict = {
            "app_proto": "UNKNOWN",
            "ja3": "",
            "payload_len": 0,
            "payload_entropy": 0.0,
            "suspicious_patterns": [],
            "dns_query": "",
            "tls_sni": "",
        }
        if not SCAPY_AVAILABLE:
            return result

        if packet.haslayer(Raw):
            payload = bytes(packet[Raw].load)
            result["payload_len"] = len(payload)
            result["payload_entropy"] = self._entropy(payload)

            # Protocol fingerprinting
            for sig, name in self._SIGNATURES.items():
                if payload[:len(sig)] == sig:
                    result["app_proto"] = name
                    break

            # TLS Client Hello → JA3
            if payload[:2] == b"\x16\x03" and len(payload) > 5:
                result["ja3"] = self._compute_ja3(payload)
                sni = self._extract_sni(payload)
                if sni:
                    result["tls_sni"] = sni

            # Suspicious pattern scan
            for pattern, desc in self._SUSPICIOUS_PATTERNS:
                if pattern.search(payload):
                    result["suspicious_patterns"].append(desc)

        # DNS
        if packet.haslayer(DNS) and packet.haslayer(DNSQR):
            try:
                result["dns_query"] = packet[DNSQR].qname.decode(errors="ignore").rstrip(".")
                result["app_proto"] = "DNS"
            except Exception:
                pass

        return result

    @staticmethod
    def _entropy(data: bytes) -> float:
        if not data:
            return 0.0
        freq = defaultdict(int)
        for b in data:
            freq[b] += 1
        length = len(data)
        return -sum(
            (c / length) * math.log2(c / length) for c in freq.values() if c > 0
        )

    @staticmethod
    def _compute_ja3(payload: bytes) -> str:
        """Simplified JA3 fingerprint from TLS Client Hello."""
        try:
            if len(payload) < 44:
                return ""
            if payload[0] != 0x16:
                return ""
            handshake_type = payload[5]
            if handshake_type != 0x01:
                return ""
            tls_version = struct.unpack("!H", payload[9:11])[0]
            # Produce a hash of the raw Client Hello for fingerprinting
            h = hashlib.md5(payload[5:min(len(payload), 512)]).hexdigest()
            return h
        except Exception:
            return ""

    @staticmethod
    def _extract_sni(payload: bytes) -> str:
        try:
            idx = payload.find(b"\x00\x00")
            while idx != -1 and idx + 5 < len(payload):
                ext_type = struct.unpack("!H", payload[idx : idx + 2])[0]
                ext_len = struct.unpack("!H", payload[idx + 2 : idx + 4])[0]
                if ext_type == 0:
                    sni_data = payload[idx + 4 : idx + 4 + ext_len]
                    if len(sni_data) > 5:
                        name_len = struct.unpack("!H", sni_data[3:5])[0]
                        return sni_data[5 : 5 + name_len].decode(errors="ignore")
                idx = payload.find(b"\x00\x00", idx + 1)
        except Exception:
            pass
        return ""


# ────────────────────────────────────────────────────────────────
# Bandwidth Monitor
# ────────────────────────────────────────────────────────────────
class BandwidthMonitor:
    def __init__(self, window: int = 60):
        self._window = window
        self._per_process: Dict[str, deque] = defaultdict(deque)
        self._per_ip: Dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()
        self._limits_process: Dict[str, int] = {}    # bytes per window
        self._limits_ip: Dict[str, int] = {}

    def record(self, process_name: str, dst_ip: str, nbytes: int):
        now = time.monotonic()
        with self._lock:
            self._per_process[process_name].append((now, nbytes))
            self._per_ip[dst_ip].append((now, nbytes))

    def _sum_window(self, dq: deque) -> int:
        cutoff = time.monotonic() - self._window
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        return sum(b for _, b in dq)

    def get_process_bw(self, process_name: str) -> int:
        with self._lock:
            return self._sum_window(self._per_process[process_name])

    def get_ip_bw(self, ip: str) -> int:
        with self._lock:
            return self._sum_window(self._per_ip[ip])

    def exceeds_limit(self, process_name: str, dst_ip: str) -> Tuple[bool, str]:
        with self._lock:
            plimit = self._limits_process.get(process_name.lower())
            if plimit is not None:
                used = self._sum_window(self._per_process[process_name])
                if used > plimit:
                    return True, f"Process {process_name} exceeded {plimit} B/min"
            ilimit = self._limits_ip.get(dst_ip)
            if ilimit is not None:
                used = self._sum_window(self._per_ip[dst_ip])
                if used > ilimit:
                    return True, f"IP {dst_ip} exceeded {ilimit} B/min"
        return False, ""

    def set_process_limit(self, process_name: str, bytes_per_min: int):
        self._limits_process[process_name.lower()] = bytes_per_min

    def set_ip_limit(self, ip: str, bytes_per_min: int):
        self._limits_ip[ip] = bytes_per_min

    def get_top(self, n: int = 10) -> dict:
        with self._lock:
            procs = {
                k: self._sum_window(v) for k, v in self._per_process.items()
            }
            ips = {k: self._sum_window(v) for k, v in self._per_ip.items()}
        return {
            "top_processes": sorted(procs.items(), key=lambda x: x[1], reverse=True)[:n],
            "top_ips": sorted(ips.items(), key=lambda x: x[1], reverse=True)[:n],
        }

    def cleanup(self):
        cutoff = time.monotonic() - self._window * 2
        with self._lock:
            for store in (self._per_process, self._per_ip):
                dead = [k for k, v in store.items() if not v or v[-1][0] < cutoff]
                for k in dead:
                    del store[k]


# ────────────────────────────────────────────────────────────────
# Reputation Engine  (dynamic scores per IP)
# ────────────────────────────────────────────────────────────────
class ReputationEngine:
    """
    Each IP starts at 50.  Good traffic nudges toward 100,
    bad traffic nudges toward 0.  Score < threshold → auto-block.
    """

    def __init__(self, db: Database, block_threshold: float = 20.0, decay_rate: float = 0.01):
        self._db = db
        self._cache: Dict[str, float] = {}
        self._lock = threading.Lock()
        self.block_threshold = block_threshold
        self._decay = decay_rate
        self._load_cache()

    def _load_cache(self):
        rows = self._db.fetchall("SELECT ip, score FROM reputation")
        for r in rows:
            self._cache[r["ip"]] = r["score"]

    def get_score(self, ip: str) -> float:
        with self._lock:
            return self._cache.get(ip, 50.0)

    def update(self, ip: str, delta: float):
        with self._lock:
            current = self._cache.get(ip, 50.0)
            new_score = max(0.0, min(100.0, current + delta))
            self._cache[ip] = new_score
        self._db.execute(
            "INSERT OR REPLACE INTO reputation (ip, score, hits, last_seen, tags) "
            "VALUES (?, ?, COALESCE((SELECT hits FROM reputation WHERE ip=?),0)+1, ?, '')",
            (ip, new_score, ip, datetime.now(timezone.utc).isoformat()),
        )

    def is_blocked(self, ip: str) -> bool:
        return self.get_score(ip) < self.block_threshold

    def decay_all(self):
        with self._lock:
            for ip in self._cache:
                self._cache[ip] = min(
                    100.0, self._cache[ip] + self._decay * (50.0 - self._cache[ip])
                )

    def get_all(self, limit: int = 100) -> list:
        rows = self._db.fetchall(
            "SELECT ip, score, hits, last_seen FROM reputation ORDER BY score ASC LIMIT ?",
            (limit,),
        )
        return rows


# ────────────────────────────────────────────────────────────────
# Rule Engine
# ────────────────────────────────────────────────────────────────
class RuleEngine:
    def __init__(self, db: Database):
        self._db = db
        self._rules: List[FirewallRule] = []
        self._lock = threading.Lock()
        self._load_rules()

    def _load_rules(self):
        rows = self._db.fetchall("SELECT data FROM rules")
        rules = []
        for r in rows:
            try:
                d = json.loads(r["data"])
                rules.append(FirewallRule(**d))
            except Exception:
                continue
        rules.sort(key=lambda r: r.priority)
        with self._lock:
            self._rules = rules

    def save_rule(self, rule: FirewallRule):
        self._db.execute(
            "INSERT OR REPLACE INTO rules (rule_id, data) VALUES (?, ?)",
            (rule.rule_id, json.dumps(asdict(rule))),
        )
        self._load_rules()

    def delete_rule(self, rule_id: str) -> bool:
        self._db.execute("DELETE FROM rules WHERE rule_id=?", (rule_id,))
        before = len(self._rules)
        self._load_rules()
        return len(self._rules) < before

    def get_rules(self) -> List[dict]:
        with self._lock:
            return [asdict(r) for r in self._rules]

    def evaluate(self, event: NetworkEvent) -> Optional[FirewallRule]:
        now = datetime.now()
        with self._lock:
            for rule in self._rules:
                if not rule.enabled:
                    continue
                if self._matches(rule, event, now):
                    rule.hit_count += 1
                    rule.last_hit = now.isoformat()
                    return rule
        return None

    @staticmethod
    def _matches(rule: FirewallRule, ev: NetworkEvent, now: datetime) -> bool:
        # Schedule check
        if rule.schedule_start and rule.schedule_end:
            current_time = now.strftime("%H:%M")
            if not (rule.schedule_start <= current_time <= rule.schedule_end):
                return False
        if rule.schedule_days and now.weekday() not in rule.schedule_days:
            return False

        if rule.protocols and ev.protocol not in rule.protocols:
            return False
        if rule.processes:
            if not any(p.lower() in ev.process_name.lower() for p in rule.processes):
                return False
        if rule.dst_ports and ev.dst_port not in rule.dst_ports:
            return False
        if rule.src_ports and ev.src_port not in rule.src_ports:
            return False
        if rule.dst_ips:
            if not RuleEngine._ip_match(ev.dst_ip, rule.dst_ips):
                return False
        if rule.src_ips:
            if not RuleEngine._ip_match(ev.src_ip, rule.src_ips):
                return False
        if rule.countries and ev.country not in rule.countries:
            return False
        if rule.min_threat_score is not None and ev.threat_score < rule.min_threat_score:
            return False
        return True

    @staticmethod
    def _ip_match(ip: str, patterns: List[str]) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for p in patterns:
            try:
                if "/" in p:
                    if addr in ipaddress.ip_network(p, strict=False):
                        return True
                else:
                    if addr == ipaddress.ip_address(p):
                        return True
            except ValueError:
                continue
        return False


# ────────────────────────────────────────────────────────────────
# Event Correlation Engine  (port scan / brute force / exfil)
# ────────────────────────────────────────────────────────────────
class CorrelationEvent(NamedTuple):
    timestamp: float
    src_ip: str
    dst_ip: str
    dst_port: int
    process: str
    bytes_sent: int
    action: str


class EventCorrelationEngine:
    def __init__(
        self,
        port_scan_threshold: int = 15,
        port_scan_window: int = 30,
        brute_force_threshold: int = 10,
        brute_force_window: int = 60,
        exfil_threshold_bytes: int = 50_000_000,
        exfil_window: int = 300,
    ):
        self._events: deque = deque(maxlen=50_000)
        self._lock = threading.Lock()
        self._port_scan_thresh = port_scan_threshold
        self._port_scan_window = port_scan_window
        self._bf_thresh = brute_force_threshold
        self._bf_window = brute_force_window
        self._exfil_thresh = exfil_threshold_bytes
        self._exfil_window = exfil_window
        self._alerted: Dict[str, float] = {}
        self._cooldown = 120  # seconds between duplicate alerts

    def ingest(self, ev: NetworkEvent):
        ce = CorrelationEvent(
            timestamp=time.monotonic(),
            src_ip=ev.src_ip,
            dst_ip=ev.dst_ip,
            dst_port=ev.dst_port,
            process=ev.process_name,
            bytes_sent=ev.bytes_sent,
            action=ev.action,
        )
        with self._lock:
            self._events.append(ce)

    def detect(self) -> List[dict]:
        findings = []
        now = time.monotonic()
        with self._lock:
            events = list(self._events)

        # 1. Port scan detection
        scan_window = [e for e in events if now - e.timestamp < self._port_scan_window]
        per_src_dst = defaultdict(set)
        for e in scan_window:
            per_src_dst[(e.src_ip, e.dst_ip)].add(e.dst_port)
        for (src, dst), ports in per_src_dst.items():
            if len(ports) >= self._port_scan_thresh:
                key = f"portscan:{src}->{dst}"
                if self._should_alert(key, now):
                    findings.append(
                        {
                            "type": "PORT_SCAN",
                            "severity": "HIGH",
                            "src_ip": src,
                            "dst_ip": dst,
                            "unique_ports": len(ports),
                            "window_s": self._port_scan_window,
                        }
                    )

        # 2. Brute-force detection (many connections to same port)
        bf_window = [e for e in events if now - e.timestamp < self._bf_window]
        per_dst_port = defaultdict(int)
        for e in bf_window:
            per_dst_port[(e.dst_ip, e.dst_port)] += 1
        for (dst, port), count in per_dst_port.items():
            if count >= self._bf_thresh and port in (22, 23, 3389, 3306, 5432):
                key = f"bruteforce:{dst}:{port}"
                if self._should_alert(key, now):
                    findings.append(
                        {
                            "type": "BRUTE_FORCE",
                            "severity": "HIGH",
                            "dst_ip": dst,
                            "dst_port": port,
                            "attempts": count,
                            "window_s": self._bf_window,
                        }
                    )

        # 3. Data exfiltration detection
        exfil_window = [e for e in events if now - e.timestamp < self._exfil_window]
        per_process_bytes = defaultdict(int)
        for e in exfil_window:
            per_process_bytes[e.process] += e.bytes_sent
        for proc, total in per_process_bytes.items():
            if total >= self._exfil_thresh:
                key = f"exfil:{proc}"
                if self._should_alert(key, now):
                    findings.append(
                        {
                            "type": "DATA_EXFILTRATION",
                            "severity": "CRITICAL",
                            "process": proc,
                            "bytes_sent": total,
                            "window_s": self._exfil_window,
                        }
                    )

        return findings

    def _should_alert(self, key: str, now: float) -> bool:
        last = self._alerted.get(key, 0)
        if now - last < self._cooldown:
            return False
        self._alerted[key] = now
        return True


# ────────────────────────────────────────────────────────────────
# Process Integrity Checker
# ────────────────────────────────────────────────────────────────
class ProcessIntegrityChecker:
    def __init__(self, db: Database):
        self._db = db
        self._cache: Dict[str, str] = {}
        self._lock = threading.Lock()
        self._load()

    def _load(self):
        rows = self._db.fetchall("SELECT exe_path, sha256, trusted FROM process_hashes")
        for r in rows:
            self._cache[r["exe_path"]] = r["sha256"]

    def check(self, exe_path: str) -> Tuple[bool, str]:
        """Returns (is_trusted, reason)."""
        if not exe_path or not Path(exe_path).exists():
            return True, "no_path"

        current_hash = _sha256_file(exe_path)
        if current_hash is None:
            return True, "unreadable"

        with self._lock:
            stored = self._cache.get(exe_path)

        if stored is None:
            # First time — record it
            self._db.execute(
                "INSERT OR REPLACE INTO process_hashes (exe_path, sha256, first_seen, last_seen, trusted) "
                "VALUES (?, ?, ?, ?, 1)",
                (exe_path, current_hash, datetime.now(timezone.utc).isoformat(),
                 datetime.now(timezone.utc).isoformat()),
            )
            with self._lock:
                self._cache[exe_path] = current_hash
            return True, "first_seen"

        if stored == current_hash:
            return True, "hash_match"
        else:
            return False, f"hash_mismatch (expected {stored[:12]}… got {current_hash[:12]}…)"


# ────────────────────────────────────────────────────────────────
# Alert Manager  (multi-channel, dedup, throttle)
# ────────────────────────────────────────────────────────────────
class AlertManager:
    def __init__(self, db: Database, config: dict):
        self._db = db
        self._config = config
        self._recent: OrderedDict = OrderedDict()
        self._lock = threading.Lock()
        self._max_recent = 500
        self._dedup_window = 120  # seconds

    def fire(
        self,
        severity: Severity,
        title: str,
        message: str,
        event_id: str = "",
        source: str = "",
        tags: Optional[List[str]] = None,
    ):
        dedup_key = f"{title}:{source}"
        now = time.monotonic()
        with self._lock:
            if dedup_key in self._recent:
                if now - self._recent[dedup_key] < self._dedup_window:
                    return  # deduplicate
            self._recent[dedup_key] = now
            while len(self._recent) > self._max_recent:
                self._recent.popitem(last=False)

        alert = Alert(
            alert_id=uuid.uuid4().hex[:12],
            severity=severity,
            title=title,
            message=message,
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_id=event_id,
            source=source,
            tags=tags or [],
        )

        # Console
        sev_color = {
            Severity.INFO: Colors.BLUE,
            Severity.LOW: Colors.CYAN,
            Severity.MEDIUM: Colors.YELLOW,
            Severity.HIGH: Colors.RED,
            Severity.CRITICAL: f"{Colors.BOLD}{Colors.RED}",
        }.get(severity, Colors.WHITE)
        print(
            f"{sev_color}[ALERT:{severity.name}]{Colors.RESET} {title} — {message}"
        )

        # Persist
        self._db.execute(
            "INSERT INTO alerts (alert_id, data, timestamp) VALUES (?, ?, ?)",
            (alert.alert_id, json.dumps(asdict(alert)), alert.timestamp),
        )

        # Webhook
        webhook_url = self._config.get("alerts", {}).get("webhook_url")
        if webhook_url and REQUESTS_AVAILABLE:
            threading.Thread(
                target=self._send_webhook, args=(webhook_url, alert), daemon=True
            ).start()

    @staticmethod
    def _send_webhook(url: str, alert: Alert):
        try:
            _requests_lib.post(url, json=asdict(alert), timeout=5)
        except Exception:
            pass

    def get_alerts(self, limit: int = 100, severity: Optional[int] = None) -> list:
        if severity is not None:
            rows = self._db.fetchall(
                "SELECT data FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
            )
            return [
                json.loads(r["data"])
                for r in rows
                if json.loads(r["data"]).get("severity", 0) >= severity
            ]
        rows = self._db.fetchall(
            "SELECT data FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        return [json.loads(r["data"]) for r in rows]

    def acknowledge(self, alert_id: str) -> bool:
        row = self._db.fetchone("SELECT data FROM alerts WHERE alert_id=?", (alert_id,))
        if not row:
            return False
        data = json.loads(row["data"])
        data["acknowledged"] = True
        self._db.execute(
            "UPDATE alerts SET data=? WHERE alert_id=?",
            (json.dumps(data), alert_id),
        )
        return True


# ────────────────────────────────────────────────────────────────
# Session Profiler  (per-process behavioral baseline)
# ────────────────────────────────────────────────────────────────
class SessionProfiler:
    def __init__(self):
        self._profiles: Dict[str, dict] = defaultdict(
            lambda: {
                "total_bytes": 0,
                "total_packets": 0,
                "unique_ips": set(),
                "unique_ports": set(),
                "protocols": defaultdict(int),
                "countries": defaultdict(int),
                "first_seen": None,
                "last_seen": None,
                "avg_packet_size": 0.0,
                "connections": 0,
            }
        )
        self._lock = threading.Lock()

    def record(self, event: NetworkEvent):
        pn = event.process_name.lower()
        with self._lock:
            p = self._profiles[pn]
            p["total_bytes"] += event.bytes_sent
            p["total_packets"] += 1
            p["unique_ips"].add(event.dst_ip)
            p["unique_ports"].add(event.dst_port)
            p["protocols"][event.protocol] += 1
            if event.country != "Unknown":
                p["countries"][event.country] += 1
            now = datetime.now(timezone.utc).isoformat()
            if p["first_seen"] is None:
                p["first_seen"] = now
            p["last_seen"] = now
            p["avg_packet_size"] = p["total_bytes"] / max(p["total_packets"], 1)

    def get_profile(self, process_name: str) -> Optional[dict]:
        pn = process_name.lower()
        with self._lock:
            if pn not in self._profiles:
                return None
            p = copy.deepcopy(self._profiles[pn])
        p["unique_ips"] = len(p["unique_ips"])
        p["unique_ports"] = len(p["unique_ports"])
        p["protocols"] = dict(p["protocols"])
        p["countries"] = dict(p["countries"])
        return p

    def get_all_profiles(self) -> dict:
        with self._lock:
            names = list(self._profiles.keys())
        return {n: self.get_profile(n) for n in names}


# ────────────────────────────────────────────────────────────────
# PCAP Exporter
# ────────────────────────────────────────────────────────────────
class PcapExporter:
    def __init__(self, directory: str = "captures"):
        self._dir = Path(directory)
        self._dir.mkdir(exist_ok=True)
        self._buffer: List = []
        self._lock = threading.Lock()
        self._max_buffer = 500

    def capture(self, packet, label: str = "suspicious"):
        if not SCAPY_AVAILABLE:
            return
        with self._lock:
            self._buffer.append(packet)
            if len(self._buffer) >= self._max_buffer:
                self._flush(label)

    def _flush(self, label: str = "capture"):
        if not self._buffer:
            return
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = self._dir / f"{label}_{ts}.pcap"
        try:
            wrpcap(str(path), self._buffer)
            self._buffer.clear()
            print(f"{Colors.CYAN}[PCAP] Saved {path}{Colors.RESET}")
        except Exception as e:
            print(f"{Colors.RED}[PCAP ERROR] {e}{Colors.RESET}")

    def flush(self, label: str = "capture"):
        with self._lock:
            self._flush(label)

    def list_captures(self) -> List[str]:
        return sorted(str(p) for p in self._dir.glob("*.pcap"))


# ────────────────────────────────────────────────────────────────
# Log Rotator
# ────────────────────────────────────────────────────────────────
class LogRotator:
    def __init__(self, log_path: str, max_size_mb: int = 100, keep: int = 5):
        self._path = Path(log_path)
        self._max_bytes = max_size_mb * 1024 * 1024
        self._keep = keep

    def should_rotate(self) -> bool:
        return self._path.exists() and self._path.stat().st_size > self._max_bytes

    def rotate(self):
        if not self._path.exists():
            return
        # Shift existing rotated logs
        for i in range(self._keep - 1, 0, -1):
            src = Path(f"{self._path}.{i}.gz")
            dst = Path(f"{self._path}.{i + 1}.gz")
            if src.exists():
                if i + 1 >= self._keep:
                    src.unlink()
                else:
                    src.rename(dst)
        # Compress current log
        gz_path = Path(f"{self._path}.1.gz")
        try:
            with open(self._path, "rb") as f_in:
                with gzip.open(gz_path, "wb") as f_out:
                    shutil.copyfileobj(f_in, f_out)
            self._path.write_text("")
            print(f"{Colors.CYAN}[LOG] Rotated → {gz_path}{Colors.RESET}")
        except Exception as e:
            print(f"{Colors.RED}[LOG ERROR] Rotation failed: {e}{Colors.RESET}")


# ────────────────────────────────────────────────────────────────
# Plugin Manager  (hook-based)
# ────────────────────────────────────────────────────────────────
class PluginManager:
    HOOKS = (
        "on_packet",
        "on_event",
        "on_block",
        "on_allow",
        "on_alert",
        "on_startup",
        "on_shutdown",
    )

    def __init__(self):
        self._plugins: Dict[str, dict] = {}
        self._hooks: Dict[str, List[Callable]] = {h: [] for h in self.HOOKS}

    def register(self, name: str, hooks: Dict[str, Callable]):
        self._plugins[name] = hooks
        for hook_name, fn in hooks.items():
            if hook_name in self._hooks:
                self._hooks[hook_name].append(fn)
        print(f"{Colors.GREEN}[PLUGIN] Registered: {name}{Colors.RESET}")

    def emit(self, hook_name: str, *args, **kwargs):
        for fn in self._hooks.get(hook_name, []):
            try:
                fn(*args, **kwargs)
            except Exception as e:
                print(f"{Colors.RED}[PLUGIN ERROR] {hook_name}: {e}{Colors.RESET}")

    def list_plugins(self) -> List[str]:
        return list(self._plugins.keys())


# ────────────────────────────────────────────────────────────────
# Threat Intelligence  (enhanced)
# ────────────────────────────────────────────────────────────────
class ThreatIntelligence:
    def __init__(self, db: Database):
        self._db = db
        self.known_malicious_ips: Set[str] = set()
        self.known_malicious_domains: Set[str] = set()
        self.suspicious_ports = {
            22, 23, 3389,        # Remote access
            1433, 3306, 5432,    # Databases
            6667, 6697,          # IRC
            4444, 5555, 31337,   # Common backdoors
            8443, 9090, 1080,    # Misc suspicious
            25, 465, 587,        # SMTP (unusual for desktop)
        }
        self._load()

    def _load(self):
        rows = self._db.fetchall("SELECT ip FROM malicious_ips")
        self.known_malicious_ips = {r["ip"] for r in rows}
        rows = self._db.fetchall("SELECT domain FROM malicious_domains")
        self.known_malicious_domains = {r["domain"] for r in rows}
        print(
            f"{Colors.GREEN}[✓] Threat Intel: "
            f"{len(self.known_malicious_ips)} IPs, "
            f"{len(self.known_malicious_domains)} domains{Colors.RESET}"
        )

    def add_malicious_ip(
        self, ip: str, source: str = "user", category: str = "unknown", severity: int = 5
    ) -> bool:
        try:
            self._db.execute(
                "INSERT OR REPLACE INTO malicious_ips VALUES (?,?,?,?,?)",
                (ip, source, datetime.now(timezone.utc).isoformat(), category, severity),
            )
            self.known_malicious_ips.add(ip)
            return True
        except Exception:
            return False

    def remove_malicious_ip(self, ip: str) -> bool:
        self._db.execute("DELETE FROM malicious_ips WHERE ip=?", (ip,))
        self.known_malicious_ips.discard(ip)
        return True

    def add_malicious_domain(self, domain: str, source: str = "user", category: str = "unknown"):
        self._db.execute(
            "INSERT OR REPLACE INTO malicious_domains VALUES (?,?,?,?)",
            (domain.lower(), source, datetime.now(timezone.utc).isoformat(), category),
        )
        self.known_malicious_domains.add(domain.lower())

    def is_suspicious_ip(self, ip: str) -> Tuple[bool, List[str]]:
        indicators = []
        if ip in self.known_malicious_ips:
            indicators.append("Known malicious IP")
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_private:
                return False, []
            if addr.is_reserved or addr.is_multicast:
                indicators.append("Reserved/Multicast IP")
        except ValueError:
            indicators.append("Invalid IP format")
        return len(indicators) > 0, indicators

    def is_suspicious_port(self, port: int) -> bool:
        return port in self.suspicious_ports

    def get_all_ips(self) -> list:
        return self._db.fetchall("SELECT * FROM malicious_ips ORDER BY added_date DESC")

    def get_all_domains(self) -> list:
        return self._db.fetchall("SELECT * FROM malicious_domains ORDER BY added_date DESC")


# ────────────────────────────────────────────────────────────────
# Anomaly Detector  (ensemble: IsolationForest + LOF)
# ────────────────────────────────────────────────────────────────
class AnomalyDetector:
    def __init__(self):
        self.enabled = ML_AVAILABLE
        if not self.enabled:
            return
        self._iforest = IsolationForest(contamination=0.05, random_state=42, n_estimators=150)
        self._lof = LocalOutlierFactor(n_neighbors=20, novelty=True, contamination=0.05)
        self._scaler = StandardScaler()
        self._data: deque = deque(maxlen=5000)
        self.is_trained = False
        self._lock = threading.Lock()
        self._feature_stats: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))

    def extract_features(self, event: NetworkEvent) -> np.ndarray:
        pn_hash = int(hashlib.md5(event.process_name.encode()).hexdigest()[:8], 16) % 100000
        proto_map = {"TCP": 1, "UDP": 2, "ICMP": 3, "DNS": 4}
        hour = event.timestamp.hour + event.timestamp.minute / 60.0
        return np.array(
            [
                event.src_port,
                event.dst_port,
                event.bytes_sent,
                pn_hash,
                proto_map.get(event.protocol, 0),
                event.threat_score,
                hour,
                len(event.threat_indicators),
            ]
        )

    def add_sample(self, event: NetworkEvent):
        if not self.enabled:
            return
        features = self.extract_features(event)
        with self._lock:
            self._data.append(features)

    def train(self):
        if not self.enabled:
            return
        with self._lock:
            if len(self._data) < 200:
                return
            X = np.array(list(self._data))
        try:
            X_scaled = self._scaler.fit_transform(X)
            self._iforest.fit(X_scaled)
            self._lof.fit(X_scaled)
            self.is_trained = True
            print(f"{Colors.CYAN}[ML] Ensemble model trained on {len(X)} samples{Colors.RESET}")
        except Exception as e:
            print(f"{Colors.RED}[ML ERROR] Training failed: {e}{Colors.RESET}")

    def predict(self, event: NetworkEvent) -> Tuple[bool, float]:
        if not self.enabled or not self.is_trained:
            return False, 0.0
        try:
            features = self.extract_features(event).reshape(1, -1)
            X_scaled = self._scaler.transform(features)
            if_pred = self._iforest.predict(X_scaled)[0]
            if_score = self._iforest.score_samples(X_scaled)[0]
            lof_pred = self._lof.predict(X_scaled)[0]
            lof_score = self._lof.score_samples(X_scaled)[0]

            # Ensemble: anomaly if either model flags it
            is_anomaly = if_pred == -1 or lof_pred == -1
            combined_score = (abs(if_score) + abs(lof_score)) / 2 * 100
            return is_anomaly, min(combined_score, 100.0)
        except Exception:
            return False, 0.0

    @property
    def sample_count(self) -> int:
        return len(self._data)


# ────────────────────────────────────────────────────────────────
# GeoIP Resolver
# ────────────────────────────────────────────────────────────────
class GeoIPResolver:
    def __init__(self, db_path: str = "GeoLite2-Country.mmdb"):
        self.enabled = GEOIP_AVAILABLE and Path(db_path).exists()
        self._reader = None
        if self.enabled:
            try:
                self._reader = geoip2.database.Reader(db_path)
            except Exception:
                self.enabled = False

    def get_country(self, ip: str) -> str:
        if not self.enabled or not self._reader:
            return "Unknown"
        try:
            return self._reader.country(ip).country.iso_code or "Unknown"
        except Exception:
            return "Unknown"

    def __del__(self):
        if self._reader:
            try:
                self._reader.close()
            except Exception:
                pass


# ────────────────────────────────────────────────────────────────
# DNS Filter
# ────────────────────────────────────────────────────────────────
class DNSFilter:
    def __init__(self):
        self.blocked_domains: Set[str] = set()
        self._load("dns_blocklist.txt")

    def _load(self, path: str):
        p = Path(path)
        if p.exists():
            with open(p, "r") as f:
                self.blocked_domains = {
                    line.strip().lower()
                    for line in f
                    if line.strip() and not line.startswith("#")
                }
        else:
            p.write_text("# DNS Blocklist\n")

    def is_blocked(self, domain: str) -> bool:
        d = domain.lower()
        if d in self.blocked_domains:
            return True
        for bd in self.blocked_domains:
            if bd.startswith("*.") and d.endswith(bd[2:]):
                return True
        return False

    def add(self, domain: str):
        self.blocked_domains.add(domain.lower())
        with open("dns_blocklist.txt", "a") as f:
            f.write(f"\n{domain}")

    def remove(self, domain: str) -> bool:
        d = domain.lower()
        if d in self.blocked_domains:
            self.blocked_domains.discard(d)
            return True
        return False


# ────────────────────────────────────────────────────────────────
# Scheduler  (periodic tasks)
# ────────────────────────────────────────────────────────────────
class Scheduler:
    def __init__(self):
        self._tasks: List[Tuple[str, float, Callable, float]] = []
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def add(self, name: str, interval_seconds: float, fn: Callable):
        self._tasks.append((name, interval_seconds, fn, 0.0))

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False

    def _loop(self):
        while self._running:
            now = time.monotonic()
            for i, (name, interval, fn, last) in enumerate(self._tasks):
                if now - last >= interval:
                    try:
                        fn()
                    except Exception as e:
                        print(f"{Colors.RED}[SCHEDULER ERROR] {name}: {e}{Colors.RESET}")
                    self._tasks[i] = (name, interval, fn, now)
            time.sleep(1)

# ────────────────────────────────────────────────────────────────
# VirusTotal Integration
# ────────────────────────────────────────────────────────────────
class VirusTotalScanner:
    """
    Scans IPs, domains, and URLs against VirusTotal.
    Free API: 4 requests/minute, 500 requests/day.
    """

    VT_API_BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str, db: Database):
        self._api_key = api_key
        self._db = db
        self._enabled = bool(api_key) and REQUESTS_AVAILABLE
        self._cache: Dict[str, dict] = {}
        self._cache_ttl = 3600  # 1 hour cache
        self._cache_timestamps: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._request_times: deque = deque(maxlen=4)  # track last 4 requests
        self._rate_window = 60  # 4 per 60 seconds (free tier)
        self._scan_queue: queue.Queue = queue.Queue(maxsize=500)
        self._results: deque = deque(maxlen=1000)

        # Init DB table
        self._init_db()

        if self._enabled:
            # Start background scanner thread
            self._running = True
            self._thread = threading.Thread(target=self._scan_loop, daemon=True)
            self._thread.start()
            print(f"{Colors.GREEN}[✓] VirusTotal scanner enabled{Colors.RESET}")
        else:
            self._running = False
            if not api_key:
                print(f"{Colors.YELLOW}[!] VirusTotal disabled (no API key){Colors.RESET}")
            elif not REQUESTS_AVAILABLE:
                print(f"{Colors.YELLOW}[!] VirusTotal disabled (pip install requests){Colors.RESET}")

    def _init_db(self):
        self._db.execute("""
            CREATE TABLE IF NOT EXISTS vt_scans (
                target      TEXT PRIMARY KEY,
                target_type TEXT,
                malicious   INTEGER DEFAULT 0,
                suspicious  INTEGER DEFAULT 0,
                harmless    INTEGER DEFAULT 0,
                undetected  INTEGER DEFAULT 0,
                total       INTEGER DEFAULT 0,
                threat_label TEXT,
                scan_date   TEXT,
                raw_json    TEXT
            )
        """)
        # Load cache from DB
        rows = self._db.fetchall("SELECT * FROM vt_scans")
        for r in rows:
            self._cache[r["target"]] = r
            self._cache_timestamps[r["target"]] = time.monotonic()

    def _rate_limit_ok(self) -> bool:
        """Check if we can make another VT API call (4/min free tier)."""
        now = time.monotonic()
        with self._lock:
            # Remove requests older than rate window
            while self._request_times and now - self._request_times[0] > self._rate_window:
                self._request_times.popleft()
            return len(self._request_times) < 4

    def _record_request(self):
        with self._lock:
            self._request_times.append(time.monotonic())

    def _headers(self) -> dict:
        return {"x-apikey": self._api_key}

    # ── Public API ──────────────────────────────────────────

    def submit_scan(self, target: str, target_type: str = "auto"):
        """
        Queue a target (IP, domain, or URL) for scanning.
        target_type: 'ip', 'domain', 'url', or 'auto' (auto-detect)
        """
        if not self._enabled:
            return

        # Auto-detect type
        if target_type == "auto":
            target_type = self._detect_type(target)

        # Skip private IPs
        if target_type == "ip" and _is_private(target):
            return

        # Check cache
        cached = self._get_cached(target)
        if cached is not None:
            return  # Already scanned recently

        try:
            self._scan_queue.put_nowait({
                "target": target,
                "type": target_type,
                "submitted": time.monotonic(),
            })
        except queue.Full:
            pass

    def get_result(self, target: str) -> Optional[dict]:
        """Get cached scan result for a target."""
        return self._get_cached(target)

    def get_threat_score(self, target: str) -> float:
        """
        Returns a threat score (0-100) based on VT results.
        0 = clean, 100 = definitely malicious.
        """
        result = self._get_cached(target)
        if result is None:
            return 0.0

        malicious = result.get("malicious", 0)
        suspicious = result.get("suspicious", 0)
        total = result.get("total", 1)

        if total == 0:
            return 0.0

        # Score formula: malicious counts heavily, suspicious counts less
        score = ((malicious * 100) + (suspicious * 40)) / total
        return min(score, 100.0)

    def is_malicious(self, target: str, threshold: int = 3) -> Tuple[bool, dict]:
        """
        Check if target is malicious.
        threshold: minimum number of VT engines flagging as malicious.
        Returns (is_malicious, result_dict)
        """
        result = self._get_cached(target)
        if result is None:
            return False, {}

        malicious = result.get("malicious", 0)
        return malicious >= threshold, result

    def get_recent_scans(self, limit: int = 50) -> list:
        """Get recent scan results."""
        rows = self._db.fetchall(
            "SELECT * FROM vt_scans ORDER BY scan_date DESC LIMIT ?",
            (limit,)
        )
        return rows

    def get_stats(self) -> dict:
        """Get scanner statistics."""
        rows = self._db.fetchall("SELECT COUNT(*) as total FROM vt_scans")
        total = rows[0]["total"] if rows else 0
        malicious_rows = self._db.fetchall(
            "SELECT COUNT(*) as count FROM vt_scans WHERE malicious > 0"
        )
        
        malicious_count = malicious_rows[0]["count"] if malicious_rows else 0
        return {
            "enabled": self._enabled,
            "total_scanned": total,
            "malicious_found": malicious_count,
            "queue_size": self._scan_queue.qsize(),
            "cache_size": len(self._cache),
        }

    # ── Internal ────────────────────────────────────────────

    def _get_cached(self, target: str) -> Optional[dict]:
        with self._lock:
            if target in self._cache:
                ts = self._cache_timestamps.get(target, 0)
                if time.monotonic() - ts < self._cache_ttl:
                    return self._cache[target]
        return None

    @staticmethod
    def _detect_type(target: str) -> str:
        """Auto-detect if target is IP, domain, or URL."""
        if target.startswith("http://") or target.startswith("https://"):
            return "url"
        try:
            ipaddress.ip_address(target)
            return "ip"
        except ValueError:
            pass
        if "." in target and not target.startswith("/"):
            return "domain"
        return "unknown"

    def _scan_loop(self):
        """Background thread: processes scan queue."""
        while self._running:
            try:
                item = self._scan_queue.get(timeout=2)
            except queue.Empty:
                continue

            target = item["target"]
            target_type = item["type"]

            # Skip if already cached
            if self._get_cached(target) is not None:
                continue

            # Wait for rate limit
            while not self._rate_limit_ok():
                time.sleep(5)

            try:
                result = self._do_scan(target, target_type)
                if result:
                    self._store_result(target, target_type, result)
            except Exception as e:
                print(f"{Colors.RED}[VT ERROR] {target}: {e}{Colors.RESET}")

    def _do_scan(self, target: str, target_type: str) -> Optional[dict]:
        """Make the actual VirusTotal API call."""
        self._record_request()

        try:
            if target_type == "ip":
                resp = _requests_lib.get(
                    f"{self.VT_API_BASE}/ip_addresses/{target}",
                    headers=self._headers(),
                    timeout=15,
                )
            elif target_type == "domain":
                resp = _requests_lib.get(
                    f"{self.VT_API_BASE}/domains/{target}",
                    headers=self._headers(),
                    timeout=15,
                )
            elif target_type == "url":
                # URL needs to be base64-encoded (without padding)
                import base64
                url_id = base64.urlsafe_b64encode(target.encode()).decode().rstrip("=")
                resp = _requests_lib.get(
                    f"{self.VT_API_BASE}/urls/{url_id}",
                    headers=self._headers(),
                    timeout=15,
                )
            else:
                return None

            if resp.status_code == 200:
                data = resp.json()
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                results = attrs.get("last_analysis_results", {})

                # Get threat label from popular engines
                threat_labels = []
                for engine, detail in results.items():
                    if detail.get("category") == "malicious" and detail.get("result"):
                        threat_labels.append(detail["result"])

                return {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "total": sum(stats.values()),
                    "threat_label": ", ".join(threat_labels[:3]) if threat_labels else "",
                    "reputation": attrs.get("reputation", 0),
                    "categories": attrs.get("categories", {}),
                }
            elif resp.status_code == 404:
                # Not found — treat as clean
                return {
                    "malicious": 0, "suspicious": 0, "harmless": 0,
                    "undetected": 0, "total": 0, "threat_label": "Not in VT database",
                }
            elif resp.status_code == 429:
                print(f"{Colors.YELLOW}[VT] Rate limited, waiting…{Colors.RESET}")
                time.sleep(60)
                return None
            else:
                print(f"{Colors.RED}[VT] HTTP {resp.status_code} for {target}{Colors.RESET}")
                return None

        except Exception as e:
            print(f"{Colors.RED}[VT ERROR] Scan failed for {target}: {e}{Colors.RESET}")
            return None

    def _store_result(self, target: str, target_type: str, result: dict):
        """Store scan result in cache and DB."""
        now = datetime.now(timezone.utc).isoformat()

        row = {
            "target": target,
            "target_type": target_type,
            "malicious": result.get("malicious", 0),
            "suspicious": result.get("suspicious", 0),
            "harmless": result.get("harmless", 0),
            "undetected": result.get("undetected", 0),
            "total": result.get("total", 0),
            "threat_label": result.get("threat_label", ""),
            "scan_date": now,
        }

        # Cache
        with self._lock:
            self._cache[target] = row
            self._cache_timestamps[target] = time.monotonic()

        # DB
        self._db.execute(
            "INSERT OR REPLACE INTO vt_scans "
            "(target, target_type, malicious, suspicious, harmless, undetected, "
            "total, threat_label, scan_date, raw_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (target, target_type, row["malicious"], row["suspicious"],
             row["harmless"], row["undetected"], row["total"],
             row["threat_label"], now, json.dumps(result)),
        )

        # Log result
        mal = result.get("malicious", 0)
        sus = result.get("suspicious", 0)
        if mal > 0:
            color = Colors.RED
            label = "MALICIOUS"
        elif sus > 0:
            color = Colors.YELLOW
            label = "SUSPICIOUS"
        else:
            color = Colors.GREEN
            label = "CLEAN"

        print(
            f"{color}[VT:{label}]{Colors.RESET} {target} — "
            f"Malicious: {mal}, Suspicious: {sus}, "
            f"Total engines: {result.get('total', 0)}"
        )

        # Auto-add to threat intel if malicious
        if mal >= 3:
            if target_type == "ip":
                from_db = self._db.fetchone(
                    "SELECT ip FROM malicious_ips WHERE ip=?", (target,)
                )
                if not from_db:
                    self._db.execute(
                        "INSERT OR REPLACE INTO malicious_ips VALUES (?,?,?,?,?)",
                        (target, "virustotal", now, "vt_malicious", min(mal, 10)),
                    )
                    print(
                        f"{Colors.RED}[VT] Auto-blocked IP: {target} "
                        f"({mal} engines flagged){Colors.RESET}"
                    )
            elif target_type == "domain":
                self._db.execute(
                    "INSERT OR REPLACE INTO malicious_domains VALUES (?,?,?,?)",
                    (target, "virustotal", now, "vt_malicious"),
                )
                print(
                    f"{Colors.RED}[VT] Auto-blocked domain: {target} "
                    f"({mal} engines flagged){Colors.RESET}"
                )

    def stop(self):
        self._running = False

# ════════════════════════════════════════════════════════════════
# Main Firewall Class
# ════════════════════════════════════════════════════════════════
class PulseWallAdvanced:
    def __init__(self, config_path: str = "pulsewall_config.json"):
        self._config_path = Path(config_path)
        self.config = self._load_config()
        self.platform = platform.system()

        # Database
        self.db = Database("pulsewall.db")

        # Core state
        self.allowed_processes: Set[str] = set()
        self.blocked_processes: Set[str] = set()
        self._system_rules: List[str] = []   # tracks OS-level firewall rules we create
        self._allowlist_lock = threading.Lock()
        self.event_queue: queue.Queue = queue.Queue(maxsize=10_000)
        self.event_history: deque = deque(maxlen=50_000)

        # Subsystems
        self.threat_intel = ThreatIntelligence(self.db)
        self.anomaly_detector = AnomalyDetector()
        self.geoip = GeoIPResolver()
        self.dns_filter = DNSFilter()
        self.rate_limiter = RateLimiter(
            window_seconds=60,
            max_requests=self.config.get("rate_limit", {}).get("max_per_minute", 500),
            burst=self.config.get("rate_limit", {}).get("burst", 80),
        )
        self.conn_table = ConnectionStateTable(timeout=300)
        self.dpi = DeepPacketInspector()
        self.bandwidth = BandwidthMonitor()
        self.reputation = ReputationEngine(self.db)
        self.rule_engine = RuleEngine(self.db)
        self.correlation = EventCorrelationEngine()
        self.integrity = ProcessIntegrityChecker(self.db)
        self.alerts = AlertManager(self.db, self.config)
        self.profiler = SessionProfiler()
        self.pcap = PcapExporter()
        self.plugins = PluginManager()
        self.log_rotator = LogRotator(
            self.config["logging"]["log_file"],
            self.config["logging"]["max_size_mb"],
        )
        self.scheduler = Scheduler()

        # Process cache
        self._port_cache: Dict[int, Tuple[str, int, float]] = {}
        self._cache_ttl = 15

        # Stats
        self.stats = {
            "started_at": datetime.now(timezone.utc).isoformat(),
            "packets_inspected": 0,
            "processes_allowed": defaultdict(int),
            "processes_blocked": defaultdict(int),
            "threats_detected": 0,
            "anomalies_detected": 0,
            "rate_limited": 0,
            "bandwidth_limited": 0,
            "rule_hits": 0,
            "integrity_failures": 0,
            "correlation_alerts": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "countries": defaultdict(int),
            "protocols": defaultdict(int),
            "dpi_protocols": defaultdict(int),
        }

        self.local_ips = self._get_local_ips()
        self._load_allowlist()

        # VirusTotal Scanner
                
        vt_key = self.config.get("virustotal", {}).get("api_key", "")
        print(f"[DEBUG] VT key present: {bool(vt_key)}, requests available: {REQUESTS_AVAILABLE}")
        self.vt_scanner = VirusTotalScanner(vt_key, self.db)
        print(f"[DEBUG] VT scanner enabled: {self.vt_scanner._enabled}")

        # API auth token
        self._api_token = self.config.get("api", {}).get("token") or secrets.token_urlsafe(32)
        self.config.setdefault("api", {})["token"] = self._api_token
        self._save_config()

        self._api_rate_limiter = RateLimiter(window_seconds=60, max_requests=120, burst=30)

        # Scheduler tasks
        self.scheduler.add("conn_sweep", 30, self.conn_table.sweep)
        self.scheduler.add("rate_limiter_cleanup", 120, self.rate_limiter.cleanup)
        self.scheduler.add("bw_cleanup", 120, self.bandwidth.cleanup)
        self.scheduler.add("reputation_decay", 300, self.reputation.decay_all)
        self.scheduler.add("log_rotation", 60, self._maybe_rotate_logs)
        self.scheduler.add("ml_retrain", 600, self._retrain_ml)
        self.scheduler.add("correlation_check", 10, self._run_correlation)
        self.scheduler.add("pcap_flush", 300, lambda: self.pcap.flush("periodic"))

        self._print_banner()


    # ── Config ──────────────────────────────────────────────────
    def _load_config(self) -> dict:
        default = {
            "logging": {"enabled": True, "log_file": "pulsewall.log", "max_size_mb": 100},
            "threat_detection": {"enabled": True, "auto_block_threshold": 75},
            "ml_anomaly_detection": {"enabled": ML_AVAILABLE, "auto_block": False},
            "geoip_blocking": {"enabled": False, "blocked_countries": []},
            "dns_filtering": {"enabled": True},
            "rate_limit": {"enabled": True, "max_per_minute": 500, "burst": 80},
            "bandwidth": {"enabled": True},
            "reputation": {"enabled": True, "block_threshold": 20.0},
            "integrity_check": {"enabled": True},
            "dpi": {"enabled": True},
            "correlation": {"enabled": True},
            "alerts": {"enabled": True, "webhook_url": None},
            "api": {"host": "127.0.0.1", "port": 8080, "token": None, "require_auth": True},
            "websocket": {"host": "127.0.0.1", "port": 8765},
            "virustotal": {
                "enabled": True,
                "api_key": "",
                "auto_block_threshold": 3,
                "scan_all_connections": True,
            },
        }
        if self._config_path.exists():
            try:
                with open(self._config_path, "r") as f:
                    loaded = json.load(f)
                self._deep_merge(default, loaded)
            except Exception:
                pass
        self._config_path.write_text(json.dumps(default, indent=2))
        return default

    def _save_config(self):
        self._config_path.write_text(json.dumps(self.config, indent=2))

    @staticmethod
    def _deep_merge(base: dict, override: dict):
        for k, v in override.items():
            if k in base and isinstance(base[k], dict) and isinstance(v, dict):
                PulseWallAdvanced._deep_merge(base[k], v)
            else:
                base[k] = v

    # ── Allowlist ───────────────────────────────────────────────
    def _load_allowlist(self):
        path = Path("allowlist.txt")
        if not path.exists():
            path.write_text("\n".join(self._default_allowlist()))
        with open(path, "r") as f:
            allowed = {
                line.strip().lower()
                for line in f
                if line.strip() and not line.startswith("#")
            }
        with self._allowlist_lock:
            self.allowed_processes = allowed

    def _save_allowlist(self):
        with self._allowlist_lock:
            entries = sorted(self.allowed_processes)
        Path("allowlist.txt").write_text(
            "# PulseWall Allowlist\n" + "\n".join(entries)
        )

    def add_allowlist_entry(self, name: str) -> bool:
        n = name.strip().lower()
        if not n:
            return False
        with self._allowlist_lock:
            if n in self.allowed_processes:
                return False
            self.allowed_processes.add(n)
        self._save_allowlist()
        return True

    def remove_allowlist_entry(self, name: str) -> bool:
        n = name.strip().lower()
        with self._allowlist_lock:
            if n not in self.allowed_processes:
                return False
            self.allowed_processes.remove(n)
        self._save_allowlist()
        return True

    def get_allowlist(self) -> List[str]:
        with self._allowlist_lock:
            return sorted(self.allowed_processes)

    def _default_allowlist(self) -> List[str]:
        common = [
            "# Default Allowlist",
            "chrome.exe", "firefox.exe", "msedge.exe", "safari",
            "chrome", "firefox", "python.exe", "python3", "python","brave.exe","brave",
        ]
        if self.platform == "Windows":
            common += ["explorer.exe", "svchost.exe", "System"]
        elif self.platform == "Linux":
            common += ["systemd", "NetworkManager"]
        elif self.platform == "Darwin":
            common += ["Safari", "Finder"]
        return common

    # ── Helpers ─────────────────────────────────────────────────
    @staticmethod
    def is_admin() -> bool:
        try:
            if platform.system() == "Windows":
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            return os.geteuid() == 0
        except Exception:
            return False

    def _get_local_ips(self) -> Set[str]:
        ips = set()
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET:
                    ips.add(a.address)
        return ips

    def _get_process_from_port(self, port: int) -> Optional[Tuple[str, int, str]]:
        now = time.time()
        cached = self._port_cache.get(port)
        if cached and now - cached[2] < self._cache_ttl:
            self.stats["cache_hits"] += 1
            return (cached[0], cached[1], "")
        self.stats["cache_misses"] += 1
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.laddr and conn.laddr.port == port and conn.pid:
                    try:
                        proc = psutil.Process(conn.pid)
                        name = proc.name()
                        exe = ""
                        try:
                            exe = proc.exe()
                        except Exception:
                            pass
                        self._port_cache[port] = (name, conn.pid, now)
                        return (name, conn.pid, exe)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
        except Exception:
            pass
        return None

        # Replace _block_process_firewall entirely:
    def _block_process_firewall(self, process_name: str, exe_path: str):
        """
        Track blocked processes in memory only.
        Does NOT create persistent OS firewall rules automatically.
        Use apply_system_block() explicitly if you really want OS-level blocking.
        """
        if process_name.lower() in self.blocked_processes:
            return
        self.blocked_processes.add(process_name.lower())
        print(
            f"{Colors.YELLOW}[BLOCKED] {process_name} — "
            f"tracked in-memory (no OS firewall rule created){Colors.RESET}"
        )

    def apply_system_block(self, process_name: str, exe_path: str):
        """
        Explicitly create an OS-level firewall rule.
        Only call this from the API when the user deliberately requests it.
        Stores the rule name so it can be removed later.
        """
        if not exe_path or not Path(exe_path).exists():
            return False

        rule_name = f"PulseWall_Block_{process_name}_{int(time.time())}"
        try:
            if self.platform == "Windows":
                result = subprocess.run(
                    [
                        "powershell", "-Command",
                        f'New-NetFirewallRule -DisplayName "{rule_name}" '
                        f'-Direction Outbound -Program "{exe_path}" '
                        f"-Action Block -Profile Any -Enabled True",
                    ],
                    capture_output=True, timeout=10,
                )
                if result.returncode == 0:
                    # Track it so we can clean up later
                    self._system_rules.append(rule_name)
                    print(f"{Colors.RED}[OS FIREWALL] Created rule: {rule_name}{Colors.RESET}")
                    return True
            elif self.platform == "Linux":
                subprocess.run(
                    ["iptables", "-A", "OUTPUT", "-m", "owner",
                     "--cmd-owner", process_name, "-j", "DROP"],
                    capture_output=True,
                )
                self._system_rules.append(process_name)
                return True
        except Exception as e:
            print(f"{Colors.RED}[ERROR] System block failed: {e}{Colors.RESET}")
        return False

    def remove_all_system_blocks(self):
        """Remove all OS-level firewall rules created by PulseWall."""
        if self.platform == "Windows":
            try:
                subprocess.run(
                    [
                        "powershell", "-Command",
                        'Get-NetFirewallRule | Where-Object '
                        '{ $_.DisplayName -like "PulseWall_Block_*" } | '
                        'Remove-NetFirewallRule',
                    ],
                    capture_output=True, timeout=30,
                )
                print(f"{Colors.GREEN}[✓] All PulseWall firewall rules removed{Colors.RESET}")
            except Exception as e:
                print(f"{Colors.RED}[ERROR] Cleanup failed: {e}{Colors.RESET}")
        elif self.platform == "Linux":
            for rule in self._system_rules:
                subprocess.run(
                    ["iptables", "-D", "OUTPUT", "-m", "owner",
                     "--cmd-owner", rule, "-j", "DROP"],
                    capture_output=True,
                )
        self._system_rules.clear()

    # ── Scheduled helpers ───────────────────────────────────────
    def _maybe_rotate_logs(self):
        if self.log_rotator.should_rotate():
            self.log_rotator.rotate()

    def _retrain_ml(self):
        if self.anomaly_detector.enabled and self.anomaly_detector.sample_count >= 200:
            self.anomaly_detector.train()

    def _run_correlation(self):
        findings = self.correlation.detect()
        for f in findings:
            self.stats["correlation_alerts"] += 1
            self.alerts.fire(
                severity=Severity.HIGH if f["severity"] == "HIGH" else Severity.CRITICAL,
                title=f"Correlation: {f['type']}",
                message=json.dumps(f, default=str),
                source="correlation_engine",
                tags=[f["type"].lower()],
            )

    # ── Core packet pipeline ───────────────────────────────────
    def _process_packet(self, packet):
        self.stats["packets_inspected"] += 1
        self.plugins.emit("on_packet", packet)

        try:
            if not packet.haslayer(IP):
                return
            if packet[IP].src not in self.local_ips:
                return

            protocol = Protocol.UNKNOWN
            local_port = 0
            tcp_flags = 0
            if packet.haslayer(TCP):
                local_port = packet[TCP].sport
                protocol = Protocol.TCP
                tcp_flags = int(packet[TCP].flags)
            elif packet.haslayer(UDP):
                local_port = packet[UDP].sport
                protocol = Protocol.UDP
            elif packet.haslayer(ICMP):
                protocol = Protocol.ICMP
            else:
                return

            dst_ip = packet[IP].dst
            dst_port = 0
            if packet.haslayer(TCP):
                dst_port = packet[TCP].dport
            elif packet.haslayer(UDP):
                dst_port = packet[UDP].dport

            pkt_len = len(packet)
            self.stats["protocols"][protocol.value] += 1

            # Process identification
            proc_info = self._get_process_from_port(local_port) if local_port else None
            process_name = proc_info[0] if proc_info else "unknown"
            pid = proc_info[1] if proc_info else 0
            exe_path = proc_info[2] if proc_info else ""

            # ── Rate limiting ──
            if self.config["rate_limit"]["enabled"]:
                rl_key = f"{process_name}:{dst_ip}"
                if not self.rate_limiter.allow(rl_key):
                    self.stats["rate_limited"] += 1
                    self._emit_mini_block(
                        process_name, pid, protocol.value,
                        packet[IP].src, local_port, dst_ip, dst_port,
                        Action.BLOCKED_RATE,
                    )
                    return

            # GeoIP
            country = self.geoip.get_country(dst_ip) if not _is_private(dst_ip) else "LOCAL"
            self.stats["countries"][country] += 1

            # Deep packet inspection
            dpi_result = {}
            if self.config["dpi"]["enabled"]:
                dpi_result = self.dpi.inspect(packet)
                if dpi_result["app_proto"] != "UNKNOWN":
                    self.stats["dpi_protocols"][dpi_result["app_proto"]] += 1

            # DNS filtering
            if self.config["dns_filtering"]["enabled"] and dpi_result.get("dns_query"):
                if self.dns_filter.is_blocked(dpi_result["dns_query"]):
                    self._emit_mini_block(
                        process_name, pid, "DNS",
                        packet[IP].src, local_port, dst_ip, dst_port,
                        Action.BLOCKED_RULE,
                    )
                    return

            # Connection state tracking
            conn_entry = self.conn_table.update(
                packet[IP].src, local_port, dst_ip, dst_port,
                protocol.value, tcp_flags, pkt_len, process_name, pid,
            )

            # Bandwidth tracking
            self.bandwidth.record(process_name, dst_ip, pkt_len)

            # Build event
            event = NetworkEvent(
                timestamp=datetime.now(timezone.utc),
                action=Action.PENDING.value,
                process_name=process_name,
                pid=pid,
                protocol=protocol.value,
                src_ip=packet[IP].src,
                src_port=local_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                bytes_sent=pkt_len,
                country=country,
                conn_state=conn_entry.state.name,
                ja3_hash=dpi_result.get("ja3", ""),
                dns_query=dpi_result.get("dns_query", ""),
                session_id=conn_entry.session_id,
            )

            # ── Threat analysis pipeline ──
            indicators = []
            threat_score = 0.0

            # 1. Threat Intel
            is_mal, ti_ind = self.threat_intel.is_suspicious_ip(dst_ip)
            if is_mal:
                indicators.extend(ti_ind)
                threat_score += 40

            if self.threat_intel.is_suspicious_port(dst_port):
                indicators.append(f"Suspicious port {dst_port}")
                threat_score += 15

            # 2. GeoIP blocking
            if self.config["geoip_blocking"]["enabled"]:
                blocked_countries = self.config["geoip_blocking"]["blocked_countries"]
                if country in blocked_countries:
                    indicators.append(f"Blocked country {country}")
                    threat_score += 30

            # 3. DPI suspicious patterns
            for pat in dpi_result.get("suspicious_patterns", []):
                indicators.append(f"DPI: {pat}")
                threat_score += 15

            # High entropy payload
            if dpi_result.get("payload_entropy", 0) > 7.5 and pkt_len > 500:
                indicators.append("High payload entropy")
                threat_score += 10

            # 4. ML anomaly detection
            if (
                self.config["ml_anomaly_detection"]["enabled"]
                and self.anomaly_detector.is_trained
            ):
                is_anomaly, ml_conf = self.anomaly_detector.predict(event)
                if is_anomaly:
                    indicators.append(f"ML anomaly ({ml_conf:.0f}%)")
                    threat_score += ml_conf * 0.3
                    self.stats["anomalies_detected"] += 1

            # 5. Reputation
            if self.config["reputation"]["enabled"] and not _is_private(dst_ip):
                rep = self.reputation.get_score(dst_ip)
                event.reputation_score = rep
                if self.reputation.is_blocked(dst_ip):
                    indicators.append(f"Low reputation ({rep:.0f})")
                    threat_score += 25

            # 6. Process integrity
            if self.config["integrity_check"]["enabled"] and exe_path:
                trusted, reason = self.integrity.check(exe_path)
                if not trusted:
                    indicators.append(f"Integrity fail: {reason}")
                    threat_score += 35
                    self.stats["integrity_failures"] += 1

            # 7. Bandwidth limit
            if self.config["bandwidth"]["enabled"]:
                exceeded, bw_reason = self.bandwidth.exceeds_limit(process_name, dst_ip)
                if exceeded:
                    indicators.append(bw_reason)
                    threat_score += 20
                    self.stats["bandwidth_limited"] += 1

            # 8. Suspicious process names
            sus_procs = ["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe",
                         "mshta.exe", "certutil.exe", "bitsadmin.exe", "regsvr32.exe"]
            if any(s in process_name.lower() for s in sus_procs):
                indicators.append("Suspicious process")
                threat_score += 15

            # 9. VirusTotal scanning (NOW after indicators/threat_score exist)
            vt_config = self.config.get("virustotal", {})
            if vt_config.get("enabled", False) and self.vt_scanner._enabled:
                # Submit scans (non-blocking, goes to background queue)
                if not _is_private(dst_ip):
                    self.vt_scanner.submit_scan(dst_ip, "ip")

                dns_query = dpi_result.get("dns_query", "")
                if dns_query:
                    self.vt_scanner.submit_scan(dns_query, "domain")

                tls_sni = dpi_result.get("tls_sni", "")
                if tls_sni:
                    self.vt_scanner.submit_scan(tls_sni, "domain")

                # Check cached VT results for threat scoring
                vt_score = self.vt_scanner.get_threat_score(dst_ip)
                if vt_score > 0:
                    threat_score += vt_score * 0.5
                    indicators.append(f"VT score: {vt_score:.0f}%")

                if dns_query:
                    dns_vt_score = self.vt_scanner.get_threat_score(dns_query)
                    if dns_vt_score > 0:
                        threat_score += dns_vt_score * 0.5
                        indicators.append(f"VT domain: {dns_vt_score:.0f}%")

                vt_threshold = vt_config.get("auto_block_threshold", 3)
                is_vt_mal, vt_result = self.vt_scanner.is_malicious(dst_ip, vt_threshold)
                if is_vt_mal:
                    threat_score += 40
                    indicators.append(
                        f"VT: {vt_result.get('malicious', 0)} engines flagged"
                    )

            # ── Finalize threat score ──
            threat_score = min(threat_score, 100.0)
            event.threat_score = threat_score
            event.threat_indicators = indicators

            auto_block_threshold = self.config["threat_detection"]["auto_block_threshold"]
            is_threat = threat_score >= auto_block_threshold

            # ── Rule engine ──
            matched_rule = self.rule_engine.evaluate(event)
            if matched_rule:
                event.rule_id = matched_rule.rule_id
                self.stats["rule_hits"] += 1
                if matched_rule.action == "block":
                    event.action = Action.BLOCKED_RULE.value
                    self._finalise_event(event, Colors.RED, packet, process_name, pid, exe_path, block=True)
                    return
                elif matched_rule.action == "allow":
                    event.action = Action.ALLOWED.value
                    self._finalise_event(event, Colors.GREEN, packet, process_name, pid, exe_path, block=False)
                    return

            # ── Decision ──
            with self._allowlist_lock:
                is_allowed = process_name.lower() in self.allowed_processes

            if is_allowed and not is_threat:
                event.action = Action.ALLOWED.value
                self.stats["processes_allowed"][process_name] += 1
                self._finalise_event(event, Colors.GREEN, packet, process_name, pid, exe_path, block=False)

                if self.anomaly_detector.enabled:
                    self.anomaly_detector.add_sample(event)

                if not _is_private(dst_ip):
                    self.reputation.update(dst_ip, 0.1)

            elif is_threat:
                event.action = Action.BLOCKED_THREAT.value
                self.stats["processes_blocked"][process_name] += 1
                self.stats["threats_detected"] += 1
                self._finalise_event(event, Colors.RED, packet, process_name, pid, exe_path, block=True)

                if not _is_private(dst_ip):
                    self.reputation.update(dst_ip, -5.0)

                self.alerts.fire(
                    severity=Severity.HIGH if threat_score < 90 else Severity.CRITICAL,
                    title=f"Threat blocked: {process_name} → {dst_ip}:{dst_port}",
                    message=f"Score: {threat_score:.0f} | {', '.join(indicators[:3])}",
                    event_id=event.event_id,
                    source="threat_pipeline",
                    tags=["threat"],
                )

                self.pcap.capture(packet, "threat")
            else:
                event.action = Action.BLOCKED.value
                self.stats["processes_blocked"][process_name] += 1
                self._finalise_event(event, Colors.YELLOW, packet, process_name, pid, exe_path, block=True)

        except Exception as e:
            print(f"{Colors.RED}[ERROR] Packet pipeline: {e}{Colors.RESET}")

    def _finalise_event(
        
        self, event: NetworkEvent, color: str, packet,
        process_name: str, pid: int, exe_path: str, block: bool,
    ):
        self._print_event(event, color)
        self.event_history.append(event)
        self.profiler.record(event)
        self.correlation.ingest(event)
        self._log_event(event)
        self._persist_event(event)
        self._emit_event(event)
        self.plugins.emit("on_event", event)

        if block:
            self.plugins.emit("on_block", event)
            if exe_path:
                self._block_process_firewall(process_name, exe_path)
        else:
            self.plugins.emit("on_allow", event)

    def _emit_mini_block(self, proc, pid, proto, src, sport, dst, dport, action):
        """Emit a lightweight block event without full analysis."""
        event = NetworkEvent(
            timestamp=datetime.now(timezone.utc),
            action=action.value,
            process_name=proc, pid=pid, protocol=proto,
            src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport,
        )
        self.stats["processes_blocked"][proc] += 1
        self.event_history.append(event)
        self._emit_event(event)

    def _print_event(self, event: NetworkEvent, color: str):
        ts = event.timestamp.strftime("%H:%M:%S")
        threat = ""
        if event.threat_score > 0:
            tc = Colors.RED if event.threat_score >= 50 else Colors.YELLOW
            threat = f" | {tc}Threat:{event.threat_score:.0f}%{Colors.RESET}"
            if event.threat_indicators:
                threat += f" ({', '.join(event.threat_indicators[:2])})"
        geo = f" 🌍{event.country}" if event.country not in ("Unknown", "LOCAL") else ""
        state = f" [{event.conn_state}]" if event.conn_state else ""
        print(
            f"{color}[{event.action}]{Colors.RESET} {ts} | "
            f"{Colors.CYAN}{event.process_name}{Colors.RESET}:{event.pid} | "
            f"{event.protocol}{state} | {event.dst_ip}:{event.dst_port}{geo}{threat}"
        )

    def _log_event(self, event: NetworkEvent):
        if not self.config["logging"]["enabled"]:
            return
        try:
            with open(self.config["logging"]["log_file"], "a") as f:
                f.write(json.dumps(event.to_dict()) + "\n")
        except Exception:
            pass

    def _persist_event(self, event: NetworkEvent):
        try:
            self.db.execute(
                "INSERT OR IGNORE INTO events "
                "(event_id,timestamp,action,process,pid,protocol,src_ip,src_port,"
                "dst_ip,dst_port,bytes_sent,country,threat_score,indicators,raw_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    event.event_id,
                    event.timestamp.isoformat(),
                    event.action,
                    event.process_name,
                    event.pid,
                    event.protocol,
                    event.src_ip,
                    event.src_port,
                    event.dst_ip,
                    event.dst_port,
                    event.bytes_sent,
                    event.country,
                    event.threat_score,
                    json.dumps(event.threat_indicators),
                    json.dumps(event.to_dict()),
                ),
            )
        except Exception:
            pass

    def _emit_event(self, event: NetworkEvent):
        try:
            self.event_queue.put_nowait(event.to_dict())
        except queue.Full:
            pass

    # ── Statistics & export ─────────────────────────────────────
    def get_stats(self) -> dict:
        base = {
            "version": VERSION,
            "platform": self.platform,
            "started_at": self.stats["started_at"],
            "uptime_s": (
                datetime.now(timezone.utc)
                - datetime.fromisoformat(self.stats["started_at"])
            ).total_seconds(),
            "packets_inspected": self.stats["packets_inspected"],
            "threats_detected": self.stats["threats_detected"],
            "anomalies_detected": self.stats["anomalies_detected"],
            "rate_limited": self.stats["rate_limited"],
            "bandwidth_limited": self.stats["bandwidth_limited"],
            "rule_hits": self.stats["rule_hits"],
            "integrity_failures": self.stats["integrity_failures"],
            "correlation_alerts": self.stats["correlation_alerts"],
            "active_connections": self.conn_table.count(),
            "ml_samples": self.anomaly_detector.sample_count if self.anomaly_detector.enabled else 0,
            "ml_trained": self.anomaly_detector.is_trained if self.anomaly_detector.enabled else False,
            "cache_hit_rate": round(
                self.stats["cache_hits"]
                / max(self.stats["cache_hits"] + self.stats["cache_misses"], 1)
                * 100, 1,
            ),
            "top_countries": dict(
                sorted(self.stats["countries"].items(), key=lambda x: x[1], reverse=True)[:10]
            ),
            "top_allowed": dict(
                sorted(self.stats["processes_allowed"].items(), key=lambda x: x[1], reverse=True)[:10]
            ),
            "top_blocked": dict(
                sorted(self.stats["processes_blocked"].items(), key=lambda x: x[1], reverse=True)[:10]
            ),
            "protocols": dict(self.stats["protocols"]),
            "dpi_protocols": dict(self.stats["dpi_protocols"]),
        }
        # Add VT stats
        if hasattr(self, "vt_scanner"):
            base["virustotal"] = self.vt_scanner.get_stats()
        return base

    def export_rules(self, filepath: str = "pulsewall_rules.json"):
        data = {
            "version": VERSION,
            "exported": datetime.now(timezone.utc).isoformat(),
            "platform": self.platform,
            "allowlist": self.get_allowlist(),
            "blocked_ips": list(self.threat_intel.known_malicious_ips),
            "blocked_domains": list(self.dns_filter.blocked_domains),
            "rules": self.rule_engine.get_rules(),
            "config": self.config,
        }
        Path(filepath).write_text(json.dumps(data, indent=2))

    def import_rules(self, filepath: str):
        try:
            data = json.loads(Path(filepath).read_text())
            for p in data.get("allowlist", []):
                self.add_allowlist_entry(p)
            for ip in data.get("blocked_ips", []):
                self.threat_intel.add_malicious_ip(ip, source="import")
            for d in data.get("blocked_domains", []):
                self.dns_filter.add(d)
            for r in data.get("rules", []):
                self.rule_engine.save_rule(FirewallRule(**r))
        except Exception as e:
            print(f"{Colors.RED}[IMPORT ERROR] {e}{Colors.RESET}")

    def query_events(
        self,
        limit: int = 100,
        offset: int = 0,
        action: Optional[str] = None,
        process: Optional[str] = None,
        dst_ip: Optional[str] = None,
        min_threat: Optional[float] = None,
        since: Optional[str] = None,
    ) -> list:
        clauses = []
        params: list = []
        if action:
            clauses.append("action=?")
            params.append(action)
        if process:
            clauses.append("process LIKE ?")
            params.append(f"%{process}%")
        if dst_ip:
            clauses.append("dst_ip=?")
            params.append(dst_ip)
        if min_threat is not None:
            clauses.append("threat_score>=?")
            params.append(min_threat)
        if since:
            clauses.append("timestamp>=?")
            params.append(since)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params += [limit, offset]
        rows = self.db.fetchall(
            f"SELECT raw_json FROM events{where} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            tuple(params),
        )
        return [json.loads(r["raw_json"]) for r in rows]

    # ── Banner ──────────────────────────────────────────────────
    def _print_banner(self):
        def _status(ok): return f"{Colors.GREEN}✓{Colors.RESET}" if ok else f"{Colors.RED}✗{Colors.RESET}"
        print(f"""
{Colors.CYAN}{Colors.BOLD}
╔══════════════════════════════════════════════════════════════════════╗
║                    PULSEWALL ADVANCED v{VERSION}                        ║
║         Cross-Platform AI-Powered Personal Firewall                  ║
╚══════════════════════════════════════════════════════════════════════╝{Colors.RESET}
  Platform .............. {Colors.CYAN}{self.platform}{Colors.RESET}
  ML Ensemble ........... {_status(self.anomaly_detector.enabled)}
  GeoIP ................. {_status(self.geoip.enabled)}
  Threat Intel .......... {_status(True)} ({len(self.threat_intel.known_malicious_ips)} IPs)
  DNS Filtering ......... {_status(True)} ({len(self.dns_filter.blocked_domains)} domains)
  Deep Packet Inspection  {_status(self.config['dpi']['enabled'])}
  Rate Limiting ......... {_status(self.config['rate_limit']['enabled'])}
  Bandwidth Monitor ..... {_status(self.config['bandwidth']['enabled'])}
  Reputation Engine ..... {_status(self.config['reputation']['enabled'])}
  Integrity Checker ..... {_status(self.config['integrity_check']['enabled'])}
  Event Correlation ..... {_status(self.config['correlation']['enabled'])}
  Rule Engine ........... {_status(True)} ({len(self.rule_engine.get_rules())} rules)
  Allowed Processes ..... {len(self.allowed_processes)}
  API Token ............. {self._api_token[:8]}…
{Colors.GREEN}  [✓] PulseWall Advanced is protecting your system{Colors.RESET}
{Colors.CYAN}{'═' * 70}{Colors.RESET}
""")

    # ── Print statistics ────────────────────────────────────────
    def print_statistics(self):
        s = self.get_stats()
        print(f"\n{Colors.CYAN}{'═'*70}{Colors.RESET}")
        print(f"{Colors.BOLD}{Colors.MAGENTA}  PulseWall Advanced Session Statistics{Colors.RESET}")
        print(f"{Colors.CYAN}{'═'*70}{Colors.RESET}")
        for k, v in s.items():
            if not isinstance(v, dict):
                print(f"  {k:30s}: {v}")
        print(f"{Colors.CYAN}{'═'*70}{Colors.RESET}\n")

    # ── Start ───────────────────────────────────────────────────
    def start_sniffing(self):
        if not SCAPY_AVAILABLE:
            print(f"{Colors.RED}[FATAL] Scapy required.{Colors.RESET}")
            sys.exit(1)
        if not self.is_admin():
            print(f"{Colors.RED}[FATAL] Root / admin required.{Colors.RESET}")
            sys.exit(1)
        self.scheduler.start()
        self.plugins.emit("on_startup")
        print(f"{Colors.BLUE}[*] Sniffing… Press Ctrl+C to stop{Colors.RESET}\n")
        try:
            sniff(filter="ip", prn=self._process_packet, store=False)
        except KeyboardInterrupt:
            self._shutdown()
        except Exception as e:
            print(f"{Colors.RED}[FATAL] {e}{Colors.RESET}")
            self._shutdown()

    def _shutdown(self):
        print(f"\n{Colors.YELLOW}[*] Shutting down…{Colors.RESET}")
        self.remove_all_system_blocks()  # <-- CLEAN UP OS RULES
        self.scheduler.stop()
        self.pcap.flush("shutdown")
        self.plugins.emit("on_shutdown")
        self.print_statistics()
        print(f"{Colors.GREEN}[✓] PulseWall stopped{Colors.RESET}")


# ════════════════════════════════════════════════════════════════
# HTTP REST API  (expanded, auth, rate-limited)
# ════════════════════════════════════════════════════════════════
def run_http_server(firewall: PulseWallAdvanced):
    host = firewall.config["api"]["host"]
    port = firewall.config["api"]["port"]
    require_auth = firewall.config["api"].get("require_auth", True)
    token = firewall._api_token
    rl = firewall._api_rate_limiter

    class Handler(BaseHTTPRequestHandler):

        def _check_auth(self) -> bool:
            if not require_auth:
                return True
            auth = self.headers.get("Authorization", "")
            if auth == f"Bearer {token}":
                return True
            self._json(401, {"error": "Unauthorized"})
            return False

        def _check_rate(self) -> bool:
            client = self.client_address[0]
            if not rl.allow(client):
                self._json(429, {"error": "Rate limit exceeded"})
                return False
            return True

        def _json(self, status: int, payload: Any):
            body = json.dumps(payload, default=str).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type,Authorization")
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> Optional[dict]:
            length = int(self.headers.get("Content-Length", 0))
            if length == 0:
                return {}
            try:
                return json.loads(self.rfile.read(length))
            except Exception:
                return None

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type,Authorization")
            self.end_headers()

        # ── Routing ─────────────────────────────────────────────
        def do_GET(self):
            if not self._check_rate():
                return
            p = urlparse(self.path)
            path = p.path.rstrip("/")
            qs = parse_qs(p.query)

            # Public endpoints
            if path == "/health":
                self._json(200, {"status": "ok", "version": VERSION})
                return

            if not self._check_auth():
                return

            routes = {
                "/api/stats": self._get_stats,
                "/api/allowlist": self._get_allowlist,
                "/api/blocklist/ips": self._get_blocked_ips,
                "/api/blocklist/domains": self._get_blocked_domains,
                "/api/connections": self._get_connections,
                "/api/events": lambda: self._get_events(qs),
                "/api/rules": self._get_rules,
                "/api/alerts": lambda: self._get_alerts(qs),
                "/api/reputation": lambda: self._get_reputation(qs),
                "/api/bandwidth": self._get_bandwidth,
                "/api/profiles": self._get_profiles,
                "/api/captures": self._get_captures,
                "/api/config": self._get_config,
                "/api/plugins": self._get_plugins,
                "/api/virustotal/stats": self._get_vt_stats,
                "/api/virustotal/scans": lambda: self._get_vt_scans(qs),
               
            }
            

            # Dynamic routes
            if path.startswith("/api/profiles/"):
                name = unquote(path.split("/api/profiles/", 1)[1])
                prof = firewall.profiler.get_profile(name)
                self._json(200 if prof else 404, prof or {"error": "Not found"})
                return
            if path.startswith("/api/connections/"):
                name = unquote(path.split("/api/connections/", 1)[1])
                conns = firewall.conn_table.get_by_process(name)
                self._json(200, {"process": name, "connections": conns})
                return

            handler = routes.get(path)
            if handler:
                handler()
            else:
                self._json(404, {"error": "Not found"})

        def do_POST(self):
            if not self._check_rate() or not self._check_auth():
                return
            path = urlparse(self.path).path.rstrip("/")
            body = self._body()
            if body is None:
                self._json(400, {"error": "Invalid JSON"})
                return

            if path == "/api/allowlist":
                self._post_allowlist(body)
            elif path == "/api/blocklist/ips":
                self._post_blocked_ip(body)
            elif path == "/api/blocklist/domains":
                self._post_blocked_domain(body)
            elif path == "/api/rules":
                self._post_rule(body)
            elif path == "/api/alerts/acknowledge":
                self._post_acknowledge(body)
            elif path == "/api/bandwidth/limits":
                self._post_bw_limit(body)
            elif path == "/api/export":
                self._post_export(body)
            elif path == "/api/import":
                self._post_import(body)
            elif path == "/api/config":
                self._post_config(body)
            elif path == "/api/ml/retrain":
                firewall._retrain_ml()
                self._json(200, {"status": "retrain_requested"})
            elif path == "/api/pcap/flush":
                firewall.pcap.flush("manual")
                self._json(200, {"status": "flushed"})
            elif path == "/api/virustotal/scan":
                self._post_vt_scan(body)
            else:
                self._json(404, {"error": "Not found"})

        def do_DELETE(self):
            if not self._check_rate() or not self._check_auth():
                return
            path = urlparse(self.path).path.rstrip("/")

            if path.startswith("/api/allowlist/"):
                name = unquote(path.split("/api/allowlist/", 1)[1])
                removed = firewall.remove_allowlist_entry(name)
                self._json(200, {"removed": removed, "allowlist": firewall.get_allowlist()})
            elif path.startswith("/api/blocklist/ips/"):
                ip = unquote(path.split("/api/blocklist/ips/", 1)[1])
                firewall.threat_intel.remove_malicious_ip(ip)
                self._json(200, {"removed": ip})
            elif path.startswith("/api/blocklist/domains/"):
                domain = unquote(path.split("/api/blocklist/domains/", 1)[1])
                firewall.dns_filter.remove(domain)
                self._json(200, {"removed": domain})
            elif path.startswith("/api/rules/"):
                rid = unquote(path.split("/api/rules/", 1)[1])
                ok = firewall.rule_engine.delete_rule(rid)
                self._json(200, {"deleted": ok})
            else:
                self._json(404, {"error": "Not found"})

        # ── GET handlers ────────────────────────────────────────
        def _get_stats(self):
            self._json(200, firewall.get_stats())

        def _get_allowlist(self):
            self._json(200, {"allowlist": firewall.get_allowlist()})

        def _get_blocked_ips(self):
            self._json(200, {"ips": firewall.threat_intel.get_all_ips()})

        def _get_blocked_domains(self):
            self._json(200, {"domains": firewall.threat_intel.get_all_domains()})

        def _get_connections(self):
            self._json(200, {
                "count": firewall.conn_table.count(),
                "connections": firewall.conn_table.get_all(),
            })

        def _get_events(self, qs):
            self._json(200, {
                "events": firewall.query_events(
                    limit=int(qs.get("limit", [100])[0]),
                    offset=int(qs.get("offset", [0])[0]),
                    action=qs.get("action", [None])[0],
                    process=qs.get("process", [None])[0],
                    dst_ip=qs.get("dst_ip", [None])[0],
                    min_threat=float(qs["min_threat"][0]) if "min_threat" in qs else None,
                    since=qs.get("since", [None])[0],
                )
            })

        def _get_rules(self):
            self._json(200, {"rules": firewall.rule_engine.get_rules()})

        def _get_alerts(self, qs):
            limit = int(qs.get("limit", [100])[0])
            sev = int(qs["severity"][0]) if "severity" in qs else None
            self._json(200, {"alerts": firewall.alerts.get_alerts(limit, sev)})

        def _get_reputation(self, qs):
            limit = int(qs.get("limit", [50])[0])
            self._json(200, {"reputation": firewall.reputation.get_all(limit)})

        def _get_bandwidth(self):
            self._json(200, firewall.bandwidth.get_top())

        def _get_profiles(self):
            self._json(200, {"profiles": firewall.profiler.get_all_profiles()})

        def _get_captures(self):
            self._json(200, {"captures": firewall.pcap.list_captures()})

        def _get_config(self):
            safe = copy.deepcopy(firewall.config)
            safe.get("api", {}).pop("token", None)
            self._json(200, {"config": safe})

        def _get_plugins(self):
            self._json(200, {"plugins": firewall.plugins.list_plugins()})

        # ── POST handlers ───────────────────────────────────────
        def _post_allowlist(self, body):
            updated = []
            for p in ([body["process"]] if "process" in body else body.get("processes", [])):
                if isinstance(p, str) and firewall.add_allowlist_entry(p):
                    updated.append(p.strip().lower())
            self._json(200, {"updated": updated, "allowlist": firewall.get_allowlist()})

        def _post_blocked_ip(self, body):
            ip = body.get("ip", "")
            ok = firewall.threat_intel.add_malicious_ip(
                ip, body.get("source", "api"),
                body.get("category", "manual"),
                body.get("severity", 5),
            )
            self._json(200 if ok else 400, {"added": ok, "ip": ip})

        def _post_blocked_domain(self, body):
            domain = body.get("domain", "")
            firewall.threat_intel.add_malicious_domain(domain, "api")
            firewall.dns_filter.add(domain)
            self._json(200, {"added": domain})

        def _post_rule(self, body):
            try:
                rule = FirewallRule(
                    rule_id=body.get("rule_id", uuid.uuid4().hex[:12]),
                    name=body.get("name", "Unnamed"),
                    enabled=body.get("enabled", True),
                    priority=body.get("priority", 100),
                    direction=body.get("direction", "outbound"),
                    action=body.get("action", "block"),
                    protocols=body.get("protocols", []),
                    src_ips=body.get("src_ips", []),
                    dst_ips=body.get("dst_ips", []),
                    src_ports=body.get("src_ports", []),
                    dst_ports=body.get("dst_ports", []),
                    processes=body.get("processes", []),
                    countries=body.get("countries", []),
                    min_threat_score=body.get("min_threat_score"),
                    max_bandwidth_mbps=body.get("max_bandwidth_mbps"),
                    schedule_start=body.get("schedule_start"),
                    schedule_end=body.get("schedule_end"),
                    schedule_days=body.get("schedule_days", []),
                    description=body.get("description", ""),
                    tags=body.get("tags", []),
                )
                firewall.rule_engine.save_rule(rule)
                self._json(201, {"rule_id": rule.rule_id})
            except Exception as e:
                self._json(400, {"error": str(e)})

        def _post_acknowledge(self, body):
            aid = body.get("alert_id", "")
            ok = firewall.alerts.acknowledge(aid)
            self._json(200 if ok else 404, {"acknowledged": ok})

        def _post_bw_limit(self, body):
            if "process" in body:
                firewall.bandwidth.set_process_limit(body["process"], body.get("bytes_per_min", 0))
            if "ip" in body:
                firewall.bandwidth.set_ip_limit(body["ip"], body.get("bytes_per_min", 0))
            self._json(200, {"status": "ok"})

        def _post_export(self, body):
            path = body.get("path", "pulsewall_rules.json")
            firewall.export_rules(path)
            self._json(200, {"exported": path})

        def _post_import(self, body):
            path = body.get("path", "")
            if not path:
                self._json(400, {"error": "Missing path"})
                return
            firewall.import_rules(path)
            self._json(200, {"imported": path})

        def _post_config(self, body):
            PulseWallAdvanced._deep_merge(firewall.config, body)
            firewall._save_config()
            self._json(200, {"status": "updated"})

        def log_message(self, fmt, *args):
            return  # Suppress default logging
        
        # ── VirusTotal handlers ─────────────────────────────
        def _get_vt_stats(self):
            self._json(200, firewall.vt_scanner.get_stats())

        def _get_vt_scans(self, qs):
            limit = int(qs.get("limit", [50])[0])
            scans = firewall.vt_scanner.get_recent_scans(limit)
            self._json(200, {"scans": scans})

        def _post_vt_scan(self, body):
            target = body.get("target", "")
            target_type = body.get("type", "auto")
            if not target:
                self._json(400, {"error": "Missing target"})
                return
            firewall.vt_scanner.submit_scan(target, target_type)
            # Return cached result if available
            result = firewall.vt_scanner.get_result(target)
            self._json(200, {
                "queued": True,
                "cached_result": result,
            })

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"{Colors.GREEN}[✓] HTTP API at http://{host}:{port}  (auth: {'on' if require_auth else 'off'}){Colors.RESET}")
    server.serve_forever()


# ════════════════════════════════════════════════════════════════
# WebSocket real-time stream
# ════════════════════════════════════════════════════════════════
async def _ws_handler(websocket, firewall: PulseWallAdvanced):
    # Send initial snapshot
    snapshot = {
        "type": "snapshot",
        "stats": firewall.get_stats(),
        "allowlist": firewall.get_allowlist(),
    }
    await websocket.send(json.dumps(snapshot, default=str))

    while True:
        try:
            event = await asyncio.to_thread(firewall.event_queue.get, timeout=1)
            await websocket.send(json.dumps(event, default=str))
        except queue.Empty:
            continue
        except Exception:
            break


async def run_websocket_server(firewall: PulseWallAdvanced):
    if not WS_AVAILABLE:
        print(f"{Colors.YELLOW}[!] WebSocket disabled (pip install websockets){Colors.RESET}")
        # Keep main thread alive without websockets
        try:
            while True:
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            return
        return

    host = firewall.config["websocket"]["host"]
    port = firewall.config["websocket"]["port"]

    async def handler(ws):
        await _ws_handler(ws, firewall)

    try:
        async with websockets.serve(handler, host, port):
            print(f"{Colors.GREEN}[✓] WebSocket at ws://{host}:{port}{Colors.RESET}")
            await asyncio.Future()
    except asyncio.CancelledError:
        pass


# ════════════════════════════════════════════════════════════════
# Entry point
# ════════════════════════════════════════════════════════════════
def main():
    print(f"{Colors.BOLD}Starting PulseWall Advanced v{VERSION}…{Colors.RESET}\n")

    firewall = PulseWallAdvanced()

    # Start the scheduler regardless of sniffing
    firewall.scheduler.start()

    # Sniffing thread (will gracefully skip if not admin)
    threading.Thread(target=firewall.start_sniffing, daemon=True).start()

    # HTTP API thread
    threading.Thread(target=run_http_server, args=(firewall,), daemon=True).start()

    # WebSocket (main thread async loop)
    try:
        asyncio.run(run_websocket_server(firewall))
    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(f"{Colors.RED}[ERROR] {e}{Colors.RESET}")
    finally:
        try:
            firewall._shutdown()
        except Exception:
            pass
        print(f"{Colors.GREEN}[✓] PulseWall stopped{Colors.RESET}")


if __name__ == "__main__":
    main()