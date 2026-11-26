"""
CyberShield - Network Behavior Analysis & Threat Detection System
Backend Module: Network Traffic Monitor
"""
import time
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from scapy.all import AsyncSniffer, IP, TCP, UDP
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ThreatLevel(Enum):
    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class NetworkEvent:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    threat_level: ThreatLevel
    event_type: str
    description: str
    packet_count: int = 1


@dataclass
class ConnectionProfile:
    ip: str
    packets: deque = field(default_factory=lambda: deque(maxlen=2048))
    port_access: set = field(default_factory=set)
    connection_count: int = 0
    connections: set = field(default_factory=set)
    bytes_sent: int = 0
    last_seen: float = 0
    flagged: bool = False


class NetworkMonitor:
    def __init__(self, threshold_config=None):
        self.thresholds = threshold_config or {
            'port_scan': {'ports_per_second': 10, 'time_window': 5},
            'brute_force': {'conn_per_second': 5, 'time_window': 10},
            'ddos_syn': {'syn_per_second': 50, 'time_window': 2},
            'ddos_flood': {'pps_threshold': 1000, 'time_window': 5},
        }
        self.profiles: dict[str, ConnectionProfile] = {}
        self.events: list[NetworkEvent] = []
        self.lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._running = False
        self._sniffer = None
        self.callbacks: list[callable] = []
        self._last_event_at: dict[tuple, float] = {}
        self.interfaces = None  # Will auto-detect

    def register_callback(self, callback: callable):
        """Register a callback to receive new events."""
        self.callbacks.append(callback)

    def _fire_event(self, event: NetworkEvent):
        key = (event.event_type, event.src_ip, event.dst_ip, event.dst_port)
        with self.lock:
            last = self._last_event_at.get(key, 0)
            if event.timestamp - last < 10:
                return
            self._last_event_at[key] = event.timestamp
            self.events.append(event)
        logger.warning(f"[THREAT] {event.event_type}: {event.src_ip} -> {event.dst_ip}:{event.dst_port} ({event.threat_level.value})")
        for cb in self.callbacks:
            try:
                cb(event)
            except Exception as e:
                logger.error(f"Callback error: {e}")

    def _update_profile(self, pkt):
        if not (pkt.haslayer(IP)):
            return
        ip_layer = pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst

        ts = time.time()
        profile = self.profiles.setdefault(src_ip, ConnectionProfile(ip=src_ip))
        profile.last_seen = ts
        profile.bytes_sent += len(pkt)

        proto = ip_layer.proto  # 6=TCP, 17=UDP

        if proto == 6 and pkt.haslayer(TCP):
            tcp = pkt[TCP]
            flow = (dst_ip, tcp.sport, tcp.dport, "TCP")
            if flow not in profile.connections:
                profile.connections.add(flow)
                profile.connection_count += 1
            profile.port_access.add(tcp.dport)
            profile.packets.append((ts, src_ip, dst_ip, int(tcp.dport), "TCP", int(tcp.flags)))
            self._check_port_scan(profile, src_ip, dst_ip, tcp.dport, ts)
            self._check_brute_force(profile, src_ip, dst_ip, tcp.dport, ts)
            if int(tcp.flags) & 0x02 and not int(tcp.flags) & 0x10:
                self._check_syn_flood(profile, src_ip, dst_ip, ts)
        elif proto == 17 and pkt.haslayer(UDP):
            udp = pkt[UDP]
            flow = (dst_ip, udp.sport, udp.dport, "UDP")
            if flow not in profile.connections:
                profile.connections.add(flow)
                profile.connection_count += 1
            profile.port_access.add(udp.dport)
            profile.packets.append((ts, src_ip, dst_ip, int(udp.dport), "UDP", 0))
            self._check_udp_flood(profile, src_ip, dst_ip, udp.dport, ts)

    def _check_port_scan(self, profile, src_ip, dst_ip, dst_port, ts):
        t = self.thresholds['port_scan']
        recent_ports = [p for p in profile.packets if ts - p[0] <= t['time_window'] and p[4] == "TCP"]
        if len({p[3] for p in recent_ports} | {dst_port}) > t['ports_per_second']:
            if not profile.flagged:
                profile.flagged = True
                event = NetworkEvent(
                    timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                    src_port=0, dst_port=dst_port, protocol="TCP",
                    threat_level=ThreatLevel.HIGH,
                    event_type="PORT_SCAN",
                    description=f"Port scan detected from {src_ip} — {len(profile.port_access)} ports touched"
                )
                self._fire_event(event)

    def _check_brute_force(self, profile, src_ip, dst_ip, dst_port, ts):
        t = self.thresholds['brute_force']
        recent_conns = [p for p in profile.packets if ts - p[0] <= t['time_window'] and p[3] == dst_port and p[4] == "TCP" and p[5] & 0x02 and not p[5] & 0x10]
        if len(recent_conns) > t['conn_per_second'] * t['time_window']:
            if dst_port in (22, 23, 3389, 21, 445):
                service = {22: "SSH", 23: "Telnet", 3389: "RDP", 21: "FTP", 445: "SMB"}.get(dst_port, f"port-{dst_port}")
                event = NetworkEvent(
                    timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                    src_port=0, dst_port=dst_port, protocol="TCP",
                    threat_level=ThreatLevel.CRITICAL,
                    event_type="BRUTE_FORCE",
                    description=f"Possible {service} brute force from {src_ip}"
                )
                self._fire_event(event)

    def _check_syn_flood(self, profile, src_ip, dst_ip, ts):
        t = self.thresholds['ddos_syn']
        recent_packets = [p for p in profile.packets if ts - p[0] <= t['time_window'] and p[4] == "TCP" and p[5] & 0x02 and not p[5] & 0x10]
        if len(recent_packets) > t['syn_per_second'] * t['time_window']:
            event = NetworkEvent(
                timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                src_port=0, dst_port=0, protocol="TCP",
                threat_level=ThreatLevel.CRITICAL,
                event_type="SYN_FLOOD",
                description=f"SYN flood suspected from {src_ip} — {len(recent_packets)} SYN packets in window"
            )
            self._fire_event(event)

    def _check_udp_flood(self, profile, src_ip, dst_ip, dst_port, ts):
        t = self.thresholds['ddos_flood']
        recent = [p for p in profile.packets if ts - p[0] <= t['time_window'] and p[4] == "UDP"]
        if len(recent) > t['pps_threshold']:
            event = NetworkEvent(
                timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                src_port=0, dst_port=dst_port, protocol="UDP",
                threat_level=ThreatLevel.HIGH,
                event_type="UDP_FLOOD",
                description=f"UDP flood suspected from {src_ip} to port {dst_port}"
            )
            self._fire_event(event)

    def _packet_handler(self, pkt):
        try:
            self._update_profile(pkt)
        except Exception as e:
            logger.debug(f"Packet processing error: {e}")

    def start(self, interface: str | None = None, duration: float | None = None):
        """Start packet capture. Use an elevated process on Windows."""
        with self._state_lock:
            if self._running:
                return
            self.interfaces = interface
            self._running = True
            self._sniffer = AsyncSniffer(
                prn=self._packet_handler,
                filter="",
                interface=self.interfaces,
                store=False,
            )
            try:
                self._sniffer.start()
            except Exception:
                self._running = False
                self._sniffer = None
                raise
        logger.info("Network monitor started")

    def stop(self):
        with self._state_lock:
            self._running = False
            sniffer = self._sniffer
            self._sniffer = None
        if sniffer is not None and getattr(sniffer, "running", False):
            try:
                sniffer.stop(join=False)
            except Exception as error:
                logger.debug("Packet capture stop error: %s", error)
        logger.info("Network monitor stopped")

    def get_events(self, limit: int = 100) -> list[NetworkEvent]:
        with self.lock:
            return list(self.events[-limit:])

    def get_stats(self) -> dict:
        total_connections = sum(p.connection_count for p in self.profiles.values())
        flagged_ips = [p.ip for p in self.profiles.values() if p.flagged]
        return {
            "total_events": len(self.events),
            "active_ips": len(self.profiles),
            "flagged_ips": flagged_ips,
            "total_connections": total_connections,
            "thresholds": self.thresholds,
        }
