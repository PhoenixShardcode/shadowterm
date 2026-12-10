"""NetWatch: Authorised Linux network interface and socket monitoring module."""
from __future__ import annotations

import logging
import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path

from shadowterm.corelib import (
    CoreLibrary,
    NetConnSummarySample,
    NetIfaceSample,
    load_core,
)

log = logging.getLogger("shadowterm.modules.netwatch")


@dataclass(frozen=True)
class InterfaceMetrics:
    name: str
    operstate: str
    ipv4: str | None
    mtu: int
    is_loopback: bool
    rx_bytes: int
    rx_packets: int
    rx_errs: int
    tx_bytes: int
    tx_packets: int
    tx_errs: int
    rx_rate_bps: float | None
    tx_rate_bps: float | None


@dataclass(frozen=True)
class NetworkSnapshot:
    enabled: bool
    selected: InterfaceMetrics | None
    interfaces: list[InterfaceMetrics]
    connections: NetConnSummarySample | None
    listening_endpoints: list[str]
    source: str
    notice: str | None = None


def format_bytes(num_bytes: int | None) -> str:
    """Format byte counts into concise human-readable units."""
    if num_bytes is None or num_bytes < 0:
        return "unavailable"
    units = ("B", "KB", "MB", "GB", "TB")
    value = float(num_bytes)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{int(num_bytes)} B"


def format_rate(bps: float | None) -> str:
    """Format bytes-per-second throughput rate."""
    if bps is None or bps < 0:
        return "--"
    return f"{format_bytes(int(round(bps)))}/s"


def compute_throughput_bps(
    prev_bytes: int | None,
    curr_bytes: int,
    elapsed_seconds: float,
) -> float | None:
    """Compute non-negative bytes/sec rate across two counter readings."""
    if prev_bytes is None or elapsed_seconds <= 0:
        return None
    delta = curr_bytes - prev_bytes
    if delta < 0:
        return 0.0
    return round(delta / elapsed_seconds, 1)


def select_primary_interface(
    interfaces: list[InterfaceMetrics],
    preferred: str | None = None,
) -> InterfaceMetrics | None:
    """Choose the requested interface or auto-select the best active non-loopback interface."""
    if not interfaces:
        return None
    if preferred:
        for iface in interfaces:
            if iface.name == preferred:
                return iface
        return None

    def _score(iface: InterfaceMetrics) -> tuple[int, int, int, int]:
        non_lo = 1 if not iface.is_loopback else 0
        is_up = 1 if iface.operstate.lower() == "up" else 0
        has_ip = 1 if iface.ipv4 else 0
        traffic = iface.rx_bytes + iface.tx_bytes
        return (non_lo, is_up, has_ip, traffic)

    return max(interfaces, key=_score)


def _py_read_interfaces(
    proc_net_dev: Path = Path("/proc/net/dev"),
    sys_class_net: Path = Path("/sys/class/net"),
) -> list[NetIfaceSample]:
    """Pure Python fallback for /proc/net/dev + /sys/class/net."""
    try:
        lines = proc_net_dev.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []

    results: list[NetIfaceSample] = []
    for line in lines[2:]:
        if ":" not in line:
            continue
        raw_name, rest = line.split(":", 1)
        name = raw_name.strip()
        if not name:
            continue
        cols = rest.split()
        if len(cols) < 11:
            continue
        try:
            rx_bytes = int(cols[0])
            rx_packets = int(cols[1])
            rx_errs = int(cols[2])
            tx_bytes = int(cols[8])
            tx_packets = int(cols[9])
            tx_errs = int(cols[10])
        except ValueError:
            continue

        operstate = "unknown"
        mtu = 0
        iface_dir = sys_class_net / name
        try:
            state_txt = (iface_dir / "operstate").read_text(encoding="utf-8").strip()
            if state_txt:
                operstate = state_txt
        except OSError:
            pass
        try:
            mtu = int((iface_dir / "mtu").read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pass

        is_lo = name == "lo"
        ipv4 = "127.0.0.1" if is_lo else None
        results.append(
            NetIfaceSample(
                name=name,
                operstate=operstate,
                ipv4=ipv4,
                mtu=mtu,
                is_loopback=is_lo,
                rx_bytes=rx_bytes,
                rx_packets=rx_packets,
                rx_errs=rx_errs,
                tx_bytes=tx_bytes,
                tx_packets=tx_packets,
                tx_errs=tx_errs,
            )
        )
    return results


def _decode_proc_ipv4_endpoint(hex_addr_port: str) -> str | None:
    if ":" not in hex_addr_port:
        return None
    ip_hex, port_hex = hex_addr_port.split(":", 1)
    if len(ip_hex) != 8:
        return None
    try:
        packed = struct.pack("<I", int(ip_hex, 16))
        ip_str = socket.inet_ntoa(packed)
        port = int(port_hex, 16)
        return f"{ip_str}:{port}"
    except (ValueError, OSError):
        return None


def _py_read_conn_summary_and_listeners(
    proc_net_dir: Path = Path("/proc/net"),
    listener_limit: int = 6,
) -> tuple[NetConnSummarySample | None, list[str]]:
    """Read socket state counts and local TCP listening endpoints without root."""
    tcp_est = 0
    tcp_listen = 0
    tcp_tw = 0
    tcp_other = 0
    udp_total = 0
    listeners: list[str] = []
    any_readable = False

    for fname in ("tcp", "tcp6"):
        fpath = proc_net_dir / fname
        try:
            lines = fpath.read_text(encoding="utf-8").splitlines()
            any_readable = True
        except OSError:
            continue
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            state_hex = parts[3]
            if state_hex == "01":
                tcp_est += 1
            elif state_hex == "0A":
                tcp_listen += 1
                if fname == "tcp" and len(listeners) < listener_limit:
                    ep = _decode_proc_ipv4_endpoint(parts[1])
                    if ep and ep not in listeners:
                        listeners.append(ep)
            elif state_hex == "06":
                tcp_tw += 1
            else:
                tcp_other += 1

    for fname in ("udp", "udp6"):
        fpath = proc_net_dir / fname
        try:
            lines = fpath.read_text(encoding="utf-8").splitlines()
            any_readable = True
        except OSError:
            continue
        for line in lines[1:]:
            if len(line.split()) >= 4:
                udp_total += 1

    if not any_readable:
        return None, []

    return (
        NetConnSummarySample(
            tcp_established=tcp_est,
            tcp_listen=tcp_listen,
            tcp_time_wait=tcp_tw,
            tcp_other=tcp_other,
            udp_total=udp_total,
        ),
        listeners,
    )


class NetWatchMonitor:
    """Stateful network monitor honoring opt-in/allowlist configuration."""

    def __init__(
        self,
        core: CoreLibrary | None = None,
        enabled: bool = True,
        default_interface: str | None = None,
        allowed_interfaces: tuple[str, ...] = (),
    ) -> None:
        self._core = core if core is not None else load_core()
        self.enabled = enabled
        self.default_interface = default_interface
        self.allowed_interfaces = tuple(allowed_interfaces)
        self._prev_counters: dict[str, tuple[int, int]] = {}
        self._prev_timestamp: float | None = None

    def _raw_interfaces(self) -> list[NetIfaceSample]:
        if self._core is not None:
            try:
                return self._core.net_interfaces()
            except OSError as exc:
                log.debug("C core net_interfaces failed, falling back: %s", exc)
        return _py_read_interfaces()

    def _raw_connections(self) -> tuple[NetConnSummarySample | None, list[str]]:
        conn: NetConnSummarySample | None = None
        if self._core is not None:
            try:
                conn = self._core.net_conn_summary()
            except OSError as exc:
                log.debug("C core net_conn_summary failed, falling back: %s", exc)
        py_conn, listeners = _py_read_conn_summary_and_listeners()
        return (conn if conn is not None else py_conn), listeners

    def collect(
        self,
        interface: str | None = None,
        prime_delay: float = 0.0,
    ) -> NetworkSnapshot:
        """Collect network interface counters, rates, and socket summaries."""
        source = (
            f"C core {self._core.version}"
            if self._core is not None
            else "Python /proc/net fallback"
        )

        if not self.enabled:
            return NetworkSnapshot(
                enabled=False,
                selected=None,
                interfaces=[],
                connections=None,
                listening_endpoints=[],
                source=source,
                notice="NetWatch disabled in settings.toml ([netwatch].enabled = false)",
            )

        if self._prev_timestamp is None and prime_delay > 0:
            initial = self._raw_interfaces()
            self._prev_counters = {
                item.name: (item.rx_bytes, item.tx_bytes) for item in initial
            }
            self._prev_timestamp = time.monotonic()
            time.sleep(prime_delay)

        now = time.monotonic()
        elapsed = (now - self._prev_timestamp) if self._prev_timestamp is not None else 0.0
        raw_ifaces = self._raw_interfaces()

        if self.allowed_interfaces:
            allowed_set = set(self.allowed_interfaces)
            raw_ifaces = [item for item in raw_ifaces if item.name in allowed_set]

        metrics: list[InterfaceMetrics] = []
        next_counters: dict[str, tuple[int, int]] = {}
        for item in raw_ifaces:
            prev_rx, prev_tx = self._prev_counters.get(item.name, (None, None))
            rx_rate = compute_throughput_bps(prev_rx, item.rx_bytes, elapsed)
            tx_rate = compute_throughput_bps(prev_tx, item.tx_bytes, elapsed)
            next_counters[item.name] = (item.rx_bytes, item.tx_bytes)
            metrics.append(
                InterfaceMetrics(
                    name=item.name,
                    operstate=item.operstate,
                    ipv4=item.ipv4,
                    mtu=item.mtu,
                    is_loopback=item.is_loopback,
                    rx_bytes=item.rx_bytes,
                    rx_packets=item.rx_packets,
                    rx_errs=item.rx_errs,
                    tx_bytes=item.tx_bytes,
                    tx_packets=item.tx_packets,
                    tx_errs=item.tx_errs,
                    rx_rate_bps=rx_rate,
                    tx_rate_bps=tx_rate,
                )
            )

        self._prev_counters = next_counters
        self._prev_timestamp = now

        target_iface = interface if interface is not None else self.default_interface
        selected = select_primary_interface(metrics, preferred=target_iface)
        notice: str | None = None
        if target_iface and selected is None:
            notice = f"Interface '{target_iface}' not found or not permitted by allowlist"
        elif not metrics:
            notice = "No permitted network interfaces available"

        conn_summary, listeners = self._raw_connections()
        return NetworkSnapshot(
            enabled=True,
            selected=selected,
            interfaces=metrics,
            connections=conn_summary,
            listening_endpoints=listeners,
            source=source,
            notice=notice,
        )


def format_netwatch_summary_panel(snap: NetworkSnapshot) -> str:
    """Render compact 4-line telemetry for the middle NETWORK [5] card."""
    if not snap.enabled:
        return (
            "Interface: [dim]Disabled[/]\n"
            "RX:        [dim]--[/]\n"
            "TX:        [dim]--[/]\n"
            "Status:    [dim]Opt-out in settings[/]"
        )

    sel = snap.selected
    if sel is None:
        return (
            "Interface: [dim]Unavailable[/]\n"
            "RX:        [dim]0 B[/]\n"
            "TX:        [dim]0 B[/]\n"
            f"Status:    [dim]{snap.notice or 'No interface'}[/]"
        )

    ip_part = f" ({sel.ipv4})" if sel.ipv4 else ""
    state_upper = sel.operstate.upper()
    state_color = "#00ff88" if state_upper == "UP" else "#ffcc00"
    rx_rate = f" ({format_rate(sel.rx_rate_bps)})" if sel.rx_rate_bps is not None else ""
    tx_rate = f" ({format_rate(sel.tx_rate_bps)})" if sel.tx_rate_bps is not None else ""

    conn_part = ""
    if snap.connections is not None:
        conn_part = f"  |  TCP EST: {snap.connections.tcp_established}  LISTEN: {snap.connections.tcp_listen}"

    return (
        f"Interface: [bold]{sel.name}[/]{ip_part}\n"
        f"RX:        {format_bytes(sel.rx_bytes)}{rx_rate}\n"
        f"TX:        {format_bytes(sel.tx_bytes)}{tx_rate}\n"
        f"Status:    [bold {state_color}]{state_upper}[/]{conn_part}"
    )


def format_netwatch_detail_report(snap: NetworkSnapshot) -> str:
    """Render full NetWatch report for CLI output or the ACTIVE VIEW panel."""
    if not snap.enabled:
        return (
            f"Backend : {snap.source}\n"
            "Status  : Disabled ([netwatch].enabled = false)"
        )

    lines = [f"Backend : {snap.source}"]
    if snap.notice:
        lines.append(f"Notice  : {snap.notice}")

    if snap.selected is not None:
        sel = snap.selected
        lines.append(
            f"Active  : {sel.name} [{sel.operstate.upper()}]  |  "
            f"IPv4: {sel.ipv4 or 'unassigned'}  |  MTU: {sel.mtu or 'unknown'}"
        )
        lines.append(
            f"Traffic : RX {format_bytes(sel.rx_bytes)} ({sel.rx_packets} pkts, {format_rate(sel.rx_rate_bps)})  |  "
            f"TX {format_bytes(sel.tx_bytes)} ({sel.tx_packets} pkts, {format_rate(sel.tx_rate_bps)})"
        )

    if snap.connections is not None:
        c = snap.connections
        lines.append(
            f"Sockets : TCP Established={c.tcp_established}  Listen={c.tcp_listen}  "
            f"Time-Wait={c.tcp_time_wait}  Other={c.tcp_other}  |  UDP={c.udp_total}"
        )
    else:
        lines.append("Sockets : unavailable")

    if snap.listening_endpoints:
        lines.append(f"TCPv4 Listen : {', '.join(snap.listening_endpoints)}")

    lines.extend(
        [
            "",
            "AUTHORISED INTERFACES",
            f"{'IFACE':<10} {'STATE':<7} {'IPV4':<15} {'RX':>8} {'TX':>8} {'RX/s':>8} {'TX/s':>8}",
        ]
    )
    if not snap.interfaces:
        lines.append("  (no interfaces visible)")
    else:
        for iface in snap.interfaces:
            lines.append(
                f"{iface.name[:10]:<10} {iface.operstate[:7]:<7} {(iface.ipv4 or '-'):<15} "
                f"{format_bytes(iface.rx_bytes):>8} {format_bytes(iface.tx_bytes):>8} "
                f"{format_rate(iface.rx_rate_bps):>8} {format_rate(iface.tx_rate_bps):>8}"
            )
    return "\n".join(lines)
