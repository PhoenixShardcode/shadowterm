"""ctypes bridge to the C core (build/libshadowterm_core.so).

The C core is optional: if it is not built, load_core() returns None and
callers fall back to Python or show "unavailable".
"""
from __future__ import annotations

import ctypes
import logging
import os
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("shadowterm.corelib")
_LIB_NAME = "libshadowterm_core.so"
_MAX_INTERFACES = 32


class _CCpuTimes(ctypes.Structure):
    _fields_ = [
        ("user", ctypes.c_uint64),
        ("nice", ctypes.c_uint64),
        ("system", ctypes.c_uint64),
        ("idle", ctypes.c_uint64),
        ("iowait", ctypes.c_uint64),
        ("irq", ctypes.c_uint64),
        ("softirq", ctypes.c_uint64),
        ("steal", ctypes.c_uint64),
    ]


class _CMemInfo(ctypes.Structure):
    _fields_ = [
        ("total_kb", ctypes.c_uint64),
        ("available_kb", ctypes.c_uint64),
    ]


class _CDiskInfo(ctypes.Structure):
    _fields_ = [
        ("total_bytes", ctypes.c_uint64),
        ("free_bytes", ctypes.c_uint64),
        ("available_bytes", ctypes.c_uint64),
    ]


class _CNetIface(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * 32),
        ("operstate", ctypes.c_char * 16),
        ("ipv4", ctypes.c_char * 64),
        ("mtu", ctypes.c_uint32),
        ("is_loopback", ctypes.c_uint8),
        ("rx_bytes", ctypes.c_uint64),
        ("rx_packets", ctypes.c_uint64),
        ("rx_errs", ctypes.c_uint64),
        ("tx_bytes", ctypes.c_uint64),
        ("tx_packets", ctypes.c_uint64),
        ("tx_errs", ctypes.c_uint64),
    ]


class _CNetConnSummary(ctypes.Structure):
    _fields_ = [
        ("tcp_established", ctypes.c_uint32),
        ("tcp_listen", ctypes.c_uint32),
        ("tcp_time_wait", ctypes.c_uint32),
        ("tcp_other", ctypes.c_uint32),
        ("udp_total", ctypes.c_uint32),
    ]


class _CFileMeta(ctypes.Structure):
    _fields_ = [
        ("size_bytes", ctypes.c_uint64),
        ("inode", ctypes.c_uint64),
        ("mode", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("mtime_sec", ctypes.c_int64),
        ("is_regular", ctypes.c_uint8),
        ("is_symlink", ctypes.c_uint8),
    ]


@dataclass(frozen=True)
class CpuTimesSample:
    user: int
    nice: int
    system: int
    idle: int
    iowait: int
    irq: int
    softirq: int
    steal: int

    @property
    def idle_total(self) -> int:
        return self.idle + self.iowait

    @property
    def total(self) -> int:
        return (
            self.user
            + self.nice
            + self.system
            + self.idle
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal
        )


@dataclass(frozen=True)
class MemInfoSample:
    total_kb: int
    available_kb: int


@dataclass(frozen=True)
class DiskInfoSample:
    total_bytes: int
    free_bytes: int
    available_bytes: int


@dataclass(frozen=True)
class NetIfaceSample:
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


@dataclass(frozen=True)
class NetConnSummarySample:
    tcp_established: int
    tcp_listen: int
    tcp_time_wait: int
    tcp_other: int
    udp_total: int


@dataclass(frozen=True)
class FileMetaSample:
    size_bytes: int
    inode: int
    mode: int
    uid: int
    gid: int
    mtime_sec: int
    is_regular: bool
    is_symlink: bool


def _find_library() -> Path | None:
    candidates: list[Path] = []
    override = os.environ.get("SHADOWTERM_CORE_LIB")
    if override:
        candidates.append(Path(override).expanduser())
    candidates.append(Path(__file__).resolve().parent.parent / "build" / _LIB_NAME)
    for path in candidates:
        if path.is_file():
            return path
    return None


class CoreLibrary:
    def __init__(self, lib: ctypes.CDLL, path: Path) -> None:
        lib.st_core_version.restype = ctypes.c_char_p
        lib.st_core_version.argtypes = []

        lib.st_uptime_seconds.restype = ctypes.c_int
        lib.st_uptime_seconds.argtypes = [ctypes.POINTER(ctypes.c_double)]

        lib.st_cpu_times.restype = ctypes.c_int
        lib.st_cpu_times.argtypes = [ctypes.POINTER(_CCpuTimes)]

        lib.st_mem_info.restype = ctypes.c_int
        lib.st_mem_info.argtypes = [ctypes.POINTER(_CMemInfo)]

        lib.st_disk_info.restype = ctypes.c_int
        lib.st_disk_info.argtypes = [ctypes.c_char_p, ctypes.POINTER(_CDiskInfo)]

        lib.st_cpu_temp_celsius.restype = ctypes.c_int
        lib.st_cpu_temp_celsius.argtypes = [ctypes.POINTER(ctypes.c_double)]

        lib.st_net_interfaces.restype = ctypes.c_int
        lib.st_net_interfaces.argtypes = [
            ctypes.POINTER(_CNetIface),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]

        lib.st_net_conn_summary.restype = ctypes.c_int
        lib.st_net_conn_summary.argtypes = [ctypes.POINTER(_CNetConnSummary)]

        lib.st_file_meta.restype = ctypes.c_int
        lib.st_file_meta.argtypes = [ctypes.c_char_p, ctypes.POINTER(_CFileMeta)]

        lib.st_sha256_file.restype = ctypes.c_int
        lib.st_sha256_file.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_uint64),
        ]

        self._lib = lib
        self.path = path
        self.version = lib.st_core_version().decode("ascii", "replace")

    def uptime_seconds(self) -> float:
        """System uptime in seconds. Raises OSError if /proc/uptime is unreadable."""
        out = ctypes.c_double(0.0)
        rc = self._lib.st_uptime_seconds(ctypes.byref(out))
        if rc != 0:
            raise OSError(-rc, os.strerror(-rc))
        return out.value

    def cpu_times(self) -> CpuTimesSample:
        """Aggregate CPU jiffies from /proc/stat."""
        out = _CCpuTimes()
        rc = self._lib.st_cpu_times(ctypes.byref(out))
        if rc != 0:
            raise OSError(-rc, os.strerror(-rc))
        return CpuTimesSample(
            user=out.user,
            nice=out.nice,
            system=out.system,
            idle=out.idle,
            iowait=out.iowait,
            irq=out.irq,
            softirq=out.softirq,
            steal=out.steal,
        )

    def mem_info(self) -> MemInfoSample:
        """Memory totals in KiB from /proc/meminfo."""
        out = _CMemInfo()
        rc = self._lib.st_mem_info(ctypes.byref(out))
        if rc != 0:
            raise OSError(-rc, os.strerror(-rc))
        return MemInfoSample(total_kb=out.total_kb, available_kb=out.available_kb)

    def disk_info(self, path: str = "/") -> DiskInfoSample:
        """Filesystem capacity and free bytes via statvfs."""
        out = _CDiskInfo()
        rc = self._lib.st_disk_info(os.fsencode(path), ctypes.byref(out))
        if rc != 0:
            raise OSError(-rc, os.strerror(-rc))
        return DiskInfoSample(
            total_bytes=out.total_bytes,
            free_bytes=out.free_bytes,
            available_bytes=out.available_bytes,
        )

    def cpu_temp_celsius(self) -> float:
        """CPU/SoC thermal sensor reading in Celsius."""
        out = ctypes.c_double(0.0)
        rc = self._lib.st_cpu_temp_celsius(ctypes.byref(out))
        if rc != 0:
            raise OSError(-rc, os.strerror(-rc))
        return out.value

    def net_interfaces(self) -> list[NetIfaceSample]:
        """Network interfaces, states, IPv4 addresses, and RX/TX counters."""
        buf = (_CNetIface * _MAX_INTERFACES)()
        count = ctypes.c_size_t(0)
        rc = self._lib.st_net_interfaces(buf, _MAX_INTERFACES, ctypes.byref(count))
        if rc != 0:
            raise OSError(-rc, os.strerror(-rc))
        results: list[NetIfaceSample] = []
        for idx in range(count.value):
            item = buf[idx]
            raw_ip = item.ipv4.decode("ascii", "replace").strip()
            results.append(
                NetIfaceSample(
                    name=item.name.decode("ascii", "replace"),
                    operstate=item.operstate.decode("ascii", "replace"),
                    ipv4=raw_ip if raw_ip else None,
                    mtu=int(item.mtu),
                    is_loopback=bool(item.is_loopback),
                    rx_bytes=int(item.rx_bytes),
                    rx_packets=int(item.rx_packets),
                    rx_errs=int(item.rx_errs),
                    tx_bytes=int(item.tx_bytes),
                    tx_packets=int(item.tx_packets),
                    tx_errs=int(item.tx_errs),
                )
            )
        return results

    def net_conn_summary(self) -> NetConnSummarySample:
        """TCP and UDP socket state counts from /proc/net."""
        out = _CNetConnSummary()
        rc = self._lib.st_net_conn_summary(ctypes.byref(out))
        if rc != 0:
            raise OSError(-rc, os.strerror(-rc))
        return NetConnSummarySample(
            tcp_established=int(out.tcp_established),
            tcp_listen=int(out.tcp_listen),
            tcp_time_wait=int(out.tcp_time_wait),
            tcp_other=int(out.tcp_other),
            udp_total=int(out.udp_total),
        )

    def file_meta(self, path: str | Path) -> FileMetaSample:
        """POSIX lstat metadata for a target file."""
        out = _CFileMeta()
        rc = self._lib.st_file_meta(os.fsencode(os.fspath(path)), ctypes.byref(out))
        if rc != 0:
            raise OSError(-rc, os.strerror(-rc))
        return FileMetaSample(
            size_bytes=int(out.size_bytes),
            inode=int(out.inode),
            mode=int(out.mode),
            uid=int(out.uid),
            gid=int(out.gid),
            mtime_sec=int(out.mtime_sec),
            is_regular=bool(out.is_regular),
            is_symlink=bool(out.is_symlink),
        )

    def sha256_file(self, path: str | Path) -> tuple[str, int]:
        """Compute SHA-256 hex digest via Linux AF_ALG. Raises OSError if unsupported."""
        hex_buf = ctypes.create_string_buffer(65)
        bytes_read = ctypes.c_uint64(0)
        rc = self._lib.st_sha256_file(
            os.fsencode(os.fspath(path)),
            hex_buf,
            ctypes.byref(bytes_read),
        )
        if rc != 0:
            raise OSError(-rc, os.strerror(-rc))
        return hex_buf.value.decode("ascii"), int(bytes_read.value)


def load_core() -> CoreLibrary | None:
    path = _find_library()
    if path is None:
        log.info("C core not found; run `make` to build it")
        return None
    try:
        return CoreLibrary(ctypes.CDLL(str(path)), path)
    except (OSError, AttributeError) as exc:
        log.warning("C core at %s could not be loaded: %s", path, exc)
        return None
