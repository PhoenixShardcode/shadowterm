import errno
import pytest

from shadowterm.corelib import load_core


def test_core_version_and_system_metrics():
    core = load_core()
    if core is None:
        pytest.skip("C core not built (run `make`)")
    assert core.version
    assert core.uptime_seconds() > 0

    cpu = core.cpu_times()
    assert cpu.total > 0

    mem = core.mem_info()
    assert mem.total_kb > 0
    assert 0 <= mem.available_kb <= mem.total_kb

    disk = core.disk_info("/")
    assert disk.total_bytes > 0

    try:
        temp = core.cpu_temp_celsius()
        assert -50.0 <= temp <= 150.0
    except OSError as exc:
        # Devices without exposed thermal zones (e.g., containers/VMs) return ENOENT/ENODEV.
        assert exc.errno in (errno.ENOENT, errno.ENODEV, errno.EACCES)


def test_core_network_helpers():
    core = load_core()
    if core is None:
        pytest.skip("C core not built (run `make`)")

    ifaces = core.net_interfaces()
    assert isinstance(ifaces, list)
    assert len(ifaces) >= 1
    assert any(iface.name == "lo" for iface in ifaces)

    conns = core.net_conn_summary()
    assert conns.tcp_established >= 0
    assert conns.tcp_listen >= 0
    assert conns.udp_total >= 0

def test_core_file_meta(tmp_path):
    core = load_core()
    if core is None:
        pytest.skip("C core not built (run `make`)")

    sample = tmp_path / "artifact.txt"
    sample.write_bytes(b"shadowterm-meta-check")
    meta = core.file_meta(sample)
    assert meta.size_bytes == 21
    assert meta.is_regular is True
    assert meta.is_symlink is False
