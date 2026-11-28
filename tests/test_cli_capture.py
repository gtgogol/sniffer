"""Тесты цикла захвата CLI (RawCapture замокан)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sniffer import cli
from sniffer.capture import RawPacket
from sniffer.cli import Args, run_capture
from tests.packets import IPV4_WITH_OPTIONS, IPV6_HOP_BY_HOP, TCP_IPV4_SYN, UDP_IPV6_DNS


def _args(**kwargs: object) -> Args:
    defaults: dict[str, object] = {
        "interface": "lo",
        "write": None,
        "count": 2,
        "snaplen": 65535,
        "promisc": False,
        "hex": False,
        "quiet": False,
        "filter": None,
    }
    defaults.update(kwargs)
    return Args(**defaults)  # type: ignore[arg-type]


def _pkt(n: int, *, pkttype: int = 0, hatype: int = 772) -> RawPacket:
    data = bytes([n]) * 10
    return RawPacket(
        data=data,
        time_ns=1_700_000_000_000_000_000 + n,
        ifname="lo",
        pkttype=pkttype,
        hatype=hatype,
        orig_len=len(data),
    )


def test_run_capture_stops_at_count(capsys: pytest.CaptureFixture[str]) -> None:
    packets = [_pkt(1), _pkt(2), _pkt(3)]
    cap = MagicMock()
    cap.__enter__.return_value = cap
    cap.__exit__.return_value = None
    cap.read.side_effect = packets

    with (
        patch("sniffer.cli.RawCapture", return_value=cap),
        patch("sniffer.cli._install_signal_handlers"),
    ):
        rc = run_capture(_args(count=2, quiet=False))

    assert rc == 0
    assert cap.read.call_count == 2
    out = capsys.readouterr()
    assert "len=10" in out.out
    assert "captured=2" in out.err
    assert "passed=2" in out.err
    assert "skipped=0" in out.err


def test_run_capture_permission_error_message(
    capsys: pytest.CaptureFixture[str],
) -> None:
    cap = MagicMock()
    cap.__enter__.side_effect = PermissionError("denied")

    with (
        patch("sniffer.cli.RawCapture", return_value=cap),
        patch("sniffer.cli._install_signal_handlers"),
    ):
        rc = run_capture(_args())

    assert rc == 1
    err = capsys.readouterr().err
    assert "отказ в доступе" in err.lower()
    assert "sudo python3 -m sniffer" in err


def test_run_capture_quiet_no_packet_lines(
    capsys: pytest.CaptureFixture[str],
) -> None:
    cap = MagicMock()
    cap.__enter__.return_value = cap
    cap.__exit__.return_value = None
    cap.read.side_effect = [_pkt(1)]

    with (
        patch("sniffer.cli.RawCapture", return_value=cap),
        patch("sniffer.cli._install_signal_handlers"),
    ):
        rc = run_capture(_args(count=1, quiet=True))

    assert rc == 0
    out = capsys.readouterr()
    assert out.out == ""
    assert "captured=1" in out.err


def test_run_capture_writes_pcap(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out = tmp_path / "out.pcap"
    cap = MagicMock()
    cap.__enter__.return_value = cap
    cap.__exit__.return_value = None
    cap.read.side_effect = [_pkt(1), _pkt(2)]

    with (
        patch("sniffer.cli.RawCapture", return_value=cap),
        patch("sniffer.cli._install_signal_handlers"),
        patch("sniffer.cli.parse") as parse,
    ):
        rc = run_capture(_args(count=2, quiet=True, write=str(out)))

    assert rc == 0
    parse.assert_not_called()
    assert out.is_file()
    assert out.stat().st_size == 24 + 16 + 10 + 16 + 10
    assert "written=2" in capsys.readouterr().err


def test_traffic_stats_count_only_matching_ip_packets(
    capsys: pytest.CaptureFixture[str],
) -> None:
    frames = (
        TCP_IPV4_SYN, TCP_IPV4_SYN, TCP_IPV4_SYN, TCP_IPV4_SYN,
        UDP_IPV6_DNS, IPV4_WITH_OPTIONS, IPV6_HOP_BY_HOP,
    )
    cap = MagicMock()
    cap.__enter__.return_value = cap
    cap.read.side_effect = [
        RawPacket(frame, 0, "lo", 0, 772, 100) for frame in frames
    ]

    with (
        patch("sniffer.cli.RawCapture", return_value=cap),
        patch("sniffer.cli._install_signal_handlers"),
    ):
        rc = cli.main(["--stats", "-q", "-c", "3", "-f", "port 53"])

    assert rc == 0
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.splitlines() == [
        "sniffer: captured=7 passed=3 written=0 skipped=0",
        "sniffer: top_src=2001:db8::1 (2)",
        "sniffer: top_dst=2001:db8::2 (2)",
        "sniffer: top_proto=UDP (3)",
        "sniffer: src_ip=2001:db8::1 packets=2 bytes=200",
        "sniffer: src_ip=10.0.0.1 packets=1 bytes=100",
        "sniffer: dst_ip=2001:db8::2 packets=2 bytes=200",
        "sniffer: dst_ip=10.0.0.2 packets=1 bytes=100",
        "sniffer: protocol=UDP packets=3 bytes=300",
        "sniffer: src_port=UDP/53000 packets=1 bytes=100",
        "sniffer: src_port=UDP/12345 packets=1 bytes=100",
        "sniffer: src_port=UDP/40000 packets=1 bytes=100",
        "sniffer: dst_port=UDP/53 packets=3 bytes=300",
    ]


def test_loopback_outgoing_dropped(capsys: pytest.CaptureFixture[str]) -> None:
    from sniffer.capture import PACKET_OUTGOING

    cap = MagicMock()
    cap.__enter__.return_value = cap
    cap.__exit__.return_value = None
    # Сначала дубликат OUTGOING, затем реальный входящий кадр.
    cap.read.side_effect = [
        _pkt(1, pkttype=PACKET_OUTGOING, hatype=772),
        _pkt(2, pkttype=0, hatype=772),
    ]

    with (
        patch("sniffer.cli.RawCapture", return_value=cap),
        patch("sniffer.cli._install_signal_handlers"),
    ):
        rc = run_capture(_args(count=1, quiet=True))

    assert rc == 0
    err = capsys.readouterr().err
    assert "captured=1" in err
    assert "passed=1" in err


@pytest.mark.parametrize("frames", [[], [IPV6_HOP_BY_HOP[:54]]])
def test_stop_flag_exits_loop(
    capsys: pytest.CaptureFixture[str], frames: list[bytes],
) -> None:
    cap = MagicMock()
    cap.__enter__.return_value = cap
    cap.__exit__.return_value = None
    packets = iter([RawPacket(frame, 0, "lo", 0, 772, len(frame)) for frame in frames])

    def _read() -> RawPacket | None:
        pkt = next(packets, None)
        if pkt is None:
            cli._stop_requested = True
        return pkt

    cap.read.side_effect = _read

    with (
        patch("sniffer.cli.RawCapture", return_value=cap),
        patch("sniffer.cli._install_signal_handlers"),
    ):
        rc = run_capture(_args(count=None, quiet=True, stats=True))

    assert rc == 0
    out = capsys.readouterr()
    assert out.out == ""
    err = out.err
    assert f"captured={len(frames)}" in err
    assert ("top_src=2001:db8::1 (1)" if frames else "top_src=—") in err
    assert ("top_dst=2001:db8::2 (1)" if frames else "top_dst=—") in err
    assert "top_proto=—" in err
    assert "protocol=" not in err
    assert "_port=" not in err
