"""Traffic totals for packets that passed the capture filter."""

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass

from sniffer.parse import IPV6_EXTENSION_HEADERS, PROTO_TCP, PROTO_UDP, PacketInfo

_PROTOCOL_NAMES = {1: "ICMP", PROTO_TCP: "TCP", PROTO_UDP: "UDP", 58: "ICMPv6"}


@dataclass
class _Totals:
    packets: int = 0
    bytes: int = 0


class TrafficStats:
    def __init__(self) -> None:
        self._counts: dict[str, defaultdict[str, _Totals]] = {
            label: defaultdict(_Totals)
            for label in ("src_ip", "dst_ip", "protocol", "src_port", "dst_port")
        }

    def _count(self, label: str, value: str, orig_len: int) -> None:
        total = self._counts[label][value]
        total.packets += 1
        total.bytes += orig_len

    def add(self, info: PacketInfo, orig_len: int) -> None:
        ip = info.ipv4 or info.ipv6
        if ip is None:
            return
        self._count("src_ip", str(ip.src), orig_len)
        self._count("dst_ip", str(ip.dst), orig_len)

        if info.ipv4 is not None:
            protocol = info.ipv4.protocol
        else:
            assert info.ipv6 is not None
            protocol = info.ipv6.next_header
            if protocol in IPV6_EXTENSION_HEADERS:
                return
        name = _PROTOCOL_NAMES.get(protocol) or f"proto={protocol}"
        self._count("protocol", name, orig_len)

        transport = info.tcp or info.udp
        if transport is not None:
            self._count("src_port", f"{name}/{transport.src_port}", orig_len)
            self._count("dst_port", f"{name}/{transport.dst_port}", orig_len)

    def lines(self) -> Iterator[str]:
        for label, top_label in (
            ("src_ip", "top_src"), ("dst_ip", "top_dst"), ("protocol", "top_proto"),
        ):
            counts = self._counts[label]
            leader = max(counts.items(), key=lambda item: item[1].packets, default=None)
            value = f"{leader[0]} ({leader[1].packets})" if leader else "—"
            yield f"{top_label}={value}"
        for label, counts in self._counts.items():
            for value, total in counts.items():
                yield f"{label}={value} packets={total.packets} bytes={total.bytes}"
