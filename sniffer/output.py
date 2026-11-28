"""Вывод в терминал: одна строка на пакет и опциональный hex-дамп."""

from __future__ import annotations

from datetime import datetime

from sniffer.capture import RawPacket
from sniffer.parse import PacketInfo


def format_line(pkt: RawPacket, info: PacketInfo) -> str:
    """Однострочная сводка вида::

        12:34:56.789012 eth0 IPv4 TCP 1.2.3.4:12345 -> 5.6.7.8:443 [SYN] len=74
    """
    ts = datetime.fromtimestamp(pkt.time_ns / 1_000_000_000)
    stamp = ts.strftime("%H:%M:%S.") + f"{ts.microsecond:06d}"
    parts: list[str] = [stamp, pkt.ifname]

    # Без IP дальше почти нечего показывать — только ethertype и длину.
    if info.ipv4 is not None:
        parts.append("IPv4")
        src = str(info.ipv4.src)
        dst = str(info.ipv4.dst)
    elif info.ipv6 is not None:
        parts.append("IPv6")
        src = str(info.ipv6.src)
        dst = str(info.ipv6.dst)
    else:
        if info.ethernet is not None:
            parts.append(f"ethertype=0x{info.ethernet.ethertype:04x}")
        parts.extend(_quality_tags(info))
        parts.append(f"len={info.length}")
        return " ".join(parts)

    if info.tcp is not None:
        parts.append("TCP")
        parts.append(f"{src}:{info.tcp.src_port} -> {dst}:{info.tcp.dst_port}")
        flags = ",".join(info.tcp.flag_names) or "-"
        parts.append(f"[{flags}]")
    elif info.udp is not None:
        parts.append("UDP")
        parts.append(f"{src}:{info.udp.src_port} -> {dst}:{info.udp.dst_port}")
    else:
        # ICMP и прочее не разбираем — пишем номер протокола как есть.
        if info.ipv4 is not None:
            proto = info.ipv4.protocol
        else:
            assert info.ipv6 is not None
            proto = info.ipv6.next_header
        parts.append(f"proto={proto}")
        parts.append(f"{src} -> {dst}")

    parts.extend(_quality_tags(info))
    parts.append(f"len={info.length}")
    return " ".join(parts)


def _quality_tags(info: PacketInfo) -> list[str]:
    """Пометки truncated / malformed, если пакет битый или обрезан."""
    if info.truncated:
        return ["truncated"]
    if info.malformed:
        return ["malformed"]
    return []


def hexdump(data: bytes) -> str:
    """Hex/ASCII-дамп в стиле tcpdump -X: по 16 байт в строке."""
    lines: list[str] = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]

        # tcpdump группирует hex по два байта: «aabb ccdd …».
        hex_groups = [chunk[i : i + 2].hex() for i in range(0, len(chunk), 2)]
        hex_part = f"{' '.join(hex_groups):<39}"

        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"0x{offset:04x}:  {hex_part}  {ascii_part}")
    return "\n".join(lines)
