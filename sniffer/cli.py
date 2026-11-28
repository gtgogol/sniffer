"""CLI: разбор аргументов, сигналы, основной цикл захвата."""

from __future__ import annotations

import argparse
import signal
import sys
from collections import Counter
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address

from sniffer.capture import (
    ARPHRD_ETHER,
    ARPHRD_LOOPBACK,
    PACKET_OUTGOING,
    RawCapture,
    RawPacket,
)
from sniffer.filter import Filter, FilterSyntaxError, parse_filter
from sniffer.output import format_line, hexdump
from sniffer.parse import IPV6_EXTENSION_HEADERS, PROTO_TCP, PROTO_UDP, parse
from sniffer.pcap_writer import PcapWriter

# Обработчики сигналов только ставят флаг — из handler нельзя долго работать.
_stop_requested = False

# В pcap пишем только Ethernet и loopback (оба дают Ethernet-кадры).
_ETHER_HTYPES = frozenset({ARPHRD_ETHER, ARPHRD_LOOPBACK})
_PROTOCOL_NAMES = {1: "ICMP", PROTO_TCP: "TCP", PROTO_UDP: "UDP", 58: "ICMPv6"}


@dataclass(frozen=True, slots=True)
class Args:
    """Аргументы после argparse — удобнее таскать одним объектом."""

    interface: str | None
    write: str | None
    count: int | None
    snaplen: int
    promisc: bool
    hex: bool
    quiet: bool
    filter: str | None
    stats: bool = False


def _positive_count(value: str) -> int:
    try:
        count = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"неверное целое число: {value!r}") from exc
    if count <= 0:
        raise argparse.ArgumentTypeError(f"count должен быть > 0, получено {count}")
    return count


def _snaplen(value: str) -> int:
    try:
        snaplen = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"неверное целое число: {value!r}") from exc
    if not 1 <= snaplen <= 262144:
        raise argparse.ArgumentTypeError(f"snaplen должен быть в диапазоне 1..262144, получено {snaplen}")
    return snaplen


def build_parser() -> argparse.ArgumentParser:
    """Собрать argparse со всеми флагами sniffer."""
    parser = argparse.ArgumentParser(
        prog="sniffer",
        description="Захват сетевого трафика на экран и/или в pcap-файл.",
    )
    parser.add_argument(
        "-i",
        "--interface",
        default=None,
        metavar="IFACE",
        help="интерфейс для захвата (по умолчанию: все интерфейсы)",
    )
    parser.add_argument(
        "-w",
        "--write",
        default=None,
        metavar="FILE",
        help="записать пакеты в pcap-файл",
    )
    parser.add_argument(
        "-c",
        "--count",
        type=_positive_count,
        default=None,
        metavar="N",
        help="остановиться после N пакетов, прошедших фильтр",
    )
    parser.add_argument(
        "-s",
        "--snaplen",
        type=_snaplen,
        default=65535,
        metavar="LEN",
        help="максимальная сохраняемая длина пакета (по умолчанию: 65535)",
    )
    parser.add_argument(
        "-p",
        "--promisc",
        action="store_true",
        help="включить promiscuous mode",
    )
    parser.add_argument(
        "-x",
        "--hex",
        action="store_true",
        help="печатать hex/ASCII-дамп каждого пакета",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="не печатать пакеты (только файл и статистика)",
    )
    parser.add_argument(
        "-f",
        "--filter",
        default=None,
        metavar="EXPR",
        help='фильтр пакетов, например "tcp and port 443"',
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="показать самые частые IP-адреса источника, назначения и протокол",
    )
    return parser


def parse_args(argv: list[str] | None = None) -> Args:
    """Разобрать argv → Args. Ошибка аргументов → exit code 2."""
    parser = build_parser()
    ns = parser.parse_args(argv)
    return Args(
        interface=ns.interface,
        write=ns.write,
        count=ns.count,
        snaplen=ns.snaplen,
        promisc=ns.promisc,
        hex=ns.hex,
        quiet=ns.quiet,
        filter=ns.filter,
        stats=ns.stats,
    )


def _request_stop(signum: int, frame: object | None) -> None:
    """SIGINT/SIGTERM: попросить цикл завершиться без traceback."""
    global _stop_requested
    _stop_requested = True


def _install_signal_handlers() -> None:
    signal.signal(signal.SIGINT, _request_stop)
    signal.signal(signal.SIGTERM, _request_stop)


def _is_loopback_duplicate(pkt: RawPacket) -> bool:
    """На lo ядро отдаёт каждый кадр дважды — исходящую копию отбрасываем."""
    return pkt.hatype == ARPHRD_LOOPBACK and pkt.pkttype == PACKET_OUTGOING


def _is_ethernet_frame(pkt: RawPacket) -> bool:
    return pkt.hatype in _ETHER_HTYPES


def run_capture(args: Args, packet_filter: Filter | None = None) -> int:
    """Главный цикл: читать → (опц.) парсить/фильтровать → писать/печатать."""
    global _stop_requested
    _stop_requested = False
    _install_signal_handlers()

    # Иначе print буферизуется блоками и «realtime» выглядит рывками.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)

    captured = 0
    passed = 0
    written = 0
    skipped_non_eth = 0
    warned_ifaces: set[str] = set()
    writer: PcapWriter | None = None
    sources: Counter[IPv4Address | IPv6Address] = Counter()
    destinations: Counter[IPv4Address | IPv6Address] = Counter()
    protocols: Counter[str] = Counter()

    need_parse = not args.quiet or packet_filter is not None or args.stats

    try:
        if args.write is not None:
            writer = PcapWriter(args.write, snaplen=args.snaplen)
            writer.open()

        with RawCapture(iface=args.interface, promisc=args.promisc, snaplen=args.snaplen,) as cap:
            while not _stop_requested:
                pkt = cap.read()
                if pkt is None:
                    continue  # timeout — просто проверяем флаг остановки снова

                if _is_loopback_duplicate(pkt):
                    continue

                captured += 1

                # Пропуск не Ethernet кадров
                if not _is_ethernet_frame(pkt):
                    skipped_non_eth += 1
                    if pkt.ifname not in warned_ifaces:
                        print(
                            f"sniffer: пропускаю не-Ethernet тип канала "
                            f"hatype={pkt.hatype} на {pkt.ifname}",
                            file=sys.stderr,
                        )
                        warned_ifaces.add(pkt.ifname)
                    continue

                info = parse(pkt.data) if need_parse else None
                if packet_filter is not None:
                    assert info is not None
                    if not packet_filter.match(info):
                        continue

                passed += 1

                if args.stats and info is not None:
                    ip = info.ipv4 or info.ipv6
                    if ip is not None:
                        sources[ip.src] += 1
                        destinations[ip.dst] += 1
                    if info.ipv4 is not None:
                        protocol = info.ipv4.protocol
                    elif (
                        info.ipv6 is not None
                        and info.ipv6.next_header not in IPV6_EXTENSION_HEADERS
                    ):
                        protocol = info.ipv6.next_header
                    else:
                        protocol = None
                    if protocol is not None:
                        protocols[_PROTOCOL_NAMES.get(protocol) or f"proto={protocol}"] += 1

                if writer is not None:
                    writer.write(pkt.time_ns, pkt.data, orig_len=pkt.orig_len)
                    written = writer.written

                if not args.quiet:
                    assert info is not None
                    print(format_line(pkt, info), flush=True)
                    if args.hex:
                        print(hexdump(pkt.data), flush=True)

                if args.count is not None and passed >= args.count:
                    break

    except PermissionError:
        print(
            "sniffer: отказ в доступе при открытии сокета AF_PACKET.\n"
            "Подсказка: запустите от root, например "
            "sudo python3 -m sniffer ...",
            file=sys.stderr,
        )
        return 1
    except (OSError, ValueError) as exc:
        print(f"sniffer: {exc}", file=sys.stderr)
        return 1
    finally:
        if writer is not None:
            writer.close()

    print(
        f"sniffer: captured={captured} passed={passed} "
        f"written={written} skipped={skipped_non_eth}",
        file=sys.stderr,
    )
    if args.stats:
        for label, counts in (
            ("top_src", sources),
            ("top_dst", destinations),
            ("top_proto", protocols),
        ):
            top = counts.most_common(1)
            value = f"{top[0][0]} ({top[0][1]})" if top else "—"
            print(f"sniffer: {label}={value}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Точка входа python -m sniffer."""
    args = parse_args(argv)

    packet_filter: Filter | None = None
    if args.filter is not None:
        try:
            packet_filter = parse_filter(args.filter)
        except FilterSyntaxError as exc:
            print(f"sniffer: неверный фильтр: {exc}", file=sys.stderr)
            return 2

    return run_capture(args, packet_filter=packet_filter)
