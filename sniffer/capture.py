"""Захват трафика через raw-сокет AF_PACKET (только Linux)."""

from __future__ import annotations

import select
import socket
import struct
import time
from dataclasses import dataclass
from types import TracebackType
from typing import Self

# Константы Linux; в модуле socket они есть не на всех платформах/версиях.
ETH_P_ALL = 0x0003          # принимать все протоколы (Ethernet)
SOL_PACKET = 263            # уровень setsockopt для packet-сокета
PACKET_ADD_MEMBERSHIP = 1   # подписаться на группу (здесь — promiscuous)
PACKET_MR_PROMISC = 1
PACKET_OUTGOING = 4         # пакет, уходящий с хоста (на lo дублируется)
ARPHRD_ETHER = 1            # обычный Ethernet
ARPHRD_LOOPBACK = 772       # интерфейс lo

# Короткий timeout: цикл периодически проверяет Ctrl+C, а не блокируется навечно.
_READ_TIMEOUT_S = 0.1
# С этим флагом recv возвращает реальную длину кадра, даже если буфер короче.
_MSG_TRUNC = getattr(socket, "MSG_TRUNC", 0x20)


@dataclass(slots=True)
class RawPacket:
    """Один кадр с AF_PACKET-сокета."""

    data: bytes       # байты кадра (уже усечённые до snaplen)
    time_ns: int      # момент приёма, наносекунды (time.time_ns)
    ifname: str       # имя интерфейса, с которого пришёл кадр
    pkttype: int      # тип доставки (например PACKET_OUTGOING)
    hatype: int       # тип канала (Ethernet / loopback / …)
    orig_len: int     # длина на проводе до усечения


class RawCapture:
    """Контекстный менеджер: открывает AF_PACKET-сокет и читает кадры."""

    def __init__(self, iface: str | None, promisc: bool, snaplen: int) -> None:
        if promisc and iface is None:
            raise ValueError(
                "режим promiscuous требует интерфейс (-i / --interface)"
            )
        self.iface = iface
        self.promisc = promisc
        self.snaplen = snaplen
        self.sock: socket.socket | None = None
        # Один буфер на весь срок жизни — без лишних аллокаций в горячем цикле.
        self._buf = bytearray(snaplen)
        self._view = memoryview(self._buf)

    def __enter__(self) -> Self:
        self.open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def open(self) -> None:
        """Создать сокет, при необходимости привязать к iface и включить promisc."""
        if not hasattr(socket, "AF_PACKET"):
            raise OSError("AF_PACKET доступен только на Linux")

        sock = socket.socket(
            socket.AF_PACKET,
            socket.SOCK_RAW,
            socket.ntohs(ETH_P_ALL),
        )

        try:
            if self.iface is not None:
                try:
                    sock.bind((self.iface, 0))
                except OSError as exc:
                    sock.close()
                    raise OSError(
                        f"не удалось привязаться к интерфейсу {self.iface!r}: {exc}"
                    ) from exc

            if self.promisc:
                assert self.iface is not None
                try:
                    ifindex = socket.if_nametoindex(self.iface)
                except OSError as exc:
                    sock.close()
                    raise OSError(
                        f"неизвестный интерфейс {self.iface!r}: {exc}"
                    ) from exc
                # Структура packet_mreq: ifindex + тип членства + адрес (пустой).
                mreq = struct.pack(
                    "iHH8s", ifindex, PACKET_MR_PROMISC, 0, b""
                )
                sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)

            sock.settimeout(_READ_TIMEOUT_S)
        except BaseException:
            sock.close()
            raise

        self.sock = sock

    def close(self) -> None:
        """Закрыть сокет, если он ещё открыт."""
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def read(self) -> RawPacket | None:
        """Прочитать один кадр.

        Возвращает None, если за _READ_TIMEOUT_S ничего не пришло —
        так вызывающий код успевает среагировать на Ctrl+C.
        """
        if self.sock is None:
            raise RuntimeError("RawCapture не открыт")

        ready, _, _ = select.select([self.sock], [], [], _READ_TIMEOUT_S)
        if not ready:
            return None

        nbytes, addr = self.sock.recvfrom_into(
            self._view, self.snaplen, _MSG_TRUNC
        )
        # Время берём сразу после recv — так timestamp ближе к моменту прихода.
        time_ns = time.time_ns()
        orig_len = nbytes
        incl_len = min(nbytes, self.snaplen)
        data = bytes(self._view[:incl_len])

        # addr от AF_PACKET: (ifname, proto, pkttype, hatype, hwaddr)
        ifname, _proto, pkttype, hatype, _hwaddr = addr
        return RawPacket(
            data=data,
            time_ns=time_ns,
            ifname=ifname,
            pkttype=int(pkttype),
            hatype=int(hatype),
            orig_len=orig_len,
        )
