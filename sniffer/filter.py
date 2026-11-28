"""Простой фильтр пакетов: условия через and.

Примеры::

    tcp
    udp and port 53
    tcp and host 10.0.0.1 and dst port 443
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address

from sniffer.parse import PacketInfo

# Лексер: вытаскивает токены по одному. Группа bad — «непонятный кусок».
_TOKEN = re.compile(
    r"""
    \s*(?:
        (?P<and>and)
      | (?P<kw>tcp|udp|ip4|ip6|host|src|dst|port)
      | (?P<addr>[0-9a-fA-F:.]+)
      | (?P<num>\d+)
      | (?P<bad>\S+)
    )
    """,
    re.VERBOSE,
)


class FilterSyntaxError(ValueError):
    """Ошибка разбора выражения фильтра (неверный токен и т.п.)."""

    def __init__(self, message: str, token: str | None = None) -> None:
        self.token = token
        if token is not None:
            super().__init__(f"{message}: {token!r}")
        else:
            super().__init__(message)


@dataclass(frozen=True, slots=True)
class _Proto:
    """Условие по протоколу: tcp / udp / ip4 / ip6."""

    name: str

    def match(self, info: PacketInfo) -> bool:
        if self.name == "tcp":
            return info.tcp is not None
        if self.name == "udp":
            return info.udp is not None
        if self.name == "ip4":
            return info.ipv4 is not None
        if self.name == "ip6":
            return info.ipv6 is not None
        return False


@dataclass(frozen=True, slots=True)
class _Host:
    """Совпадение IP: any / только src / только dst."""

    addr: IPv4Address | IPv6Address
    direction: str  # "any" | "src" | "dst"

    def match(self, info: PacketInfo) -> bool:
        candidates: list[IPv4Address | IPv6Address] = []
        if info.ipv4 is not None:
            if self.direction in ("any", "src"):
                candidates.append(info.ipv4.src)
            if self.direction in ("any", "dst"):
                candidates.append(info.ipv4.dst)
        if info.ipv6 is not None:
            if self.direction in ("any", "src"):
                candidates.append(info.ipv6.src)
            if self.direction in ("any", "dst"):
                candidates.append(info.ipv6.dst)
        return self.addr in candidates


@dataclass(frozen=True, slots=True)
class _Port:
    """Совпадение TCP/UDP-порта: any / src / dst."""

    port: int
    direction: str  # "any" | "src" | "dst"

    def match(self, info: PacketInfo) -> bool:
        candidates: list[int] = []
        if info.tcp is not None:
            if self.direction in ("any", "src"):
                candidates.append(info.tcp.src_port)
            if self.direction in ("any", "dst"):
                candidates.append(info.tcp.dst_port)
        if info.udp is not None:
            if self.direction in ("any", "src"):
                candidates.append(info.udp.src_port)
            if self.direction in ("any", "dst"):
                candidates.append(info.udp.dst_port)
        return self.port in candidates


_Condition = _Proto | _Host | _Port


@dataclass(slots=True)
class Filter:
    """Набор условий; пакет проходит, только если совпали все (логическое И)."""

    conditions: list[_Condition]

    def match(self, info: PacketInfo) -> bool:
        return all(cond.match(info) for cond in self.conditions)


def parse_filter(expr: str) -> Filter:
    """Разобрать строку фильтра в Filter.

    Поддерживается: tcp, udp, ip4, ip6,
    host ADDR, src host ADDR, dst host ADDR,
    port N, src port N, dst port N, всё через and.
    """
    text = expr.strip()
    if not text:
        raise FilterSyntaxError("пустое выражение фильтра")

    tokens = _tokenize(text)
    conditions = _parse_conditions(tokens)
    if not conditions:
        raise FilterSyntaxError("пустое выражение фильтра")
    return Filter(conditions)


def _tokenize(text: str) -> list[str]:
    """Разбить выражение на плоский список токенов."""
    tokens: list[str] = []
    pos = 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if m is None:
            raise FilterSyntaxError("неожиданный ввод", text[pos:])
        if m.group("bad") is not None:
            raise FilterSyntaxError("неожиданный токен", m.group("bad"))
        for name in ("and", "kw", "addr", "num"):
            val = m.group(name)
            if val is not None:
                tokens.append(val)
                break
        pos = m.end()
    return tokens


def _parse_conditions(tokens: list[str]) -> list[_Condition]:
    """Собрать список условий из токенов; между ними обязан стоять and."""
    conditions: list[_Condition] = []
    expect_and = False
    i = 0

    while i < len(tokens):
        tok = tokens[i]

        # После первого условия каждое следующее должно начинаться с «and».
        if expect_and:
            if tok != "and":
                raise FilterSyntaxError("ожидался 'and' перед", tok)
            i += 1
            if i >= len(tokens):
                raise FilterSyntaxError("лишний 'and' в конце")
            tok = tokens[i]
            expect_and = False

        if tok in ("tcp", "udp", "ip4", "ip6"):
            conditions.append(_Proto(tok))
            i += 1

        elif tok in ("src", "dst"):
            direction = tok
            i += 1
            if i >= len(tokens):
                raise FilterSyntaxError(
                    f"ожидался 'host' или 'port' после '{direction}'"
                )
            kind = tokens[i]
            if kind == "host":
                i += 1
                if i >= len(tokens):
                    raise FilterSyntaxError("ожидался адрес после 'host'")
                conditions.append(_Host(_parse_addr(tokens[i]), direction))
                i += 1
            elif kind == "port":
                i += 1
                if i >= len(tokens):
                    raise FilterSyntaxError("ожидался номер порта после 'port'")
                conditions.append(_Port(_parse_port(tokens[i]), direction))
                i += 1
            else:
                raise FilterSyntaxError(
                    f"ожидался 'host' или 'port' после '{direction}'", kind
                )

        elif tok == "host":
            i += 1
            if i >= len(tokens):
                raise FilterSyntaxError("ожидался адрес после 'host'")
            conditions.append(_Host(_parse_addr(tokens[i]), "any"))
            i += 1

        elif tok == "port":
            i += 1
            if i >= len(tokens):
                raise FilterSyntaxError("ожидался номер порта после 'port'")
            conditions.append(_Port(_parse_port(tokens[i]), "any"))
            i += 1

        elif tok == "and":
            raise FilterSyntaxError("неожиданный 'and'")
        else:
            raise FilterSyntaxError("неожиданный токен", tok)

        expect_and = True

    return conditions


def _parse_addr(token: str) -> IPv4Address | IPv6Address:
    try:
        return ip_address(token)
    except ValueError as exc:
        raise FilterSyntaxError("неверный IP-адрес", token) from exc


def _parse_port(token: str) -> int:
    if not token.isdigit():
        raise FilterSyntaxError("неверный порт", token)
    port = int(token)
    if not 0 <= port <= 65535:
        raise FilterSyntaxError("порт вне диапазона", token)
    return port
