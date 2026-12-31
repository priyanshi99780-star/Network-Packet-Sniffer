from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

LINK_ETHERNET, LINK_RAW = 1, 101
ETHER_NAMES = {0x0800: 'IPv4', 0x0806: 'ARP', 0x86DD: 'IPv6', 0x88CC: 'LLDP'}
PROTO_NAMES = {1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6'}
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


class Malformed(ValueError):
    pass


@dataclass
class Ethernet:
    dst: str
    src: str
    ethertype: int
    vlan: int | None
    payload: bytes


@dataclass
class IPv4:
    header_len: int
    tos: int
    total_len: int
    ident: int
    dont_fragment: bool
    more_fragments: bool
    frag_offset: int
    ttl: int
    protocol: int
    checksum: int
    src: str
    dst: str
    options: bytes
    checksum_ok: bool
    truncated: bool
    payload: bytes


@dataclass
class TCP:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    header_len: int
    flags: int
    window: int
    payload: bytes


@dataclass
class UDP:
    src_port: int
    dst_port: int
    length: int
    payload: bytes


@dataclass
class Packet:
    number: int
    time: float
    length: int
    captured: int
    eth: Ethernet | None = None
    ip: IPv4 | None = None
    tcp: TCP | None = None
    udp: UDP | None = None
    link: str = ''
    kind: str = ''
    info: str = ''
    error: str = ''
    names: dict = field(default_factory=dict)

    @property
    def payload(self) -> bytes:
        if self.tcp or self.udp:
            return (self.tcp or self.udp).payload
        if self.ip:
            return self.ip.payload
        return self.eth.payload if self.eth else b''

    @property
    def notes(self) -> list[str]:
        out = []
        if self.captured < self.length:
            out.append(f'cut short: {self.captured} of {self.length} bytes kept')
        if self.ip and not self.ip.checksum_ok:
            out.append('IPv4 checksum wrong')
        if self.ip and (self.ip.more_fragments or self.ip.frag_offset):
            out.append('fragment')
        if self.error:
            out.append(f'malformed: {self.error}')
        return out


def mac_text(raw: bytes) -> str:
    return ':'.join(f'{b:02x}' for b in raw)


def ip_text(raw: bytes) -> str:
    return str(ipaddress.IPv4Address(raw))


def flag_names(flags: int) -> str:
    names = [name for bit, name in (
        (SYN, 'SYN'), (FIN, 'FIN'), (RST, 'RST'),
        (PSH, 'PSH'), (ACK, 'ACK'), (URG, 'URG')
    ) if flags & bit]
    return ' '.join(names) or 'no flags'


def hexdump(data: bytes, limit: int, indent: str = '      ') -> list[str]:
    lines = []
    for start in range(0, min(len(data), limit), 16):
        chunk = data[start:min(start + 16, limit)]
        text = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'{indent}{start:04x}  {chunk.hex(" "):<47}  {text}')
    return lines


# TODO 1
def parse_ethernet(frame: bytes) -> Ethernet:
    if len(frame) < 14:
        raise Malformed('Ethernet header is too short')

    dst, src, ethertype = struct.unpack('!6s6sH', frame[:14])
    vlan = None
    offset = 14

    if ethertype == 0x8100:
        if len(frame) < 18:
            raise Malformed('VLAN header is too short')
        tci, ethertype = struct.unpack('!HH', frame[14:18])
        vlan = tci & 0x0FFF
        offset = 18

    return Ethernet(
        dst=mac_text(dst),
        src=mac_text(src),
        ethertype=ethertype,
        vlan=vlan,
        payload=frame[offset:]
    )


# TODO 2
def internet_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'

    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]

    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return ~total & 0xFFFF


# TODO 3
def parse_ipv4(data: bytes) -> IPv4:
    if len(data) < 20:
        raise Malformed('IPv4 header is too short')

    first, tos, total_len, ident, flags_offset, ttl, protocol, checksum, src, dst = (
        struct.unpack('!BBHHHBBH4s4s', data[:20])
    )

    version = first >> 4
    ihl = first & 0x0F
    header_len = ihl * 4

    if version != 4:
        raise Malformed('Not an IPv4 packet')

    if header_len < 20 or header_len > len(data):
        raise Malformed('Invalid IPv4 header length')

    if total_len < header_len:
        raise Malformed('IPv4 total length is smaller than header')

    return IPv4(
        header_len=header_len,
        tos=tos,
        total_len=total_len,
        ident=ident,
        dont_fragment=bool(flags_offset & 0x4000),
        more_fragments=bool(flags_offset & 0x2000),
        frag_offset=(flags_offset & 0x1FFF) * 8,
        ttl=ttl,
        protocol=protocol,
        checksum=checksum,
        src=ip_text(src),
        dst=ip_text(dst),
        options=data[20:header_len],
        checksum_ok=internet_checksum(data[:header_len]) == 0,
        truncated=len(data) < total_len,
        payload=data[header_len:min(total_len, len(data))]
    )


# TODO 4
def parse_tcp(data: bytes) -> TCP:
    if len(data) < 20:
        raise Malformed('TCP header is too short')

    src_port, dst_port, seq, ack, offset_byte, flags, window, checksum, urgent = (
        struct.unpack('!HHLLBBHHH', data[:20])
    )

    header_len = (offset_byte >> 4) * 4

    if header_len < 20 or header_len > len(data):
        raise Malformed('Invalid TCP header length')

    return TCP(
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        ack=ack,
        header_len=header_len,
        flags=flags,
        window=window,
        payload=data[header_len:]
    )


def parse_udp(data: bytes) -> UDP:
    if len(data) < 8:
        raise Malformed('UDP header is too short')

    src_port, dst_port, length, checksum = struct.unpack('!HHHH', data[:8])

    if length < 8:
        raise Malformed('Invalid UDP length')

    return UDP(
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        payload=data[8:min(length, len(data))]
    )


def decode(frame: bytes, linktype: int = LINK_ETHERNET, number: int = 1,
           time: float = 0.0, length: int | None = None) -> Packet:
    p = Packet(number, time, len(frame) if length is None else length, len(frame))
    try:
        if linktype == LINK_ETHERNET:
            p.eth = parse_ethernet(frame)
            ethertype, data = p.eth.ethertype, p.eth.payload
        elif linktype == LINK_RAW:
            version = frame[0] >> 4 if frame else 0
            if version not in (4, 6):
                raise Malformed(f'a raw packet should start with IP version 4 or 6, not {version}')
            ethertype, data = (0x0800 if version == 4 else 0x86DD), frame
        else:
            raise Malformed(f'link type {linktype} is not one Packet Lens reads')

        p.link = p.kind = ETHER_NAMES.get(ethertype, f'EtherType 0x{ethertype:04x}')

        if ethertype == 0x0800:
            _decode_ipv4(p, data)
        elif ethertype == 0x0806:
            p.info = describe_arp(data)
        elif ethertype == 0x86DD:
            p.info = describe_ipv6(data)
        elif ethertype == 0x88CC:
            p.info = 'a switch saying who it is (LLDP)'

    except Malformed as err:
        p.error = str(err)
        p.link = p.link or 'unreadable'
        p.kind = p.kind or p.link

    return p


def _decode_ipv4(p: Packet, data: bytes) -> None:
    p.ip = ip = parse_ipv4(data)
    p.kind = PROTO_NAMES.get(ip.protocol, f'IPv4 protocol {ip.protocol}')

    if ip.frag_offset:
        p.info = f'more of packet {ip.ident:#06x}: bytes {ip.frag_offset} to {ip.frag_offset + len(ip.payload) - 1}'
    elif ip.protocol == 6:
        p.tcp = parse_tcp(ip.payload)
        p.info = describe_tcp(p.tcp, ip.total_len - ip.header_len - p.tcp.header_len)
    elif ip.protocol == 17:
        p.udp = parse_udp(ip.payload)
        p.info, p.names = describe_udp(p.udp)
        if ip.more_fragments:
            p.info += f' (part 1 of {p.udp.length} bytes)'
    elif ip.protocol == 1:
        p.info = describe_icmp(ip.payload)
    elif ip.protocol == 2:
        p.info = describe_igmp(ip.payload)


def describe_arp(data: bytes) -> str:
    if len(data) < 28:
        return 'ARP, cut short'
    op = struct.unpack('!H', data[6:8])[0]
    sender, target = ip_text(data[14:18]), ip_text(data[24:28])
    if op == 1:
        return f'who has {target}? tell {sender}'
    if op == 2:
        return f'{sender} is at {mac_text(data[8:14])}'
    return f'ARP operation {op}'


def describe_ipv6(data: bytes) -> str:
    if len(data) < 40:
        return 'IPv6, cut short'
    return f'IPv6 {PROTO_NAMES.get(data[6], f"next header {data[6]}")}, from {ipaddress.IPv6Address(data[8:24])}'


def describe_icmp(data: bytes) -> str:
    if len(data) < 8:
        return 'ICMP, cut short'
    kind, code = data[0], data[1]
    if kind in (0, 8):
        ident, seq = struct.unpack('!HH', data[4:8])
        return f'echo {"request" if kind == 8 else "reply"} (ping), id {ident} seq {seq}'
    names = {3: 'destination unreachable', 5: 'redirect', 11: 'time exceeded'}
    return f'ICMP type {kind} code {code}' + (f' ({names[kind]})' if kind in names else '')


def describe_igmp(data: bytes) -> str:
    if len(data) < 8:
        return 'IGMP, cut short'
    group = ip_text(data[4:8])
    if data[0] == 0x16:
        return f'joins group {group} (IGMPv2 report)'
    if data[0] == 0x17:
        return f'leaves group {group}'
    if data[0] == 0x11:
        return 'which groups are wanted here? (IGMP query)'
    return f'IGMP type {data[0]:#04x}'


def first_line(payload: bytes) -> str:
    line = payload.split(b'\r\n', 1)[0].decode('latin-1')
    return line if len(line) <= 60 else line[:57] + '...'


TEXT_STARTS = (b'GET ', b'POST ', b'PUT ', b'HEAD ', b'DELETE ', b'OPTIONS ',
               b'HTTP/1.', b'M-SEARCH ', b'NOTIFY ', b'SIP/2.0 ',
               b'REGISTER ', b'INVITE ')


def tls_server_name(payload: bytes) -> str | None:
    try:
        if payload[0] != 0x16 or payload[5] != 0x01:
            return None
        pos = 9 + 2 + 32
        pos += 1 + payload[pos]
        pos += 2 + struct.unpack('!H', payload[pos:pos + 2])[0]
        pos += 1 + payload[pos]
        end = pos + 2 + struct.unpack('!H', payload[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= end:
            kind, size = struct.unpack('!HH', payload[pos:pos + 4])
            if kind == 0:
                name_len = struct.unpack('!H', payload[pos + 7:pos + 9])[0]
                return payload[pos + 9:pos + 9 + name_len].decode('ascii')
            pos += 4 + size
    except (IndexError, struct.error, UnicodeDecodeError):
        return None
    return None


def describe_tcp(t: TCP, size: int) -> str:
    text = flag_names(t.flags)
    if size <= 0:
        return text
    text += f', {size} bytes'
    data = t.payload

    if 443 in (t.src_port, t.dst_port) or (
        len(data) > 2 and data[0] in (0x14, 0x15, 0x16, 0x17) and data[1] == 3
    ):
        name = tls_server_name(data)
        if name:
            return text + f': TLS ClientHello for {name}'
        if data[:1] == b'\x16' and data[5:6] == b'\x02':
            return text + ': TLS ServerHello'
        return text + ': TLS (encrypted)'

    if data.startswith(TEXT_STARTS):
        return text + f': {first_line(data)}'
    return text


def read_dns_name(data: bytes, pos: int) -> tuple[str, int]:
    labels, end, jumps = [], None, 0
    while True:
        size = data[pos]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos, jumps = ((size & 0x3F) << 8) | data[pos + 1], jumps + 1
            if jumps > 20:
                raise ValueError('a loop of DNS name pointers')
            continue
        if size == 0:
            return '.'.join(labels) or '.', end if end is not None else pos + 1
        labels.append(data[pos + 1:pos + 1 + size].decode('ascii', 'replace'))
        pos += 1 + size


DNS_TYPES = {1: 'A', 2: 'NS', 5: 'CNAME', 12: 'PTR', 15: 'MX',
             16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS'}


def describe_dns(data: bytes, label: str = 'DNS') -> tuple[str, dict]:
    names, qname = {}, ''
    try:
        flags, questions, answers = struct.unpack('!HHH', data[2:8])
        pos, qtype = 12, 0
        for _ in range(questions):
            qname, pos = read_dns_name(data, pos)
            qtype = struct.unpack('!H', data[pos:pos + 2])[0]
            pos += 4
        if not flags & 0x8000:
            return f'{label} query {DNS_TYPES.get(qtype, qtype)} {qname}', names
        found, kinds = [], []
        for _ in range(answers):
            name, pos = read_dns_name(data, pos)
            rtype, _, _, size = struct.unpack('!HHLH', data[pos:pos + 10])
            rdata = data[pos + 10:pos + 10 + size]
            if len(rdata) < size:
                raise IndexError('cut short')
            if rtype == 1 and size == 4:
                names[ip_text(rdata)] = name
                found.append(ip_text(rdata))
            kinds.append(DNS_TYPES.get(rtype, str(rtype)))
            pos += 10 + size
            qname = qname or name
        if found:
            return f'{label} answer {qname}: {", ".join(found)}', names
        if kinds:
            return f'{label} answer {qname}: {len(kinds)} {kinds[0]} record{"s" if len(kinds) > 1 else ""}', names
        return f'{label} answer {qname}: no records' + (' (no such name)' if flags & 0x000F == 3 else ''), names
    except (IndexError, struct.error, ValueError):
        return (f'{label} answer {qname}' if qname else label), names


def describe_udp(u: UDP) -> tuple[str, dict]:
    ports = (u.src_port, u.dst_port)
    data = u.payload
    if 53 in ports:
        return describe_dns(data)
    if 5353 in ports:
        return describe_dns(data, 'mDNS')
    if 123 in ports and data:
        mode = data[0] & 0x07
        if mode == 4 and len(data) >= 48:
            secs, frac = struct.unpack('!II', data[40:48])
            when = datetime.fromtimestamp(
                secs - 2_208_988_800 + frac / 2 ** 32, timezone.utc
            )
            return f'NTP answer: the time is {when:%H:%M:%S} UTC', {}
        return ('NTP: what time is it?' if mode == 3 else f'NTP, mode {mode}'), {}
    if data.startswith(TEXT_STARTS):
        return first_line(data), {}
    return f'{len(data)} bytes', {}