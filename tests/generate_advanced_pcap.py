import argparse
import socket
import struct
from pathlib import Path


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ethernet_header(index: int) -> bytes:
    destination = b"\x02\x00\x00\x00\x00\x02"
    source = b"\x02\x00" + (index & 0xFFFFFFFF).to_bytes(4, "big")
    return destination + source + struct.pack("!H", 0x0800)


def ipv4_header(
    src_ip: bytes,
    dst_ip: bytes,
    protocol: int,
    payload_len: int,
    ident: int,
    frag_field: int = 0,
) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + payload_len,
        ident & 0xFFFF,
        frag_field & 0xFFFF,
        64,
        protocol,
        0,
        src_ip,
        dst_ip,
    )
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:]


def tcp_segment(
    src_ip: bytes,
    dst_ip: bytes,
    sport: int,
    dport: int,
    seq: int,
    payload: bytes,
    flags: int = 0x18,
) -> bytes:
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq & 0xFFFFFFFF,
        1,
        5 << 4,
        flags,
        64240,
        0,
        0,
    )
    pseudo_header = struct.pack(
        "!4s4sBBH",
        src_ip,
        dst_ip,
        0,
        6,
        len(tcp_header) + len(payload),
    )
    tcp_sum = checksum(pseudo_header + tcp_header + payload)
    return tcp_header[:16] + struct.pack("!H", tcp_sum) + tcp_header[18:] + payload


def tcp_frame(
    index: int,
    src: str,
    dst: str,
    sport: int,
    dport: int,
    seq: int,
    payload: bytes,
    flags: int = 0x18,
) -> bytes:
    src_ip = socket.inet_aton(src)
    dst_ip = socket.inet_aton(dst)
    tcp = tcp_segment(src_ip, dst_ip, sport, dport, seq, payload, flags)
    return (
        ethernet_header(index)
        + ipv4_header(src_ip, dst_ip, 6, len(tcp), index)
        + tcp
    )


def fragmented_tcp_frames(
    index: int,
    src: str,
    dst: str,
    sport: int,
    dport: int,
    seq: int,
    payload: bytes,
    first_chunk_len: int,
    flags: int = 0x18,
) -> list[bytes]:
    src_ip = socket.inet_aton(src)
    dst_ip = socket.inet_aton(dst)
    tcp = tcp_segment(src_ip, dst_ip, sport, dport, seq, payload, flags)
    frames = []
    offset = 0
    frag_index = 0

    while offset < len(tcp):
        if offset == 0:
            chunk_len = min(first_chunk_len, len(tcp))
            if chunk_len < len(tcp):
                chunk_len -= chunk_len % 8
        else:
            chunk_len = min(1200, len(tcp) - offset)
            if offset + chunk_len < len(tcp):
                chunk_len -= chunk_len % 8

        chunk = tcp[offset : offset + chunk_len]
        more_fragments = offset + chunk_len < len(tcp)
        frag_field = (offset // 8) & 0x1FFF
        if more_fragments:
            frag_field |= 0x2000

        frames.append(
            ethernet_header(index + frag_index)
            + ipv4_header(src_ip, dst_ip, 6, len(chunk), index, frag_field)
            + chunk
        )
        offset += chunk_len
        frag_index += 1

    return frames


def tls_client_hello(hostname: str) -> bytes:
    host = hostname.encode("ascii")
    server_name = b"\x00" + struct.pack("!H", len(host)) + host
    server_name_list = struct.pack("!H", len(server_name)) + server_name
    sni_extension = b"\x00\x00" + struct.pack("!H", len(server_name_list)) + server_name_list
    client_hello = (
        b"\x03\x03"
        + bytes(range(32))
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", len(sni_extension))
        + sni_extension
    )
    handshake = b"\x01" + len(client_hello).to_bytes(3, "big") + client_hello
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def write_pcap(output_path: Path, frames: list[bytes]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    packet_header = struct.Struct("<IIII")

    with output_path.open("wb") as output:
        output.write(global_header)
        for index, frame in enumerate(frames):
            output.write(packet_header.pack(index, 0, len(frame), len(frame)))
            output.write(frame)


def build_frames(repeat: int) -> list[bytes]:
    frames = []
    index = 1

    for i in range(repeat):
        base = i * 1000

        # TCP reassembly: HTTP request split across two TCP segments.
        http_a = b"GET /evil HTTP/1.1\r\nHost: "
        http_b = b"malware.com\r\nUser-Agent: split-http\r\n\r\n"
        frames.append(tcp_frame(index, "10.1.0.1", "10.2.0.1", 41000 + i, 80, base + 1, http_a))
        index += 1
        frames.append(tcp_frame(index, "10.1.0.1", "10.2.0.1", 41000 + i, 80, base + 1 + len(http_a), http_b))
        index += 1

        # TCP reassembly: TLS ClientHello split across two TCP segments.
        tls = tls_client_hello("bad-gambling.net")
        split = len(tls) // 2
        frames.append(tcp_frame(index, "10.1.0.2", "10.2.0.2", 42000 + i, 443, base + 100, tls[:split]))
        index += 1
        frames.append(tcp_frame(index, "10.1.0.2", "10.2.0.2", 42000 + i, 443, base + 100 + split, tls[split:]))
        index += 1

        # IP reassembly: one large HTTP TCP segment split into IPv4 fragments.
        payload = (
            b"GET /frag-drop HTTP/1.1\r\nHost: malware.com\r\n\r\n"
            + bytes((65 + i % 26,)) * 2200
        )
        frames.extend(
            fragmented_tcp_frames(index, "10.1.0.3", "10.2.0.3", 43000 + i, 80, base + 200, payload, 56)
        )
        index += 10

        # IP reassembly: one large TLS ClientHello packet split into IPv4 fragments.
        payload = tls_client_hello("www.facebook.com") + bytes((97 + i % 26,)) * 2200
        frames.extend(
            fragmented_tcp_frames(index, "10.1.0.4", "10.2.0.4", 44000 + i, 443, base + 300, payload, 48)
        )
        index += 10

        # Direct parse fallback still works in advanced scope.
        frames.append(
            tcp_frame(
                index,
                "10.1.0.5",
                "10.2.0.5",
                45000 + i,
                80,
                base + 400,
                b"GET /ok HTTP/1.1\r\nHost: trusted-partner.com\r\n\r\n",
            )
        )
        index += 1

    return frames


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate advanced-scope HyperDPI traffic")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/pcaps/traffic_advanced.pcap"),
    )
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()

    if args.repeat <= 0:
        parser.error("--repeat must be greater than zero")

    frames = build_frames(args.repeat)
    write_pcap(args.output, frames)
    print(f"Wrote {len(frames)} packets to {args.output}")


if __name__ == "__main__":
    main()
