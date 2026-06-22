import argparse
import socket
import struct
from pathlib import Path


HTTP_HOSTS = (
    "malware.com",
    "trusted-partner.com",
    "example.com",
    "neverssl.com",
    "api.google.com",
    "cdn.facebook.com",
)

HTTPS_HOSTS = (
    "bad-gambling.net",
    "www.facebook.com",
    "ab.chatgpt.com",
    "www.google.com",
    "cdn.example.org",
    "api.github.com",
)

PADDING_SIZES = (0, 32, 128, 384, 768, 1100)


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    words = struct.unpack(f"!{len(data) // 2}H", data)
    total = sum(words)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ip_address(prefix: int, index: int) -> str:
    return (
        f"{prefix}.{(index >> 16) & 0xFF}."
        f"{(index >> 8) & 0xFF}.{index & 0xFF}"
    )


def ethernet_header(index: int) -> bytes:
    destination = b"\x02\x00\x00\x00\x00\x02"
    source = b"\x02\x00" + (index & 0xFFFFFFFF).to_bytes(4, "big")
    return destination + source + struct.pack("!H", 0x0800)


def ipv4_header(
    source: bytes,
    destination: bytes,
    protocol: int,
    payload_length: int,
    index: int,
) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + payload_length,
        index & 0xFFFF,
        0,
        64,
        protocol,
        0,
        source,
        destination,
    )
    header_checksum = checksum(header)
    return header[:10] + struct.pack("!H", header_checksum) + header[12:]


def tcp_frame(index: int, destination_port: int, payload: bytes) -> bytes:
    source_ip = socket.inet_aton(ip_address(10, index))
    destination_ip = socket.inet_aton(ip_address(172, index * 17 + 1))
    source_port = 1024 + index % 60000

    tcp_header = struct.pack(
        "!HHIIBBHHH",
        source_port,
        destination_port,
        index & 0xFFFFFFFF,
        1,
        5 << 4,
        0x18,
        64240,
        0,
        0,
    )
    pseudo_header = struct.pack(
        "!4s4sBBH",
        source_ip,
        destination_ip,
        0,
        6,
        len(tcp_header) + len(payload),
    )
    tcp_checksum = checksum(pseudo_header + tcp_header + payload)
    tcp_header = tcp_header[:16] + struct.pack("!H", tcp_checksum) + tcp_header[18:]

    return (
        ethernet_header(index)
        + ipv4_header(
            source_ip,
            destination_ip,
            6,
            len(tcp_header) + len(payload),
            index,
        )
        + tcp_header
        + payload
    )


def udp_frame(index: int, destination_port: int, payload: bytes) -> bytes:
    source_ip = socket.inet_aton(ip_address(10, index))
    destination_ip = socket.inet_aton(ip_address(172, index * 17 + 1))
    source_port = 1024 + index % 60000
    udp_header = struct.pack(
        "!HHHH",
        source_port,
        destination_port,
        8 + len(payload),
        0,
    )

    return (
        ethernet_header(index)
        + ipv4_header(
            source_ip,
            destination_ip,
            17,
            len(udp_header) + len(payload),
            index,
        )
        + udp_header
        + payload
    )


def tls_client_hello(hostname: str) -> bytes:
    host = hostname.encode("ascii")
    server_name = b"\x00" + struct.pack("!H", len(host)) + host
    server_name_list = struct.pack("!H", len(server_name)) + server_name
    sni_extension = (
        b"\x00\x00"
        + struct.pack("!H", len(server_name_list))
        + server_name_list
    )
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


def benchmark_frame(index: int) -> bytes:
    category = index % 10
    padding_size = PADDING_SIZES[(index // 10) % len(PADDING_SIZES)]
    padding = bytes((65 + index % 26,)) * padding_size

    if category < 4:
        host = HTTP_HOSTS[index % len(HTTP_HOSTS)]
        path = f"/item/{index}?query={index % 1009}"
        payload = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"X-Request-ID: {index}\r\n"
            "Connection: keep-alive\r\n"
            "\r\n"
        ).encode("ascii") + padding
        return tcp_frame(index, 80, payload)

    if category < 7:
        host = HTTPS_HOSTS[index % len(HTTPS_HOSTS)]
        payload = tls_client_hello(host) + padding
        return tcp_frame(index, 443, payload)

    if category < 9:
        payload = struct.pack("!I", index) + padding
        return tcp_frame(index, (22, 8080)[category - 7], payload)

    payload = struct.pack("!I", index) + padding
    return udp_frame(index, 53, payload)


def generate(output_path: Path, packet_count: int) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    global_header = struct.pack(
        "<IHHIIII",
        0xA1B2C3D4,
        2,
        4,
        0,
        0,
        65535,
        1,
    )
    packet_header = struct.Struct("<IIII")

    with output_path.open("wb", buffering=1024 * 1024) as output:
        output.write(global_header)
        for index in range(packet_count):
            frame = benchmark_frame(index)
            output.write(
                packet_header.pack(
                    index // 1_000_000,
                    index % 1_000_000,
                    len(frame),
                    len(frame),
                )
            )
            output.write(frame)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate diverse traffic for HyperDPI benchmarks"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/pcaps/traffic_benchmark.pcap"),
    )
    parser.add_argument("--packets", type=int, default=1_000_000)
    args = parser.parse_args()

    if args.packets <= 0:
        parser.error("--packets must be greater than zero")

    generate(args.output, args.packets)
    size_mb = args.output.stat().st_size / (1024 * 1024)
    print(
        f"Wrote {args.packets} packets to {args.output} "
        f"({size_mb:.1f} MiB)"
    )


if __name__ == "__main__":
    main()
