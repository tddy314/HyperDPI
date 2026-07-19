import argparse
import struct
from pathlib import Path

from generate_advanced_pcap import (
    fragmented_tcp_frames,
    tcp_frame,
    tls_client_hello,
)


PCAP_GLOBAL_HEADER = struct.pack(
    "<IHHIIII",
    0xA1B2C3D4,
    2,
    4,
    0,
    0,
    65535,
    1,
)
PCAP_PACKET_HEADER = struct.Struct("<IIII")
TCP_PSH_ACK = 0x18
TCP_FIN_PSH_ACK = 0x19


def ip_address(prefix: int, value: int) -> str:
    return (
        f"{prefix}.{(value >> 16) & 0xFF}."
        f"{(value >> 8) & 0xFF}.{value & 0xFF}"
    )


def cycle_frames(cycle: int, packet_index: int) -> list[bytes]:
    src = ip_address(10, cycle + 1)
    dst = ip_address(172, cycle * 17 + 1)
    port_base = 1024 + (cycle * 5) % 59000
    seq_base = (cycle * 8192) & 0xFFFFFFFF
    frames = []

    # HTTP request split across two TCP segments.
    http_a = b"GET /evil HTTP/1.1\r\nHost: "
    http_b = b"malware.com\r\nUser-Agent: advanced-benchmark\r\n\r\n"
    first = tcp_frame(
        packet_index,
        src,
        dst,
        port_base,
        80,
        seq_base + 1,
        http_a,
        TCP_PSH_ACK,
    )
    second = tcp_frame(
        packet_index + 1,
        src,
        dst,
        port_base,
        80,
        seq_base + 1 + len(http_a),
        http_b,
        TCP_FIN_PSH_ACK,
    )
    frames.extend((first, second))
    packet_index += 2

    # TLS ClientHello split across two TCP segments.
    tls = tls_client_hello("bad-gambling.net")
    split = len(tls) // 2
    frames.append(
        tcp_frame(
            packet_index,
            src,
            dst,
            port_base + 1,
            443,
            seq_base + 1024,
            tls[:split],
            TCP_PSH_ACK,
        )
    )
    frames.append(
        tcp_frame(
            packet_index + 1,
            src,
            dst,
            port_base + 1,
            443,
            seq_base + 1024 + split,
            tls[split:],
            TCP_FIN_PSH_ACK,
        )
    )
    packet_index += 2

    # One HTTP TCP segment fragmented at IPv4. This target is dropped.
    http_fragmented = (
        b"GET /frag-drop HTTP/1.1\r\nHost: malware.com\r\n\r\n"
        + bytes((65 + cycle % 26,)) * 2200
    )
    http_fragments = fragmented_tcp_frames(
        packet_index,
        src,
        dst,
        port_base + 2,
        80,
        seq_base + 2048,
        http_fragmented,
        56,
        TCP_FIN_PSH_ACK,
    )
    frames.extend(http_fragments)
    packet_index += len(http_fragments)

    # One TLS ClientHello fragmented at IPv4. This target is forwarded.
    tls_fragmented = (
        tls_client_hello("www.facebook.com")
        + bytes((97 + cycle % 26,)) * 2200
    )
    tls_fragments = fragmented_tcp_frames(
        packet_index,
        src,
        dst,
        port_base + 3,
        443,
        seq_base + 4096,
        tls_fragmented,
        48,
        TCP_FIN_PSH_ACK,
    )
    frames.extend(tls_fragments)
    packet_index += len(tls_fragments)

    # Direct parser path in advanced mode.
    frames.append(
        tcp_frame(
            packet_index,
            src,
            dst,
            port_base + 4,
            80,
            seq_base + 6144,
            b"GET /ok HTTP/1.1\r\nHost: trusted-partner.com\r\n\r\n",
            TCP_FIN_PSH_ACK,
        )
    )

    return frames


def generate(output_path: Path, packet_count: int) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    cycle = 0

    with output_path.open("wb", buffering=1024 * 1024) as output:
        output.write(PCAP_GLOBAL_HEADER)

        while written < packet_count:
            frames = cycle_frames(cycle, written + 1)

            for frame in frames:
                if written >= packet_count:
                    break

                output.write(
                    PCAP_PACKET_HEADER.pack(
                        written // 1_000_000,
                        written % 1_000_000,
                        len(frame),
                        len(frame),
                    )
                )
                output.write(frame)
                written += 1

            cycle += 1


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate mixed IP/TCP reassembly traffic for advanced benchmarks"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/pcaps/traffic_advanced_benchmark.pcap"),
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
