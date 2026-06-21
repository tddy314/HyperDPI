import struct
from pathlib import Path

from scapy.all import Ether, IP, Raw, TCP, wrpcap


def tls_client_hello(hostname: str) -> bytes:
    host = hostname.encode("ascii")

    server_name = b"\x00" + struct.pack("!H", len(host)) + host
    server_name_list = struct.pack("!H", len(server_name)) + server_name
    sni_extension = b"\x00\x00" + struct.pack(
        "!H", len(server_name_list)
    ) + server_name_list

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


def tcp_packet(src, dst, sport, dport, payload):
    return (
        Ether()
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, flags="PA", seq=1, ack=1)
        / Raw(load=payload)
    )


def main():
    packets = [
        tcp_packet(
            "10.0.0.1",
            "10.0.0.2",
            40001,
            80,
            b"GET /evil HTTP/1.1\r\nHost: malware.com\r\n\r\n",
        ),
        tcp_packet(
            "10.0.0.1",
            "10.0.0.2",
            40002,
            443,
            tls_client_hello("bad-gambling.net"),
        ),
        tcp_packet(
            "10.0.0.1",
            "10.0.0.2",
            40003,
            80,
            b"GET /ok HTTP/1.1\r\nHost: trusted-partner.com\r\n\r\n",
        ),
    ]

    output = Path("data/pcaps/traffic_test.pcap")
    output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output), packets)
    print(f"Wrote {len(packets)} packets to {output}")


if __name__ == "__main__":
    main()
