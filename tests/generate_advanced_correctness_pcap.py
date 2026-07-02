from pathlib import Path

from generate_advanced_pcap import (
    fragmented_tcp_frames,
    tcp_frame,
    tls_client_hello,
    write_pcap,
)


def build_frames() -> list[bytes]:
    frames: list[bytes] = []
    index = 1

    frames.append(
        tcp_frame(
            index,
            "10.10.0.1",
            "10.20.0.1",
            40001,
            80,
            1000,
            b"GET /evil HTTP/1.1\r\nHost: malware.com\r\n\r\n",
        )
    )
    index += 1

    frames.append(
        tcp_frame(
            index,
            "10.10.0.2",
            "10.20.0.2",
            40002,
            80,
            2000,
            b"GET /ok HTTP/1.1\r\nHost: trusted-partner.com\r\n\r\n",
        )
    )
    index += 1

    frames.append(
        tcp_frame(
            index,
            "10.10.0.3",
            "10.20.0.3",
            40003,
            443,
            3000,
            tls_client_hello("bad-gambling.net"),
        )
    )
    index += 1

    http_a = b"GET /split HTTP/1.1\r\nHost: "
    http_b = b"malware.com\r\nUser-Agent: split\r\n\r\n"
    frames.append(
        tcp_frame(index, "10.10.0.4", "10.20.0.4", 40004, 80, 4000, http_a)
    )
    index += 1
    frames.append(
        tcp_frame(
            index,
            "10.10.0.4",
            "10.20.0.4",
            40004,
            80,
            4000 + len(http_a),
            http_b,
        )
    )
    index += 1

    tls = tls_client_hello("www.facebook.com")
    split = len(tls) // 2
    frames.append(
        tcp_frame(index, "10.10.0.5", "10.20.0.5", 40005, 443, 5000, tls[:split])
    )
    index += 1
    frames.append(
        tcp_frame(
            index,
            "10.10.0.5",
            "10.20.0.5",
            40005,
            443,
            5000 + split,
            tls[split:],
        )
    )
    index += 1

    frames.extend(
        fragmented_tcp_frames(
            index,
            "10.10.0.6",
            "10.20.0.6",
            40006,
            80,
            6000,
            b"GET /frag HTTP/1.1\r\nHost: malware.com\r\n\r\n",
            24,
        )
    )
    index += 2

    frames.append(
        tcp_frame(
            index,
            "10.10.0.7",
            "10.20.0.7",
            40007,
            80,
            7000,
            b"GET /neutral HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
    )

    return frames


def main() -> None:
    output = Path("data/pcaps/traffic_advanced_correctness.pcap")
    frames = build_frames()
    write_pcap(output, frames)
    print(f"Wrote {len(frames)} packets to {output}")


if __name__ == "__main__":
    main()
