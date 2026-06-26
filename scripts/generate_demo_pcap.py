#!/usr/bin/env python3
"""Generate a 5-scene synthetic attack PCAP for PacketSentry demo.

Scenes:
  1. Normal baseline (150 flows, ~450 packets) — seeds IF/ZScore baselines
  2. SQL injection (12 packets) — fires Gate 1 (Aho-Corasick)
  3. Port scan (100 SYN packets, 1 src → 100 dsts) — fires Gate 2
  4. DDoS SYN flood (150 SYN packets, 50 srcs → 1 victim) — fires Gate 2
  5. XSS payload (9 packets) — fires Gate 1

All IPs from RFC 5737 documentation ranges (192.0.2.x, 198.51.100.x).
Timestamps spaced so flow_timeout=5.0 triggers cleanly between scenes.

Usage:
    python scripts/generate_demo_pcap.py
    python scripts/generate_demo_pcap.py --out data/demo.pcap
"""
from __future__ import annotations

from pathlib import Path
import typer

app = typer.Typer()


@app.command()
def generate(
    out: Path = typer.Option(Path("data/demo.pcap"), "--out", "-o"),
) -> None:
    """Generate synthetic attack PCAP with 5 scenes for demo replay."""
    try:
        from scapy.all import Ether, IP, TCP, Raw, wrpcap, conf
    except ImportError:
        typer.echo("ERROR: pip install scapy", err=True)
        raise typer.Exit(1)

    conf.verb = 0  # suppress MAC/ARP warnings — synthetic IPs have no ARP

    out.parent.mkdir(parents=True, exist_ok=True)
    packets = []
    t = 0.0  # current timestamp (seconds)

    # Fixed MAC so scapy never does ARP resolution for synthetic IPs
    _FAKE_MAC = "02:00:00:00:00:01"

    def _pkt(
        src: str,
        dst: str,
        sport: int,
        dport: int,
        flags: str = "PA",
        payload: bytes = b"",
        dt: float = 0.05,
    ) -> object:
        nonlocal t
        t += dt
        pkt = Ether(src=_FAKE_MAC, dst=_FAKE_MAC) / IP(src=src, dst=dst) / TCP(
            sport=sport, dport=dport, flags=flags, seq=1000
        )
        if payload:
            pkt = pkt / Raw(load=payload)
        pkt.time = t
        return pkt

    # ── Scene 1: Normal baseline ──────────────────────────────────────────
    # 150 compact flows across diverse services — seeds ZScore + IsolationForest
    # baselines before attack scenes.  3 pkts each (SYN/SYN-ACK/ACK) so
    # flows remain in _active and are flushed first at end of replay,
    # guaranteeing the detectors see normal traffic before attacks.
    NORMAL_SRCS = [
        "192.0.2.10", "192.0.2.11", "192.0.2.12",
        "192.0.2.13", "192.0.2.14",
    ]
    NORMAL_DST = "192.0.2.1"
    NORMAL_PORTS = [
        80, 443, 53, 22, 8080, 25, 110, 143,
        3306, 5432, 8443, 21, 9200, 6379, 587, 993,
    ]
    for flow_i in range(150):
        src = NORMAL_SRCS[flow_i % len(NORMAL_SRCS)]
        sport = 49000 + flow_i
        dport = NORMAL_PORTS[flow_i % len(NORMAL_PORTS)]
        # Complete 3-way handshake: SYN → SYN-ACK → ACK+data
        packets.append(_pkt(src, NORMAL_DST, sport, dport, flags="S", dt=0.003))
        packets.append(_pkt(NORMAL_DST, src, dport, sport, flags="SA", dt=0.003))
        packets.append(_pkt(src, NORMAL_DST, sport, dport, flags="PA",
                            payload=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
                            dt=0.003))
        t += 0.05  # 50 ms between flow starts → 150 flows in ~8s PCAP time
    t += 6.0  # >5s gap separates baseline from attack scenes

    # ── Scene 2: SQL injection ─────────────────────────────────────────────
    ATTACKER = "198.51.100.50"
    VICTIM = "192.0.2.100"
    sqli_payloads = [
        b"POST /login HTTP/1.1\r\n\r\nuser=admin' OR 1=1--&pass=x",
        b"GET /search?q=UNION+SELECT+*+FROM+users HTTP/1.1\r\n\r\n",
        b"POST /api HTTP/1.1\r\n\r\n{\"id\": \"1; DROP TABLE users--\"}",
        b"GET /item?id=1+AND+1=1 HTTP/1.1\r\n\r\n",
    ]
    for i, payload in enumerate(sqli_payloads):
        for _ in range(3):
            packets.append(_pkt(ATTACKER, VICTIM, 54000 + i, 80, payload=payload))
    t += 6.0  # scene separator

    # ── Scene 3: Port scan (1 src → 100 dsts on port 22) ──────────────────
    SCANNER = "198.51.100.99"
    for port_i in range(100):
        target = f"192.0.2.{(port_i % 254) + 1}"
        packets.append(_pkt(SCANNER, target, 60000 + port_i, 22, flags="S", dt=0.01))
    t += 6.0  # scene separator

    # ── Scene 4: DDoS SYN flood (50 srcs → 1 victim port 80) ─────────────────
    # Pure SYN packets, no ACK/data — matches NSL-KDD neptune attack profile:
    #   flag_syn high, flag_ack=0, serror_rate=1.0 → XGBoost scores as neptune.
    DDOS_VICTIM = "192.0.2.200"
    for bot_i in range(50):
        bot_src = f"198.51.100.{(bot_i % 254) + 1}"
        for _ in range(3):
            packets.append(
                _pkt(bot_src, DDOS_VICTIM, 45000 + bot_i, 80,
                     flags="S", dt=0.02)
            )
    t += 6.0  # scene separator

    # ── Scene 5: XSS payload ───────────────────────────────────────────────
    XSS_ATTACKER = "198.51.100.77"
    xss_payloads = [
        b"GET /page?name=<script>alert(1)</script> HTTP/1.1\r\n\r\n",
        b"POST /comment HTTP/1.1\r\n\r\nbody=<img+onerror=alert(1)+src=x>",
        b"GET /profile?bio=javascript:void(0) HTTP/1.1\r\n\r\n",
    ]
    for i, payload in enumerate(xss_payloads):
        for _ in range(3):
            packets.append(_pkt(XSS_ATTACKER, VICTIM, 55000 + i, 80, payload=payload))

    wrpcap(str(out), packets)
    typer.echo(f"[OK] Wrote {len(packets)} packets to {out}")
    typer.echo("     Expected alerts: 4 (SQLi, port scan, DDoS, XSS)")
    typer.echo(f"     Run: packetsentry replay {out} --speed 0 --output json")


if __name__ == "__main__":
    app()
