"""Generate a TUI screenshot using Textual's headless pilot.

Populates the dashboard with synthetic data then exports SVG.
Run: python scripts/tui_screenshot.py
Output: docs/screenshot_tui.svg
"""

import asyncio
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from packetsentry.tui.dashboard import PacketSentryApp, StatsBar

FLOWS = [
    ("14:22:01", "192.168.1.105", "10.0.0.1",    "TCP", "48,320", "0.94 ⚠"),
    ("14:22:03", "10.10.0.55",    "192.168.1.1",  "TCP", "1,240",  "0.78 ⚠"),
    ("14:22:05", "172.16.0.3",    "8.8.8.8",      "UDP", "512",    "0.71 ⚠"),
    ("14:22:07", "192.168.0.20",  "10.0.0.50",    "TCP", "8,900",  "0.12  "),
    ("14:22:09", "10.1.0.88",     "172.16.5.1",   "TCP", "3,200",  "0.08  "),
    ("14:22:11", "192.168.1.42",  "8.8.4.4",      "UDP", "256",    "0.05  "),
    ("14:22:13", "10.0.2.15",     "93.184.216.34","TCP", "14,500", "0.15  "),
    ("14:22:15", "172.16.0.99",   "192.168.0.1",  "TCP", "640",    "0.03  "),
    ("14:22:17", "10.10.5.12",    "172.16.0.2",   "TCP", "2,048",  "0.06  "),
    ("14:22:19", "192.168.2.7",   "10.0.0.100",   "UDP", "128",    "0.02  "),
]

ALERTS = [
    ("CRITICAL", 0.94, "192.168.1.105", "10.0.0.1",   80),
    ("HIGH",     0.78, "10.10.0.55",    "192.168.1.1", 22),
    ("HIGH",     0.71, "172.16.0.3",    "8.8.8.8",     53),
]

OUT_PATH = os.path.join(os.path.dirname(__file__), "..", "docs", "screenshot_tui.svg")


async def main():
    app = PacketSentryApp()

    async with app.run_test(size=(160, 40)) as pilot:
        # Populate flow table
        for row in FLOWS:
            app.add_flow_row(*row)

        # Populate alert panel
        for sev, conf, src, dst, port in ALERTS:
            app.add_alert(sev, conf, src, dst, port)

        # Set stats bar
        bar = app.query_one("#stats-bar", StatsBar)
        bar.packets = 48_203
        bar.flows = 1_247
        bar.alerts = 3
        bar.pps = 214.0

        # Let widgets render
        await pilot.pause(0.3)

        # Export SVG screenshot
        svg = app.export_screenshot()

    out = os.path.abspath(OUT_PATH)
    with open(out, "w", encoding="utf-8") as f:
        f.write(svg)
    print(f"Screenshot saved: {out}")


if __name__ == "__main__":
    asyncio.run(main())
