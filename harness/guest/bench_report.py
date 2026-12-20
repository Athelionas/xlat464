#!/usr/bin/env python3
"""Summarises raw benchmark records (JSON lines) into medians, written as
JSON and as a Markdown table relative to plain IPv6 routing."""

import json
import platform
import statistics
import sys
from collections import defaultdict

METRICS = [
    ("tcp_upload_1", "TCP upload, 1 stream (GSO)"),
    ("tcp_download_1", "TCP download, 1 stream (GSO)"),
    ("tcp_upload_4", "TCP upload, 4 streams (GSO)"),
    ("tcp_upload_1_no_offload", "TCP upload, 1 stream, no offloads"),
    ("udp_64b", "UDP 64-byte datagrams"),
    ("udp_1400b", "UDP 1400-byte datagrams"),
    ("latency_avg", "Flood-ping RTT (lower is better)"),
]
BASELINE = "ipv6-routing"


def main():
    raw_path, out_prefix, duration, repeats = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    samples = defaultdict(list)
    units = {}
    scenarios = []
    with open(raw_path) as raw:
        for line in raw:
            record = json.loads(line)
            if record["scenario"] not in scenarios:
                scenarios.append(record["scenario"])
            if record["value"] is not None:
                samples[(record["scenario"], record["metric"])].append(record["value"])
                units[record["metric"]] = record["unit"]

    medians = {
        f"{scenario}/{metric}": statistics.median(values)
        for (scenario, metric), values in samples.items()
    }
    summary = {
        "kernel": platform.release(),
        "duration_s": int(duration),
        "repeats": int(repeats),
        "units": units,
        "medians": medians,
        "samples": {f"{s}/{m}": v for (s, m), v in samples.items()},
    }
    with open(out_prefix + ".json", "w") as out:
        json.dump(summary, out, indent=2)

    lines = [
        f"# Benchmark ({platform.release()}, {repeats} × {duration} s, median)",
        "",
        "| Metric | " + " | ".join(scenarios) + " |",
        "|---|" + "---|" * len(scenarios),
    ]
    for metric, title in METRICS:
        unit = units.get(metric, "")
        base = medians.get(f"{BASELINE}/{metric}")
        cells = []
        for scenario in scenarios:
            value = medians.get(f"{scenario}/{metric}")
            if value is None:
                cells.append("failed")
            elif base and scenario != BASELINE:
                cells.append(f"{value:.3g} ({value / base:.0%})")
            else:
                cells.append(f"{value:.3g}")
        lines.append(f"| {title} [{unit}] | " + " | ".join(cells) + " |")
    lines += ["", f"Percentages are relative to {BASELINE}."]
    with open(out_prefix + ".md", "w") as out:
        out.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
