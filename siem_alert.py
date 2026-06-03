"""
siem_alert.py
Small SIEM/SOAR integration layer for the network anomaly detector.

The script can format an alert locally, send it to a syslog receiver, or post it
to a webhook. It only uses the Python standard library so it is safe to run
before the final SIEM target is decided.

Examples:
    python siem_alert.py --sample
    python siem_alert.py --sample --format json
    python siem_alert.py --sample --syslog-host 127.0.0.1 --syslog-port 5514
    python siem_alert.py --sample --webhook-url http://localhost:8080/alert
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any


DEFAULT_SEVERITY = "medium"
DEFAULT_SOURCE = "ml-network-anomaly-detector"


@dataclass
class Alert:
    event_type: str
    prediction: str
    confidence: float
    severity: str = DEFAULT_SEVERITY
    source: str = DEFAULT_SOURCE
    timestamp: int = field(default_factory=lambda: int(time.time()))
    features: dict[str, Any] = field(default_factory=dict)
    message: str = "ML model flagged suspicious network flow"

    def as_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "source": self.source,
            "event_type": self.event_type,
            "severity": self.severity,
            "prediction": self.prediction,
            "confidence": round(self.confidence, 4),
            "message": self.message,
            "features": self.features,
        }


def sample_alert() -> Alert:
    return Alert(
        event_type="network.anomaly.detected",
        prediction="ATTACK",
        confidence=0.97,
        severity="high",
        features={
            "duration": 1.8,
            "src_bytes": 420,
            "dst_bytes": 40,
            "packet_count": 24,
            "packet_rate": 41.2,
            "distinct_ports": 180,
            "failed_conn_ratio": 0.88,
        },
        message="Potential port scan detected by ML classifier",
    )


def alert_from_json(payload: str) -> Alert:
    data = json.loads(payload)
    return Alert(
        event_type=data.get("event_type", "network.anomaly.detected"),
        prediction=data.get("prediction", "ATTACK"),
        confidence=float(data.get("confidence", 0.0)),
        severity=data.get("severity", DEFAULT_SEVERITY),
        source=data.get("source", DEFAULT_SOURCE),
        timestamp=int(data.get("timestamp", time.time())),
        features=data.get("features", {}),
        message=data.get("message", "ML model flagged suspicious network flow"),
    )


def format_syslog(alert: Alert) -> str:
    # PRI 134 = local0 facility + warning severity.
    return f"<134>{json.dumps(alert.as_dict(), ensure_ascii=False)}"


def send_syslog(alert: Alert, host: str, port: int) -> None:
    message = format_syslog(alert).encode("utf-8")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(message, (host, port))


def send_webhook(alert: Alert, url: str, timeout: float = 5.0) -> None:
    body = json.dumps(alert.as_dict()).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        response.read()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Send ML anomaly alerts to SIEM/SOAR targets.")
    parser.add_argument("--sample", action="store_true", help="Send a built-in sample alert.")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Local output format.")
    parser.add_argument("--syslog-host", help="UDP syslog receiver host, for example Wazuh manager IP.")
    parser.add_argument("--syslog-port", type=int, default=514, help="UDP syslog receiver port.")
    parser.add_argument("--webhook-url", help="HTTP webhook URL for SOAR-style integrations.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    try:
        alert = sample_alert() if args.sample else alert_from_json(sys.stdin.read())
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: invalid alert JSON: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(alert.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"[{alert.severity.upper()}] {alert.message}")
        print(f"prediction={alert.prediction} confidence={alert.confidence:.2f}")

    if args.syslog_host:
        send_syslog(alert, args.syslog_host, args.syslog_port)
        print(f"Sent syslog alert to {args.syslog_host}:{args.syslog_port}")

    if args.webhook_url:
        try:
            send_webhook(alert, args.webhook_url)
            print(f"Sent webhook alert to {args.webhook_url}")
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f"ERROR: webhook failed: {exc}", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
