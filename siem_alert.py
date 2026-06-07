"""
siem_alert.py
Small SIEM/SOAR integration layer for the network anomaly detector.

The script can load the trained model, classify a network flow, and send an
alert to a syslog receiver or webhook when the flow is classified as an attack.
It can also format supplied alerts directly for integration testing.

Examples:
    python siem_alert.py --sample
    python siem_alert.py --sample --format json
    python siem_alert.py --predict-sample port_scan --format json
    python siem_alert.py --predict-json '{"duration": 1.8, ...}'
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
DEFAULT_MODEL_PATH = "model.joblib"
CLASS_NAMES = {0: "NORMAL", 1: "ATTACK"}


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
            "proto": 6,
            "ttl_mean": 64,
            "inter_arrival_time": 0.02,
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


def predict_flow(features: dict[str, Any], model_path: str) -> tuple[int, float]:
    """Load the trained pipeline and return its label and attack probability."""
    import joblib
    import pandas as pd

    from generate_data import FEATURES

    missing = [name for name in FEATURES if name not in features]
    if missing:
        raise ValueError(f"missing required features: {', '.join(missing)}")

    pipeline = joblib.load(model_path)
    sample = pd.DataFrame([{name: features[name] for name in FEATURES}])
    label = int(pipeline.predict(sample)[0])
    attack_probability = float(pipeline.predict_proba(sample)[0][1])
    return label, attack_probability


def alert_from_prediction(features: dict[str, Any], label: int, attack_probability: float) -> Alert | None:
    """Create an alert for attack predictions and suppress normal traffic."""
    if label == 0:
        return None

    severity = "critical" if attack_probability >= 0.95 else "high"
    attack_type = features.get("attack_type")
    message = "ML model classified network flow as an attack"
    if attack_type and attack_type != "normal":
        message = f"ML model detected suspected {str(attack_type).replace('_', ' ')}"

    return Alert(
        event_type="network.anomaly.detected",
        prediction=CLASS_NAMES[label],
        confidence=attack_probability,
        severity=severity,
        features=features,
        message=message,
    )


def prediction_sample(attack_type: str) -> dict[str, Any]:
    """Return one deterministic generated flow for a prediction demo."""
    from generate_data import FEATURES, generate_dataset

    dataset = generate_dataset()
    rows = dataset[dataset["attack_type"] == attack_type]
    if rows.empty:
        raise ValueError(f"no generated sample found for attack type: {attack_type}")

    row = rows.iloc[0]
    features = {name: row[name].item() if hasattr(row[name], "item") else row[name] for name in FEATURES}
    features["attack_type"] = attack_type
    return features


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
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--sample", action="store_true", help="Send a built-in sample alert.")
    source.add_argument("--predict-json", help="Classify a network flow supplied as a JSON object.")
    source.add_argument(
        "--predict-sample",
        choices=["normal", "port_scan", "ddos", "lateral_movement"],
        help="Classify one deterministic flow from the generated dataset.",
    )
    parser.add_argument("--model-path", default=DEFAULT_MODEL_PATH, help="Path to the trained joblib model.")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Local output format.")
    parser.add_argument("--syslog-host", help="UDP syslog receiver host, for example Wazuh manager IP.")
    parser.add_argument("--syslog-port", type=int, default=514, help="UDP syslog receiver port.")
    parser.add_argument("--webhook-url", help="HTTP webhook URL for SOAR-style integrations.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    try:
        if args.predict_json or args.predict_sample:
            features = (
                json.loads(args.predict_json)
                if args.predict_json
                else prediction_sample(args.predict_sample)
            )
            label, attack_probability = predict_flow(features, args.model_path)
            alert = alert_from_prediction(features, label, attack_probability)
            if alert is None:
                print(
                    json.dumps(
                        {
                            "prediction": CLASS_NAMES[label],
                            "attack_probability": round(attack_probability, 4),
                            "alert_sent": False,
                        },
                        indent=2,
                    )
                    if args.format == "json"
                    else f"[NORMAL] No alert sent (attack probability {attack_probability:.2f})"
                )
                return 0
        else:
            alert = sample_alert() if args.sample else alert_from_json(sys.stdin.read())
    except FileNotFoundError:
        print(f"ERROR: model not found: {args.model_path}. Run python train.py first.", file=sys.stderr)
        return 1
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        print(f"ERROR: invalid input: {exc}", file=sys.stderr)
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
