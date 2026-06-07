import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from siem_alert import (
    Alert,
    alert_from_prediction,
    format_syslog,
    sample_alert,
    send_syslog,
    send_webhook,
)


class WebhookHandler(BaseHTTPRequestHandler):
    payload = None

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        type(self).payload = json.loads(self.rfile.read(length))
        self.send_response(204)
        self.end_headers()

    def log_message(self, format, *args):
        return


class SiemAlertTests(unittest.TestCase):
    def test_attack_prediction_creates_high_severity_alert(self):
        features = {"attack_type": "port_scan", "distinct_ports": 12}

        alert = alert_from_prediction(features, label=1, attack_probability=0.91)

        self.assertIsNotNone(alert)
        self.assertEqual(alert.prediction, "ATTACK")
        self.assertEqual(alert.severity, "high")
        self.assertIn("port scan", alert.message)

    def test_high_confidence_attack_is_critical(self):
        alert = alert_from_prediction({}, label=1, attack_probability=0.98)

        self.assertEqual(alert.severity, "critical")

    def test_normal_prediction_is_suppressed(self):
        self.assertIsNone(alert_from_prediction({}, label=0, attack_probability=0.08))

    def test_syslog_payload_contains_structured_alert(self):
        message = format_syslog(sample_alert())
        payload = json.loads(message.removeprefix("<134>"))

        self.assertEqual(payload["prediction"], "ATTACK")
        self.assertEqual(payload["event_type"], "network.anomaly.detected")
        self.assertIn("features", payload)

    def test_alert_confidence_is_rounded(self):
        alert = Alert("event", "ATTACK", 0.987654)

        self.assertEqual(alert.as_dict()["confidence"], 0.9877)

    def test_syslog_alert_reaches_udp_receiver(self):
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(2)
        host, port = receiver.getsockname()

        try:
            send_syslog(sample_alert(), host, port)
            payload, _ = receiver.recvfrom(65535)
        finally:
            receiver.close()

        self.assertIn(b'"prediction": "ATTACK"', payload)

    def test_webhook_alert_reaches_http_receiver(self):
        server = HTTPServer(("127.0.0.1", 0), WebhookHandler)
        thread = threading.Thread(target=server.handle_request)
        thread.start()

        try:
            send_webhook(sample_alert(), f"http://127.0.0.1:{server.server_port}/alert")
        finally:
            thread.join(timeout=2)
            server.server_close()

        self.assertEqual(WebhookHandler.payload["prediction"], "ATTACK")


if __name__ == "__main__":
    unittest.main()
