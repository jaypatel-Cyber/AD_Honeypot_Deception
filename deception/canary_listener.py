#!/usr/bin/env python3
# Author: Jay Patel
# canary_listener.py
# Lightweight HTTP server that receives canary token callbacks.
# When a planted canary file (LNK, PDF, doc) is opened, it calls back to this server.
# The server logs the hit, enriches it with GeoIP context, and fires a webhook alert.
#
# MITRE ATT&CK: T1083 (File and Directory Discovery), T1135 (Network Share Discovery)
# Usage: python canary_listener.py [--port 8888] [--bind 0.0.0.0]

import json
import logging
import os
import sys
import argparse
import socket
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from typing import Optional

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
log = logging.getLogger(__name__)

CANARY_LOG_PATH: str = os.environ.get(
    "CANARY_LOG_PATH",
    os.path.join(os.path.dirname(__file__), "..", "sample_data", "canary_hits.jsonl")
)

# Token registry — maps token ID to metadata about what was planted
_token_registry: dict[str, dict] = {}


def load_token_registry() -> None:
    """Load known tokens from the canary deployment record."""
    record_path = r"C:\ProgramData\DeceptionTech\canary_tokens.json"
    if not os.path.exists(record_path):
        # Use sample data for non-Windows/demo environments
        record_path = os.path.join(
            os.path.dirname(__file__), "..", "sample_data", "canary_hit.json"
        )

    try:
        with open(record_path) as f:
            tokens = json.load(f)
        if isinstance(tokens, list):
            for t in tokens:
                _token_registry[t.get("token_id", "")] = t
        log.info("[+] Loaded %d tokens from registry", len(_token_registry))
    except (OSError, json.JSONDecodeError):
        log.info("[*] No token registry found — operating in unauthenticated catch-all mode")


def dispatch_alert(alert: dict) -> None:
    """Fire alert via webhook_alerter in a background thread."""
    def _send() -> None:
        try:
            sys.path.insert(0, os.path.dirname(__file__))
            from webhook_alerter import send_alert  # type: ignore
            send_alert(alert)
        except ImportError:
            log.error("webhook_alerter not found")

    Thread(target=_send, daemon=True).start()


def log_canary_hit(hit: dict) -> None:
    """Append canary hit to JSONL log."""
    log_dir = os.path.dirname(CANARY_LOG_PATH)
    if log_dir and not os.path.exists(log_dir):
        os.makedirs(log_dir, exist_ok=True)

    try:
        with open(CANARY_LOG_PATH, "a") as f:
            f.write(json.dumps(hit) + "\n")
    except OSError as exc:
        log.error("Failed to write canary log: %s", exc)


class CanaryRequestHandler(BaseHTTPRequestHandler):
    """Handles incoming canary token callbacks."""

    def log_message(self, fmt: str, *args) -> None:
        # Suppress default HTTP server output; we handle our own logging
        pass

    def do_GET(self) -> None:
        self._handle_canary_hit()

    def do_POST(self) -> None:
        self._handle_canary_hit()

    def _handle_canary_hit(self) -> None:
        parsed   = urllib.parse.urlparse(self.path)
        params   = urllib.parse.parse_qs(parsed.query)
        src_ip   = self.client_address[0]
        src_port = self.client_address[1]

        token_id  = params.get("token", ["unknown"])[0]
        file_name = params.get("file",  ["unknown"])[0]
        hit_type  = params.get("type",  ["canary_file_access"])[0]

        # Look up registered token
        token_meta = _token_registry.get(token_id, {})

        hit = {
            "type":            hit_type,
            "severity":        "high",
            "token_id":        token_id,
            "file":            file_name or token_meta.get("file", "unknown"),
            "source_ip":       src_ip,
            "source_port":     src_port,
            "source_host":     self._resolve_hostname(src_ip),
            "mitre_technique": token_meta.get("mitre", "T1083"),
            "path":            parsed.path,
            "timestamp":       datetime.now(timezone.utc).isoformat(),
            "user_agent":      self.headers.get("User-Agent", ""),
            "token_meta":      token_meta,
            "raw": {
                "method":  self.command,
                "path":    self.path,
                "headers": dict(self.headers),
            }
        }

        log.warning(
            "[!!] CANARY HIT: ip=%-15s  file=%-35s  token=%s",
            src_ip, file_name, token_id[:8]
        )

        log_canary_hit(hit)
        dispatch_alert(hit)

        # Return 200 + transparent 1px GIF so LNK/doc callbacks don't fail visibly
        self.send_response(200)
        self.send_header("Content-Type", "image/gif")
        self.send_header("Content-Length", "43")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(
            b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00"
            b"!\xf9\x04\x00\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01"
            b"\x00\x00\x02\x02D\x01\x00;"
        )

    def _resolve_hostname(self, ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except socket.herror:
            return ip


def run_server(host: str, port: int) -> None:
    load_token_registry()

    server = HTTPServer((host, port), CanaryRequestHandler)
    log.info("[*] Canary listener started on http://%s:%d", host, port)
    log.info("[*] Hit log: %s", CANARY_LOG_PATH)
    log.info("[*] Waiting for canary token callbacks... (Ctrl+C to stop)")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("[*] Canary listener stopped")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Canary Token HTTP Listener")
    parser.add_argument("--port",  type=int, default=int(os.environ.get("CANARY_PORT", "8888")),
                        help="Port to listen on (default: 8888)")
    parser.add_argument("--bind",  type=str, default="0.0.0.0",
                        help="Bind address (default: 0.0.0.0)")
    args = parser.parse_args()

    run_server(args.bind, args.port)


if __name__ == "__main__":
    main()
