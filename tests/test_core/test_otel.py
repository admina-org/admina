# Copyright © 2025–2026 Stefano Noferi & Admina contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for domains.compliance.otel module."""

import os
import socket
import subprocess
import sys

import pytest

import admina
from admina.domains.compliance.otel import OTELGovernanceExporter

# Exports one span to the endpoint argv[1], in a process of its own: the
# OpenTelemetry tracer provider can be set once per process.
_EXPORT_ONE_SPAN = """
import sys
from opentelemetry import trace
from admina.domains.compliance.otel import OTELGovernanceExporter
exporter = OTELGovernanceExporter(endpoint=sys.argv[1])
exporter.trace_governance_decision(domain="d", action="ALLOW", risk_level="LOW", latency_us=1.0)
trace.get_tracer_provider().force_flush(5000)
"""
_TLS_RECORD = b"\x16\x03"
_H2_PREFACE = b"PRI * HTTP/2.0"


def _first_bytes(endpoint: str, **env: str) -> bytes:
    """The first bytes the exporter sends to a local socket. *endpoint* has
    ``{port}`` for the socket's port; *env* is added to a copy of the
    environment without its ``OTEL_*`` variables."""
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(20)
        port = server.getsockname()[1]
        child_env = {k: v for k, v in os.environ.items() if not k.startswith("OTEL_")}
        # The child imports the admina package under test.
        child_env["PYTHONPATH"] = os.path.dirname(os.path.dirname(admina.__file__))
        child_env.update({k: v.format(port=port) for k, v in env.items()})
        child = subprocess.Popen(
            [sys.executable, "-c", _EXPORT_ONE_SPAN, endpoint.format(port=port)],
            env=child_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(20)
                return conn.recv(16)
        finally:
            child.kill()
            child.wait()


@pytest.mark.parametrize(
    ("endpoint", "env", "start"),
    [
        ("http://127.0.0.1:{port}", {}, _H2_PREFACE),
        ("https://127.0.0.1:{port}", {}, _TLS_RECORD),
        # Without a scheme the OpenTelemetry SDK decides: TLS, unless
        # OTEL_EXPORTER_OTLP_INSECURE says otherwise.
        ("127.0.0.1:{port}", {}, _TLS_RECORD),
        ("127.0.0.1:{port}", {"OTEL_EXPORTER_OTLP_INSECURE": "true"}, _H2_PREFACE),
        # An empty OTEL_ENDPOINT leaves the endpoint to the SDK.
        ("", {"OTEL_EXPORTER_OTLP_ENDPOINT": "127.0.0.1:{port}"}, _TLS_RECORD),
    ],
)
def test_the_transport_follows_the_endpoint_and_the_sdk_settings(endpoint, env, start):
    pytest.importorskip("opentelemetry.exporter.otlp.proto.grpc")
    assert _first_bytes(endpoint, **env).startswith(start)


class TestOTELExporter:
    def test_init_without_otel_sdk(self):
        """Exporter should degrade gracefully if OTEL SDK isn't configured."""
        exporter = OTELGovernanceExporter(endpoint="http://nonexistent:4317")
        # Should not raise — either works or disables itself
        assert isinstance(exporter.enabled, bool)

    def test_trace_noop_when_disabled(self):
        """trace_governance_decision should be a no-op when OTEL is unavailable."""
        exporter = OTELGovernanceExporter.__new__(OTELGovernanceExporter)
        exporter._enabled = False
        exporter._tracer = None
        # Should not raise
        exporter.trace_governance_decision(
            domain="firewall", action="BLOCK", risk_level="HIGH", latency_us=14.0
        )

    def test_get_stats(self):
        exporter = OTELGovernanceExporter.__new__(OTELGovernanceExporter)
        exporter._enabled = False
        stats = exporter.get_stats()
        assert "enabled" in stats
