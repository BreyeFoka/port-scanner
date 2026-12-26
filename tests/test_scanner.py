"""Test suite for SecureScanner."""
import pytest
from securescanner import SecurityScanner

def test_scanner_initialization():
    """Test scanner initialization with valid and invalid IPs."""
    # Valid IP
    scanner = SecurityScanner("127.0.0.1")
    assert scanner.target == "127.0.0.1"
    
    # Invalid IP
    with pytest.raises(ValueError):
        SecurityScanner("invalid.ip")

def test_validate_ip():
    """Test IP validation function."""
    scanner = SecurityScanner("127.0.0.1")
    assert scanner._validate_ip("127.0.0.1") is True
    assert scanner._validate_ip("192.168.1.1") is True
    assert scanner._validate_ip("256.256.256.256") is False
    assert scanner._validate_ip("invalid.ip") is False

def test_get_service_name():
    """Test service name resolution."""
    scanner = SecurityScanner("127.0.0.1")
    assert scanner.get_service_name(80) == "http"
    assert scanner.get_service_name(443) == "https"
    assert scanner.get_service_name(22) == "ssh"
    
def test_check_vulnerabilities():
    """Test vulnerability checking."""
    scanner = SecurityScanner("127.0.0.1")
    http_vulns = scanner.check_vulnerabilities(80)
    assert isinstance(http_vulns, list)
    assert len(http_vulns) > 0
    assert "SQL Injection" in http_vulns


# The tests below open real sockets on localhost.

import json
import socket
import subprocess
import sys
import threading
from pathlib import Path


def _listen(banner: bytes = b""):
    """Start a TCP server on a free localhost port that sends `banner` to each client."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen()

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                if banner:
                    conn.sendall(banner)

    threading.Thread(target=serve, daemon=True).start()
    return server, server.getsockname()[1]


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_scan_port_finds_open_port_and_banner(tmp_path):
    server, port = _listen(b"SSH-2.0-TestServer\r\n")
    try:
        scanner = SecurityScanner("127.0.0.1", str(tmp_path))
        scanner.rate_limit = 0
        scanner.scan_port(port)
    finally:
        server.close()
    assert len(scanner.open_ports) == 1
    found_port, _service, info = scanner.open_ports[0]
    assert found_port == port
    assert info["banner"].startswith("SSH-2.0-TestServer")


def test_scan_port_ignores_closed_port(tmp_path):
    scanner = SecurityScanner("127.0.0.1", str(tmp_path))
    scanner.rate_limit = 0
    scanner.scan_port(_free_port())
    assert scanner.open_ports == []


def test_scan_writes_reports_with_open_port(tmp_path):
    server, port = _listen()
    try:
        scanner = SecurityScanner("127.0.0.1", str(tmp_path))
        scanner.rate_limit = 0
        scanner.scan(port, port, num_threads=1)
    finally:
        server.close()
    report = json.loads((tmp_path / "security_report.json").read_text())
    assert [p["port"] for p in report["open_ports"]] == [port]
    assert (tmp_path / "security_report.csv").exists()


def test_scan_range_with_more_threads_than_ports_finishes(tmp_path):
    server, port = _listen()
    try:
        scanner = SecurityScanner("127.0.0.1", str(tmp_path))
        scanner.rate_limit = 0
        scanner.scan(port, port + 3, num_threads=50)
    finally:
        server.close()
    assert port in [p for p, _, _ in scanner.open_ports]


def test_import_does_not_create_log_file(tmp_path):
    subprocess.run([sys.executable, "-c", "import securescanner"], cwd=tmp_path, check=True)
    assert not (tmp_path / "security_scan.log").exists()


def test_cli_writes_log_and_reports_to_output_dir(tmp_path):
    out = tmp_path / "out"
    port = _free_port()
    result = subprocess.run(
        [sys.executable, "-m", "securescanner", "127.0.0.1", "-s", str(port), "-e", str(port), "-o", str(out)],
        cwd=tmp_path, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert (out / "security_scan.log").exists()
    assert (out / "security_report.json").exists()
    assert not (tmp_path / "security_scan.log").exists()
