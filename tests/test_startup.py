import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest


def find_free_port():
    # Grab an open port for the test run; there's a small race window, which is fine locally.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(port, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Server did not start listening on port {port}")


def fetch(url, skip_verify=False):
    context = None
    if url.startswith("https://"):
        if skip_verify:
            context = ssl._create_unverified_context()
        else:
            context = ssl.create_default_context()

    with urllib.request.urlopen(url, timeout=2, context=context) as response:
        return response.status, response.read().decode("utf-8")


def stop_process(proc):
    # Send SIGINT first so the server's KeyboardInterrupt cleanup runs when possible.
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def test_default_startup_speaks_https():
    port = find_free_port()
    proc = subprocess.Popen(
        [sys.executable, "fake_idrac.py", "--host", "127.0.0.1", "--port", str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        wait_for_port(port)

        status, body = fetch(f"https://127.0.0.1:{port}/redfish/v1", skip_verify=True)
        assert status == 200
        assert "ABC1234" in body

        with pytest.raises((urllib.error.URLError, OSError)):
            fetch(f"http://127.0.0.1:{port}/redfish/v1")
    finally:
        stop_process(proc)


def test_no_ssl_startup_speaks_http():
    port = find_free_port()
    proc = subprocess.Popen(
        [
            sys.executable,
            "fake_idrac.py",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--no-ssl",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        wait_for_port(port)

        status, body = fetch(f"http://127.0.0.1:{port}/redfish/v1")
        assert status == 200
        assert "ABC1234" in body

        with pytest.raises((urllib.error.URLError, ssl.SSLError, OSError)):
            fetch(f"https://127.0.0.1:{port}/redfish/v1", skip_verify=True)
    finally:
        stop_process(proc)
