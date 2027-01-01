import base64
import http.client
import io
import json
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from unittest.mock import MagicMock

import pytest

import fake_idrac


def find_free_port():
    # Grab an open port for the test run; there's a small race window, which is fine locally.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_server(use_ssl=True, extra_args=None):
    port = find_free_port()
    command = [
        sys.executable, "fake_idrac.py",
        "--host", "127.0.0.1",
        "--port", str(port),
    ]
    if not use_ssl:
        command.append("--no-ssl")
    if extra_args:
        command.extend(extra_args)

    proc = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return port, proc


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


def patch_json(url, payload, username, password, skip_verify=False):
    context = None
    if url.startswith("https://"):
        if skip_verify:
            context = ssl._create_unverified_context()
        else:
            context = ssl.create_default_context()

    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    body = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=body,
        method="PATCH",
        headers={
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=2, context=context) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


def request_json(url, method, username, password, skip_verify=False):
    context = None
    if url.startswith("https://"):
        if skip_verify:
            context = ssl._create_unverified_context()
        else:
            context = ssl.create_default_context()
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    request = urllib.request.Request(
        url,
        method=method,
        headers={"Authorization": f"Basic {token}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=2, context=context) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


def _make_handler(raw_body: str):
    # Bypass BaseHTTPRequestHandler.__init__ so we can unit-test read_body() directly.
    handler = fake_idrac.IdracHandler.__new__(fake_idrac.IdracHandler)
    raw = raw_body.encode("utf-8")
    handler.rfile = io.BytesIO(raw)
    handler.headers = {"Content-Length": str(len(raw))}
    handler.send_json = MagicMock()
    return handler


@pytest.mark.parametrize("password_line", ["", "    password: null\n"])
def test_config_without_password_reports_error(tmp_path, password_line):
    config = tmp_path / "users.yaml"
    config.write_text(f"users:\n  - username: root\n{password_line}", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "fake_idrac.py", "--no-ssl", "--config", str(config)],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode != 0
    assert "Each user must have a password" in result.stderr
    assert "Traceback" not in result.stderr


def test_patch_illegal_slot_returns_404():
    port, proc = start_server()
    try:
        wait_for_port(port)

        url = f"https://127.0.0.1:{port}/redfish/v1/AccountService/Accounts/99"
        payload = {
            "UserName": "alice",
            "Password": "S3cretPass!",
            "RoleId": "Operator",
            "Enabled": True,
        }

        status, _ = patch_json(url, payload, "root", "calvin", skip_verify=True)
        assert status == 404

        # Check that the account list still only has the default user.
        accounts_url = f"https://127.0.0.1:{port}/redfish/v1/AccountService/Accounts"
        token = base64.b64encode(b"root:calvin").decode("ascii")
        req = urllib.request.Request(
            accounts_url,
            headers={"Authorization": f"Basic {token}"},
        )
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(req, timeout=2, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        usernames = [acct["UserName"] for acct in data["Members"] if acct["UserName"]]
        assert usernames == ["root"]
    finally:
        stop_process(proc)


def test_default_startup_speaks_https():
    port, proc = start_server()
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
    port, proc = start_server(use_ssl=False)
    try:
        wait_for_port(port)

        status, body = fetch(f"http://127.0.0.1:{port}/redfish/v1")
        assert status == 200
        assert "ABC1234" in body

        with pytest.raises((urllib.error.URLError, ssl.SSLError, OSError)):
            fetch(f"https://127.0.0.1:{port}/redfish/v1", skip_verify=True)
    finally:
        stop_process(proc)


@pytest.mark.parametrize(
    "payload",
    [
        # Non-string UserName
        {"UserName": 123},
        {"UserName": None},
        {"UserName": True},
        {"UserName": ["root"]},
        # Non-string Password
        {"Password": 12345678},
        {"Password": None},
        {"Password": False},
        {"Password": {"secret": "Passw0rd-123"}},
        # Invalid RoleId types
        {"RoleId": 123},
        {"RoleId": None},
        {"RoleId": True},
        {"RoleId": ["Administrator"]},
        {"RoleId": "Admin"},
        # Invalid Enabled types (must be bool)
        {"Enabled": "true"},
        {"Enabled": 1},
        {"Enabled": 0},
        {"Enabled": None},
    ],
)
def test_patch_account_rejects_invalid_field_types(payload):
    port, proc = start_server()
    try:
        wait_for_port(port)

        slot_url = f"https://127.0.0.1:{port}/redfish/v1/AccountService/Accounts/3"
        status, _ = patch_json(slot_url, payload, "root", "calvin", skip_verify=True)
        assert status == 400

        # Confirm slot 3 was not created or mutated.
        accounts_url = f"https://127.0.0.1:{port}/redfish/v1/AccountService/Accounts"
        token = base64.b64encode(b"root:calvin").decode("ascii")
        req = urllib.request.Request(
            accounts_url,
            headers={"Authorization": f"Basic {token}"},
        )
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(req, timeout=2, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        slot_3 = next(acct for acct in data["Members"] if acct["Id"] == "3")
        assert slot_3["UserName"] == ""
        assert slot_3["RoleId"] == "None"
        assert slot_3["Enabled"] is False
    finally:
        stop_process(proc)


@pytest.mark.parametrize("payload", ["[]", '["root"]', '"hello"', "123", "true", "null"])
def test_read_body_rejects_non_dict_json(payload):
    handler = _make_handler(payload)

    result = handler.read_body()

    assert result is None
    handler.send_json.assert_called_once_with(400, {})

def test_delete_account():
    port, proc = start_server(use_ssl=False)
    try:
        wait_for_port(port)
        account_url = f"http://127.0.0.1:{port}/redfish/v1/AccountService/Accounts/2"
        status, body = request_json(
            account_url, "DELETE", "root", "calvin", skip_verify=True
        )
        assert status == 204
        assert body == ""
    finally:
        stop_process(proc)
def test_delete_blank_slot_returns_404():
    port, proc = start_server(use_ssl=False)
    try:
        wait_for_port(port)
        account_url = f"http://127.0.0.1:{port}/redfish/v1/AccountService/Accounts/3"
        status, _ = request_json(
            account_url, "DELETE", "root", "calvin", skip_verify=True
        )
        assert status == 404
    finally:
        stop_process(proc)

def test_get_one_account_and_blank_slot():
    port, proc = start_server(use_ssl=False)
    try:
        wait_for_port(port)
        accounts_url = f"http://127.0.0.1:{port}/redfish/v1/AccountService/Accounts"
        account_url = accounts_url + "/2?details=true"
        status, body = request_json(account_url, "GET", "root", "calvin")
        assert status == 200
        account = json.loads(body)
        assert account["Id"] == "2"
        assert account["UserName"] == "root"
        assert account["RoleId"] == "Administrator"
        assert account["Password"] is None
        status, body = request_json(accounts_url + "/3/", "GET", "root", "calvin")
        assert status == 200
        assert json.loads(body)["UserName"] == ""
    finally:
        stop_process(proc)

def test_get_account_with_invalid_slot_returns_404():
    port, proc = start_server(use_ssl=False)
    try:
        wait_for_port(port)
        account_url = f"http://127.0.0.1:{port}/redfish/v1/AccountService/Accounts/99"
        status, _ = request_json(account_url, "GET", "root", "calvin")
        assert status == 404
    finally:
        stop_process(proc)


@pytest.mark.parametrize("next_status", [403, 503])
def test_patch_can_drop_response_and_set_next_system_get_status(next_status):
    port, proc = start_server(
        use_ssl=False,
        extra_args=[
            "--drop-account-patch-response",
            "--next-system-get-status",
            str(next_status),
        ],
    )
    try:
        wait_for_port(port)
        account_url = f"http://127.0.0.1:{port}/redfish/v1/AccountService/Accounts/2"
        new_account_url = f"http://127.0.0.1:{port}/redfish/v1/AccountService/Accounts/3"
        system_url = f"http://127.0.0.1:{port}/redfish/v1/Systems/System.Embedded.1"

        # A rejected PATCH should not use the one-time response drop.
        status, _ = patch_json(
            account_url, {"Password": "short"}, "root", "calvin"
        )
        assert status == 400

        # The server closes the connection, so the client gets no response.
        with pytest.raises(http.client.RemoteDisconnected):
            patch_json(
                new_account_url,
                {
                    "UserName": "alice",
                    "Password": "Secret-123",
                    "RoleId": "Operator",
                    "Enabled": True,
                },
                "root",
                "calvin",
            )

        # This request has no login details, so the injected status comes first.
        with pytest.raises(urllib.error.HTTPError) as error:
            fetch(system_url)
        assert error.value.code == next_status

        with pytest.raises(urllib.error.HTTPError) as error:
            fetch(system_url)
        assert error.value.code == 401

        status, body = request_json(
            system_url, "GET", "root", "calvin"
        )
        assert status == 200
        assert json.loads(body)["Id"] == "System.Embedded.1"

        status, body = request_json(
            new_account_url, "GET", "root", "calvin"
        )
        assert status == 200
        assert json.loads(body)["UserName"] == "alice"

        status, _ = patch_json(
            account_url, {"Enabled": True}, "root", "calvin"
        )
        assert status == 200
    finally:
        stop_process(proc)


def test_next_system_get_status_requires_dropped_patch_response_option():
    result = subprocess.run(
        [
            sys.executable,
            "fake_idrac.py",
            "--next-system-get-status",
            "403",
        ],
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 2
    assert (
        "--next-system-get-status requires --drop-account-patch-response"
        in result.stderr
    )
