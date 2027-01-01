import argparse
import base64
import json
import os
import shutil
import ssl
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer

import yaml

VALID_ROLES = [ 'Administrator', 'Operator', 'ReadOnly', 'None' ]

def make_cert(host, cert_file, key_file):
    # Make a quick self-signed cert in the current folder so HTTPS works
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        key_file,
        "-out",
        cert_file,
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=" + host,
    ]
    subprocess.run(cmd, check=True, stderr=subprocess.DEVNULL)
    return cert_file, key_file

def validate_account(data):
    if "UserName" in data and (not isinstance(data["UserName"], str) or not data["UserName"]):
        raise ValueError("Username must be a non-empty string")

    if "RoleId" in data and (
        not isinstance(data["RoleId"], str) or data["RoleId"] not in VALID_ROLES
    ):
        raise ValueError("Invalid role")

    if "Enabled" in data and not isinstance(data["Enabled"], bool):
        raise ValueError("Enabled must be true or false")

def validate_users(users):
    if users is None:
        return

    if not isinstance(users, list) or len(users) > 16:
        raise ValueError("Users must be a list with at most 16 accounts")

    used_slots = []

    for user in users:
        if not isinstance(user, dict):
            raise TypeError("Each user must be a dict")

        if user.get("password") is None:
            raise ValueError("Each user must have a password")

        account = {"UserName": user.get("username")}

        if user.get("role") is not None:
            account["RoleId"] = user["role"]
        if user.get("enabled") is not None:
            account["Enabled"] = user["enabled"]

        validate_account(account)

        slot = user.get("slot")
        if slot is None:
            # Match the existing allocation order: 2–16, then 1.
            for candidate in list(range(2, 17)) + [1]:
                if candidate not in used_slots:
                    slot = candidate
                    break
        elif isinstance(slot, bool) or not isinstance(slot, int) or slot < 1 or slot > 16:
            raise ValueError("Slot must be an integer from 1 to 16")

        if slot in used_slots:
            raise ValueError(f"Slot {slot} is already in use")

        used_slots.append(slot)

class IdracHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Don't print every HTTP request line to the console
        pass

    def send_json(self, code, data):
        text = json.dumps(data)
        raw = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def check_login(self):
        auth = self.headers.get("Authorization")
        if auth is None:
            return None
        if not auth.startswith("Basic "):
            return None

        encoded_part = auth[6:]
        decoded_bytes = base64.b64decode(encoded_part)
        decoded_str = decoded_bytes.decode("utf-8")

        if ":" not in decoded_str:
            return None

        parts = decoded_str.split(":", 1)
        username = parts[0]
        password = parts[1]

        return self.server.emulator.find_user(username, password)

    def check_admin(self):
        user = self.check_login()
        if user is None:
            self.send_json(401, {})
            return False
        if user["RoleId"] != "Administrator":
            self.send_json(403, {})
            return False
        return True

    def read_body(self):
        length_str = self.headers.get("Content-Length", "0")
        length = int(length_str)
        body_bytes = self.rfile.read(length)
        try:
            body_str = body_bytes.decode("utf-8")
            data = json.loads(body_str)
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_json(400, {})
            return None
        if not isinstance(data, dict):
            self.send_json(400, {})
            return None
        return data

    def do_GET(self):
        emu = self.server.emulator

        # Strip query string and trailing slash manually
        path = self.path.split("?")[0]
        if path.endswith("/") and path != "/":
            path = path[:-1]

        if path == "/redfish/v1":
            self.send_json(200, {"Oem": {"Dell": {"ServiceTag": emu.service_tag}}})
        elif path == "/redfish/v1/Systems/System.Embedded.1":
            if emu.send_next_system_get_status:
                emu.send_next_system_get_status = False
                # Return this status before checking whether the caller is logged in.
                self.send_response(emu.next_system_get_status)
                self.end_headers()
                return

            user = self.check_login()
            if user is None:
                self.send_json(401, {})
            else:
                self.send_json(200, {"Id": "System.Embedded.1", "Name": "System"})
        elif path == "/redfish/v1/AccountService/Accounts":
            if not self.check_admin():
                return
            members = []
            for slot_num in emu.slots:
                members.append(emu.slots[slot_num])
            self.send_json(200, {"Members": members})
        elif path.startswith("/redfish/v1/AccountService/Accounts/"):
            if not self.check_admin():
                return
            slot_text = path[len("/redfish/v1/AccountService/Accounts/"):]
            if not slot_text.isdigit():
                self.send_json(404, {})
                return
            slot = int(slot_text)
            if slot not in emu.slots:
                self.send_json(404, {})
                return
            self.send_json(200, emu.slots[slot])
        else:
            self.send_json(404, {})

    def do_PATCH(self):
        emu = self.server.emulator
        if not self.check_admin():
            return

        # Expecting /redfish/v1/AccountService/Accounts/<number>
        prefix = "/redfish/v1/AccountService/Accounts/"
        path = self.path.split("?")[0]
        if path.endswith("/") and path != "/":
            path = path[:-1]
        if not path.startswith(prefix):
            self.send_json(404, {})
            return

        slot_str = path[len(prefix):]
        if not slot_str.isdigit():
            self.send_json(404, {})
            return

        slot = int(slot_str)
        if slot not in emu.slots or slot < 1 or slot > 16:
            self.send_json(404, {})
            return

        data = self.read_body()
        if data is None:
            return

        try:
            validate_account(data)
        except ValueError:
            self.send_json(400, {})
            return

        account = emu.slots[slot]
        old_name = account["UserName"]
        old_password = emu.passwords.get(slot)

        if "Password" in data and (
            not isinstance(data["Password"], str) or len(data["Password"]) < 8
        ):
            self.send_json(400, {})
            return

        if "UserName" in data:
            new_name = data["UserName"]
        else:
            new_name = old_name

        if not new_name:
            self.send_json(400, {})
            return

        # Make sure no other slot already uses this username
        for other_slot in emu.slots:
            if other_slot != slot and emu.slots[other_slot]["UserName"] == new_name:
                self.send_json(400, {})
                return

        password_changed = False
        new_password = old_password
        if "Password" in data:
            new_password = data["Password"]
            if len(new_password) < 8:
                self.send_json(400, {})
                return
            emu.passwords[slot] = new_password
            if new_password != old_password:
                password_changed = True

        if "RoleId" in data:
            account["RoleId"] = data["RoleId"]
        if "Enabled" in data:
            account["Enabled"] = data["Enabled"]

        account["UserName"] = new_name

        if emu.log_changes:
            if old_name == "" or old_name != new_name:
                print("[user-added] slot " + str(slot) + ": username=" + new_name + " password=" + str(new_password))
            elif password_changed:
                print("[password-changed] slot " + str(slot) + " (" + new_name + "): password=" + str(new_password))

        if emu.drop_account_patch_response:
            emu.drop_account_patch_response = False
            if emu.next_system_get_status is not None:
                emu.send_next_system_get_status = True
            # Save the update, but close the connection without sending its response.
            self.close_connection = True
            return

        self.send_json(200, account)

    def do_DELETE(self):
        emu = self.server.emulator
        if not self.check_admin():
            return
        prefix = "/redfish/v1/AccountService/Accounts/"
        path = self.path.split("?")[0]
        if path.endswith("/") and path != "/":
            path = path[:-1]
        if not path.startswith(prefix):
            self.send_json(404, {})
            return
        slot_text = path[len(prefix):]
        if not slot_text.isdigit():
            self.send_json(404, {})
            return
        slot = int(slot_text)
        if slot not in emu.slots:
            self.send_json(404, {})
            return
        account = emu.slots[slot]
        if account["UserName"] == "":
            self.send_json(404, {})
            return
        deleted_name = account["UserName"]
        emu.remove_user(slot)
        if emu.log_changes:
            print("[user-deleted] slot " + str(slot) + ": username=" + deleted_name)
        self.send_response(204)
        self.end_headers()

class FakeIdrac:
    def __init__(
        self, service_tag="ABC1234", port=8443, host="127.0.0.1",
        users=None, log_changes=False, use_ssl=True,
        tls_cert=None, tls_key=None,
        drop_account_patch_response=False, next_system_get_status=None,
    ):
        self.service_tag = service_tag
        self.passwords = {}
        self.slots = {}
        self.log_changes = log_changes
        self.use_ssl = use_ssl
        self.cert_dir = None
        self.drop_account_patch_response = drop_account_patch_response
        self.next_system_get_status = next_system_get_status
        # This turns on after a successful PATCH and off after the next system GET.
        self.send_next_system_get_status = False

        for i in range(1, 17):
            self.slots[i] = {
                "Id": str(i),
                "UserName": "",
                "RoleId": "None",
                "Enabled": False,
                "Password": None,
            }

        if users is None:
            self.add_user(2, "root", "Administrator", "calvin", True)
        else:
            used = []
            for u in users:
                if "slot" in u and u["slot"] is not None:
                    slot = int(u["slot"])
                else:
                    slot = self.get_free_slot(used)
                used.append(slot)

                if "role" in u and u["role"] is not None:
                    role = str(u["role"])
                else:
                    role = "Operator"

                if "enabled" in u and u["enabled"] is not None:
                    enabled = bool(u["enabled"])
                else:
                    enabled = True

                self.add_user(slot, str(u["username"]), role, str(u["password"]), enabled)


        if (tls_cert is None) != (tls_key is None):
            raise ValueError("tls_cert and tls_key must be provided together")
        if not use_ssl and tls_cert is not None:
            raise ValueError("tls_cert/tls_key cannot be used with use_ssl=False")


        self.server = HTTPServer((host, port), IdracHandler)
        self.server.emulator = self

        if self.use_ssl:
            try:
                if tls_cert is None:
                    self.cert_dir = tempfile.mkdtemp()
                    cert_file = os.path.join(self.cert_dir, "cert.pem")
                    key_file = os.path.join(self.cert_dir, "key.pem")
                    make_cert(host, cert_file, key_file)
                else:
                    # Fail nicely if tls_cert or tls_key don't exist
                    for label, path in (("tls_cert", tls_cert), ("tls_key", tls_key)):
                        if not os.path.isfile(path):
                            raise ValueError(f"{label} file does not exist: {path}")
                    cert_file = tls_cert
                    key_file = tls_key
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(cert_file, key_file)
                self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
                scheme = "https"
            except BaseException:
                self.server.server_close()
                if self.cert_dir:
                    shutil.rmtree(self.cert_dir, ignore_errors=True)
                    self.cert_dir = None
                raise
        else:
            scheme = "http"

        actual_port = self.server.server_address[1]
        self.url = scheme + "://" + host + ":" + str(actual_port)

    def get_free_slot(self, used):
        # Try slots 2 to 16 first, then slot 1
        order = list(range(2, 17)) + [1]
        for s in order:
            if s not in used:
                return s
        return None

    def print_users(self):
        print("Configured users:")
        for slot in range(1, 17):
            acct = self.slots[slot]
            if acct["UserName"] != "":
                pw = self.passwords.get(slot, "")
                print("  slot", slot, "username=" + acct["UserName"], "password=" + pw, "role=" + acct["RoleId"], "enabled=" + str(acct["Enabled"]))

    def add_user(self, slot, name, role="Operator", password="Passw0rd-123", enabled=True):
        old_name = self.slots[slot]["UserName"]
        old_pw = self.passwords.get(slot)

        self.slots[slot]["UserName"] = name
        self.slots[slot]["RoleId"] = role
        self.slots[slot]["Enabled"] = enabled
        self.passwords[slot] = password

        if self.log_changes and name != "":
            if old_name == "" or old_name != name:
                print("[user-added] slot " + str(slot) + ": username=" + name + " password=" + password)
            elif old_pw != password:
                print("[password-changed] slot " + str(slot) + " (" + name + "): password=" + password)

    def remove_user(self, slot):
        # Reset the slot, just like a local account that has been deleted.
        self.slots[slot]["UserName"] = ""
        self.slots[slot]["RoleId"] = "None"
        self.slots[slot]["Enabled"] = False
        self.passwords.pop(slot, None)

    def find_user(self, username, password):
        for slot in self.slots:
            acct = self.slots[slot]
            if acct["UserName"] == username and acct["Enabled"] is True and self.passwords.get(slot) == password:
                return acct
        return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1", help="host IP to bind to")
    parser.add_argument("--port", type=int, default=8443, help="port to bind to")
    parser.add_argument("--no-ssl", action="store_true", help="disable SSL")
    parser.add_argument("--print-credentials", action="store_true", help="print credentials on startup and every change (prints passwords in plaintext!)")
    parser.add_argument("--config", help="path of YAML config file to use")
    parser.add_argument("--service-tag", default=None, help="set service tag explicitly")
    parser.add_argument("--tls-cert", help="Server certificate PEM file")
    parser.add_argument("--tls-key", help="Private key PEM file")
    parser.add_argument(
        "--drop-account-patch-response",
        action="store_true",
        help="apply the first successful account PATCH, then close without a response",
    )
    parser.add_argument(
        "--next-system-get-status",
        type=int,
        choices=(403, 503),
        help="return this status on the first system GET after a dropped PATCH response",
    )
    args = parser.parse_args()

    if args.next_system_get_status is not None and not args.drop_account_patch_response:
        parser.error("--next-system-get-status requires --drop-account-patch-response")

    config_data = {}
    if args.config:
        with open(args.config, "r", encoding="utf-8") as f:
            config_data = yaml.safe_load(f) or {}

    if args.service_tag is not None:
        service_tag = args.service_tag
    elif "service_tag" in config_data and config_data["service_tag"] is not None:
        service_tag = str(config_data["service_tag"])
    else:
        service_tag = "ABC1234"

    if (args.tls_cert is None) != (args.tls_key is None):
        parser.error("--tls-cert and --tls-key must be provided together")
    if args.no_ssl and args.tls_cert is not None:
        parser.error("--tls-cert/--tls-key cannot be used with --no-ssl")

    users = config_data.get("users")

    try:
        validate_users(users)
        emu = FakeIdrac(
            service_tag=service_tag,
            port=args.port,
            host=args.host,
            users=users,
            log_changes=False,
            use_ssl=not args.no_ssl,
            tls_cert=args.tls_cert,
            tls_key=args.tls_key,
            drop_account_patch_response=args.drop_account_patch_response,
            next_system_get_status=args.next_system_get_status,
        )
    # Catch various failures: malformed PEM, failed openssl execution, etc.
    except (OSError, ssl.SSLError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(f"Could not initialize fake iDRAC: {exc}")

    print("Fake iDRAC running on", emu.url)
    print("Service tag:", emu.service_tag)
    print("Use SSL:", emu.use_ssl)
    if args.print_credentials:
        emu.print_users()
        emu.log_changes = True

    try:
        emu.server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server...")
    finally:
        emu.server.server_close()
        if emu.cert_dir:
            shutil.rmtree(emu.cert_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
