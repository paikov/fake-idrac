# fake-idrac

A small Redfish mock for testing Dell iDRAC user-management scripts and tools without needing Dell hardware. It currently only implements a small slice of the API: service tag lookup and local user account slots.

## What It Does

- Exposes the Dell service tag at `/redfish/v1` and simulates 16 local account slots (`1`–`16`).
- Supports HTTP Basic auth, with admin-only access for listing and modifying accounts.
- Lets you pre-seed users and the service tag from a YAML file.
- Spins up HTTPS with a fresh self-signed cert on each run (or plain HTTP via `--no-ssl`).
- Supports custom TLS certificates and keys via `--tls-cert` and `--tls-key`.

## Requirements & Setup

- Python 3.10+
- `openssl` (for generating the self-signed HTTPS cert)

```bash
pip install -e .
pip install -e ".[dev]"   # adds pytest and ruff
```

## Usage

Run the installed entry point or `python fake_idrac.py` directly:

```bash
# Starts on https://127.0.0.1:8443 with default admin root / calvin
fake-idrac

# Load a YAML config and print initial accounts + credential changes
fake-idrac --config config/idrac.example.yaml --print-credentials

# Plain HTTP on port 8080
fake-idrac --no-ssl --port 8080
```

### CLI Flags

| Flag | Default | Notes |
|---|---|---|
| `--host` | `127.0.0.1` | Bind address |
| `--port` | `8443` | Bind port |
| `--no-ssl` | off | Use plain HTTP instead of HTTPS |
| `--print-credentials` | off | Print configured users on startup and log account adds/password changes |
| `--config PATH` | none | YAML file with `service_tag` and `users` |
| `--service-tag TAG` | `ABC1234` | Overrides `service_tag` from the YAML config |
| `--tls-cert PATH` | none | Server certificate PEM file |
| `--tls-key PATH` | none | Private key PEM file |
| `--drop-account-patch-response` | off | Apply the first successful account PATCH, then close the connection without responding |
| `--next-system-get-status 403\|503` | none | With `--drop-account-patch-response`, return this status for the first system GET after that PATCH |

A new self-signed cert is generated on every start, so pass `-k` / `--insecure` or disable TLS verification in your test client.

By default, account creations and password changes over the API are quiet. Pass `--print-credentials` if you want them printed to stdout. Keep in mind that this includes plaintext passwords, so only use it in local/test runs.

## Configuration

Example (`config/idrac.example.yaml`):

```yaml
service_tag: ABC1234
users:
  - username: root
    password: calvin
    role: Administrator
    enabled: true
  - username: monitor
    password: MonitorPassword123
    role: ReadOnly
    enabled: true
    slot: 5
```

- If `users` is omitted, it creates `root` / `calvin` (`Administrator`) in slot `2`.
- `slot` (`1`–`16`) is optional; if left out, it picks the first free slot from `2`–`16` and only falls back to `1` if all others are taken.
- `role` defaults to `Operator` and `enabled` defaults to `true`.

## Endpoints

All account endpoints require HTTP Basic auth with an enabled `Administrator` account.

| Method | Path | Auth | Behavior |
|---|---|---|---|
| `GET` | `/redfish/v1` | None | Returns `Oem.Dell.ServiceTag` |
| `GET` | `/redfish/v1/AccountService/Accounts` | Admin | Returns all 16 slots (`Password` is always `null`) |
| `GET` | `/redfish/v1/AccountService/Accounts/{slot}` | Admin | Returns one account slot |
| `PATCH` | `/redfish/v1/AccountService/Accounts/{slot}` | Admin | Updates `UserName`, `Password`, `RoleId`, or `Enabled` |
| `DELETE` | `/redfish/v1/AccountService/Accounts/{slot}` | Admin | Deletes an account from a slot |

Status codes to expect: `401` (missing/bad auth), `403` (not an admin), `404` (unknown path or slot), and `400` (blank or duplicate `UserName`, or password under 8 characters).

```bash
curl -k -u root:calvin https://127.0.0.1:8443/redfish/v1/AccountService/Accounts

curl -k -u root:calvin https://127.0.0.1:8443/redfish/v1/AccountService/Accounts/3

curl -k -u root:calvin -X PATCH \
  -d '{"UserName":"alice","Password":"S3cretPass!","RoleId":"Operator","Enabled":true}' \
  https://127.0.0.1:8443/redfish/v1/AccountService/Accounts/3

curl -k -u root:calvin -X DELETE \
  https://127.0.0.1:8443/redfish/v1/AccountService/Accounts/3
```
