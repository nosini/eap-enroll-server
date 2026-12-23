# eap-enroll-server

An EST-based ([RFC 7030](https://www.rfc-editor.org/rfc/rfc7030))
enrollment service that issues EAP-TLS client certificates for Wi-Fi from
an [OpenBao](https://openbao.org) PKI to phones, and lets them renew those
certificates. The protocol builds on EST's endpoints and payloads rather
than aiming for drop-in compatibility with generic EST clients. The phones
never hold an OpenBao credential: they enroll once with a one-time code
from a QR code and authenticate renewals with a device credential whose
key stays in their keystore.

- [docs/design.md](docs/design.md): trust model, checks, rate limits,
  logging.
- [docs/protocol.md](docs/protocol.md): the client's side (endpoints,
  encodings, setup URI).
- [docs/openbao.md](docs/openbao.md): mounts, roles and AppRole policy
  the service needs.
- [docs/releases.md](docs/releases.md): how releases are made and signed.

## Install

[Releases](https://github.com/nosini/eap-enroll-server/releases) have a
static binary for Linux on x86-64. Download
`eap-enroll-<version>-linux-amd64`, `SHA256SUMS` and the three `.sig` files
into one directory, check them and install the binary:

```sh
sudo install -m 0755 eap-enroll-<version>-linux-amd64 /usr/local/bin/eap-enroll
```

[Verifying a download](docs/releases.md#verifying-a-download) has the
commands for checking the signatures and where the binary was built.

To build it from source instead, with Go 1.27.3 or newer:

```sh
CGO_ENABLED=0 go build -trimpath -o eap-enroll ./cmd/eap-enroll
```

## Configure

Copy [config.example.json](config.example.json) and adjust it. Unknown
fields are errors.

| Field | Meaning |
| --- | --- |
| `listen` | Listen address. The service terminates TLS itself, because it needs the client certificate and the client's address. |
| `metrics_listen` | Optional loopback IP and port for Prometheus, for example `127.0.0.1:9400`. Empty or omitted disables it. |
| `public_url` | URL the phones use, `https://host[:port]`, without a path, trailing slash, query or `#`. |
| `tls_cert_file`, `tls_key_file` | Server certificate chain and key. The chain must include the `setup_ca_file` certificate. Changed files are picked up within a minute. |
| `setup_ca_file` | One CA certificate from the server's chain; its fingerprint goes into the QR code and the phone pins it. |
| `device_ca_file` | The device credential intermediate (`pki-enroll`) only, never the root it shares with other CAs. Self-signed certificates are refused. |
| `wifi_cacerts_file`, `device_cacerts_file` | PEM bundles served at `wifi/cacerts` and `device/cacerts`. |
| `database` | SQLite file. |
| `code_ttl` | Lifetime of one-time codes (default 15m, at most 24h). |
| `wifi_ttl`, `device_ttl` | Certificate lifetimes, sent to OpenBao verbatim as `ttl`. |
| `wifi_profile` | Optional: `ssid`, `server_domain` (RADIUS server certificate name) and `server_ca_file` (CA of the RADIUS server certificate), served at `wifi/profile`. |
| `wifi_key_curves` | Curves accepted for Wi-Fi keys: `P-384`, `P-521` or both (default `["P-384"]`). Sent to the phones in `wifi/profile`; a phone uses the strongest it can make. The RADIUS role must sign all of them. P-521 needs EAP-TLS 1.3 on the RADIUS server: phones with a P-521 key don't fall back to TLS 1.2. |
| `key_attestation` | Optional: require Android hardware key attestation for device credentials. `roots_file` (PEM, required; [deploy/attestation-roots.pem](deploy/attestation-roots.pem) holds Google's current roots), `status_url` (required: Google's public revocation list), `app_package` and `app_signing_certs` (required: the app and its signing certificates, hex SHA-256), `verified_boot_keys` (hex; the only OS keys accepted with `SelfSigned` boot, such as GrapheneOS's; `Verified` boot needs none), `max_patch_age` (optional Go duration, at least `744h`: the oldest security patch level accepted) and `require_strongbox` (for the device credential's EC key; the ML-DSA key is always in the TEE). Wi-Fi certificates are unaffected. |
| `require_ml_dsa_key` | Require every device credential to have an ML-DSA-87 key that signs its requests (default `false`). With `true`, phones whose app or Android version can't make the key can't enroll, and devices enrolled without one are refused at once and need a new code. Without it, devices that have a key still need it on every request. |
| `server_slh_dsa` | Optional, needs `wifi_profile`: the service's own SLH-DSA-SHA2-256f key, with which it proves itself to the phones (see [Server key](#server-key)). `key_file` is the active private key; `standby_key` (optional) is the fingerprint of the next one. Read at start. |
| `require_slh_dsa_key` | The same as `require_ml_dsa_key` for an SLH-DSA key (default `false`). Needs `server_slh_dsa`. Read [Requirements on enrolled phones](#requirements-on-enrolled-phones) first. |
| `require_pq_key_exchange` | Refuse connections whose key exchange has no ML-KEM (default `false`). Read [Requirements on enrolled phones](#requirements-on-enrolled-phones) first. |
| `openbao.*` | Address (`https://host[:port]`, optionally with a path; no user info, query or `#`), CA file (required: the only CA trusted for OpenBao), optional TLS server name, AppRole role ID and secret ID files, and the mounts, roles and KV path (defaults as in the example). |

[deploy/eap-enroll.service](deploy/eap-enroll.service) is an example
systemd unit.

## Prometheus

Set `"metrics_listen": "127.0.0.1:9400"` in the configuration. With the
example systemd unit, also uncomment `SocketBindAllow=ipv4:tcp:9400`.
After reloading the unit and restarting the service, check locally with

```sh
curl -fsS http://127.0.0.1:9400/metrics | promtool check metrics
```

[deploy/prometheus.yml](deploy/prometheus.yml) shows a local scrape and
loads [ten alert rules](deploy/eap-enroll.rules.yml). The metrics listener
uses HTTP without authentication. Any local process can read it. For
central monitoring, use a local collector with an authenticated, encrypted
connection to the monitoring system. Keep a separate HTTPS probe of
`/.well-known/est/device/cacerts` for availability and TLS expiry.

See [Metrics](docs/design.md#metrics) for what the counters and gauges
cover. Check the rules from the repository root with

```sh
promtool check config deploy/prometheus.yml
promtool test rules deploy/eap-enroll.rules.test.yml
```

## Server key

With `server_slh_dsa`, the setup link names the fingerprint of the
service's SLH-DSA key. The phones then send nothing, not even the setup
code, before the service has signed their connection with it. So a forged
TLS certificate isn't enough to pose as the service.

Create the active key on the server, and a standby key on another machine,
where its file stays offline:

```sh
sudo eap-enroll server-key -new /etc/eap-enroll/slh-dsa.pem
sudo chown root:eap-enroll /etc/eap-enroll/slh-dsa.pem
sudo chmod 0640 /etc/eap-enroll/slh-dsa.pem

# On the other machine; prints the fingerprint for standby_key:
eap-enroll server-key -new standby.pem
```

Without `-new`, the command prints the fingerprint of an existing file.
OpenSSL 3.5 key files (`openssl genpkey -algorithm SLH-DSA-SHA2-256f`)
work too.

To rotate, or at once when the active key may have leaked: create a new
standby key, install the old standby key as `key_file`, put the new
fingerprint in `standby_key` and restart the service. Phones fetch the
fingerprints with every Wi-Fi renewal, so leave at least one Wi-Fi
certificate lifetime between two planned rotations. A phone that missed
two rotations needs a new setup link, and so does every phone with a pin
if `server_slh_dsa` is removed or both keys are lost.

## Requirements on enrolled phones

`require_pq_key_exchange` and `require_slh_dsa_key` answer phones that
don't meet them with a 403. App version 0.8.0 takes every 403 with a
reason it doesn't know as "device disabled": it stops renewing until it
gets a new setup link, even if the setting is turned off again. So, in
this order:

1. Configure `server_slh_dsa`.
2. Update the app on all phones to a version that supports SLH-DSA.
3. Before `require_pq_key_exchange`: check that no phone still uses a key
   exchange without ML-KEM. Check `key_exchange` on authenticated
   requests. `CurveP384` and `CurveP521` have no ML-KEM.
4. Before `require_slh_dsa_key`: besides the update, every phone must have
   renewed to a device credential with an SLH-DSA key. The
   `enroll_device` and `reenroll_device` log lines show it as
   `slh_dsa_key`, which is `false` without one. A phone whose credential
   has no key when this is turned on needs a new setup link.

## Admin commands

All but `server-key` take `-config FILE`. They write their audit events to
standard error.

```sh
# One-time code for an enabled user, shown as a QR code:
eap-enroll code -config FILE -user alice -label "Pixel" | qrencode -t ansiutf8

# Devices with status and certificate expiry:
eap-enroll devices -config FILE

# Block a device now and revoke its certificates (rerun to retry after an
# OpenBao failure):
eap-enroll disable -config FILE DEVICE_ID

# Delete disabled devices whose certificates are all revoked or expired:
eap-enroll prune -config FILE
```

When a phone is set up again with a new code, disable its old device.
`prune` then removes it from the database; it keeps a disabled device
whose revocation didn't finish and says to rerun `disable`.
The service disables a device by itself when a superseded device
credential is used again (`credential_reuse` in the log); the phone then
needs a new code. Once either post-quantum key is required, an EC-only
credential is refused without disabling the device.

## Licence

[MPL-2.0](LICENSE).
