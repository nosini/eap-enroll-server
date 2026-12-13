# Protocol

The client's reference: how a phone gets its certificates. The protocol is
based on EST ([RFC 7030](https://www.rfc-editor.org/rfc/rfc7030), with the
[RFC 8951](https://www.rfc-editor.org/rfc/rfc8951) clarifications) over
HTTPS, with custom extensions (Bearer one-time codes, Android key
attestation, ML-DSA request signatures, and extra `wifi/` endpoints) so it
is not drop-in compatible with generic EST clients. It uses two labels:

- `device`: the device credential, a client certificate for this service
  only. Its key stays in the phone's keystore. A second keystore key, an
  ML-DSA key, belongs to each device credential and signs every request
  made with it (see [ML-DSA keys](#ml-dsa-keys-and-request-signatures)).
- `wifi`: the EAP-TLS client certificate. Every request uses a new key.

## Setup URI

The administrator runs `eap-enroll code` and shows the result as a QR
code:

```
eapenroll://setup?ca=<fingerprint>&code=<code>&url=<service URL>&v=1
```

Parameters may come in any order and are URL-encoded.

| Parameter | Value |
| --- | --- |
| `v` | `1`. Refuse other versions. |
| `url` | Base URL of the service, `https://host[:port]`, no path. |
| `ca` | Lowercase hex SHA-256 of the DER encoding of a CA certificate in the service's TLS chain (its issuing or root CA). The service always sends that certificate in its chain. The client uses the served certificate with this fingerprint as its only trust anchor for the service and verifies the rest of the chain and the host name against it. |
| `code` | One-time code: 32 characters of RFC 4648 base32 (`A-Z`, `2-7`). Valid for minutes, single use. |

## TLS

TLS 1.3 only. The server asks for a client certificate but doesn't
require one; requests without one fail on the endpoints that need it
(401).

A client certificate that is sent is verified in the TLS handshake:
one that has expired, or that isn't from the device CA, makes the
handshake fail with a TLS alert (`certificate_expired`, `unknown_ca` or
`bad_certificate`) before any HTTP answer. So:

- Offer the device credential only on the endpoints that need it, never
  on `cacerts` or `device/simpleenroll`. Otherwise a phone whose
  credential has expired can't even set itself up again with a new code.
- Check the credential's expiry before using it. An expired credential
  needs a new code, just like a 401; don't retry the handshake.

The server doesn't resume TLS sessions, so every new connection
presents the credential the phone holds now. A connection keeps the
client certificate of its handshake, though: after switching to a
renewed device credential (see
[Device credential renewal](#device-credential-renewal)), close the
HTTP client's pooled connections and drop its TLS session cache before
the next request.

## Endpoints

All paths are under `/.well-known/est/`.

| Request | Authentication | Body | Response |
| --- | --- | --- | --- |
| `GET wifi/cacerts` | none | | CA chain of the Wi-Fi certificates |
| `GET device/cacerts` | none | | CA chain of the device credentials |
| `POST device/simpleenroll` | `Authorization: Bearer <code>` | CSR for the keystore key | device credential + chain |
| `POST wifi/simpleenroll` | device credential | CSR for a new key | Wi-Fi certificate + chain |
| `POST device/simplereenroll` | device credential | CSR, same or new key | new device credential + chain |
| `POST wifi/confirm` | device credential | serial of the working Wi-Fi certificate | `204`, older Wi-Fi certificates revoked |
| `GET wifi/profile` | device credential | | Wi-Fi network settings (JSON) |

"Device credential" means the TLS client certificate and, for a
credential that has an ML-DSA key, an `ML-DSA-Signature` header made
with that key. `device/simpleenroll` and `device/simplereenroll` also
carry the new credential's ML-DSA key (`ML-DSA-Key`, `ML-DSA-Key-Proof`).

`wifi/simpleenroll` is used for the first Wi-Fi certificate and for every
renewal. This deviates from EST on purpose: the phone can't use the old
Wi-Fi key once Wi-Fi has it, so it authenticates with the device
credential instead.

### Requests

- `Content-Type: application/pkcs10` is required on the three CSR POSTs
  (`device/simpleenroll`, `wifi/simpleenroll`, `device/simplereenroll`);
  media type parameters are allowed, a second `Content-Type` header is
  not. Anything else is refused with `415 unsupported_media_type`, which
  uses up no code. On the two authenticated CSR POSTs it is checked after
  authentication, so a request that also fails authentication gets that
  error (for example `401 bad_signature`) instead. The body is the base64 of the DER CSR. Line breaks are allowed;
  `Content-Transfer-Encoding` is ignored. At most 16 KiB.
- `device/simpleenroll` takes exactly one `Authorization` header value;
  a request with more than one is answered like a missing bearer
  (`401 no_code`). Every `401` from `device/simpleenroll` carries
  `WWW-Authenticate: Bearer`.
- The CSR must be signed by its key (proof of possession).
- Keys: for `wifi`, EC on a curve the service lists in `wifi/profile`'s
  `wifi_key_curves` (P-384 if it doesn't send the field). For `device`:
  EC P-384, or EC P-256 only when it comes with an ML-DSA key and, if the
  service requires key attestation, is attested in StrongBox (StrongBox
  usually only has P-256; a TEE key should be P-384). A service that
  doesn't require ML-DSA keys still accepts P-256 without one.
- The service ignores the CSR's subject and extensions. It sets the
  subject to `CN=<username>` itself; device credentials also get the URI
  SAN `urn:uuid:<device ID>`.

### Responses

- `200`: `Content-Type: application/pkcs7-mime; smime-type=certs-only`,
  body the base64 (one line, no line breaks or trailing newline) of a
  DER PKCS#7 SignedData with
  no content and no signers. Certificate order: the issued certificate
  first, then its CA chain (issuing CA first). `cacerts` has only the
  chain.
- Errors have a short `text/plain` body meant for logs, not for parsing,
  and an `Enroll-Error` response header naming the reason: the same
  fixed code the service logs (`bad_code`, `user_disabled`,
  `credential_reuse`, `attestation_refused`, `bad_signature`,
  `rate_limited`, ...; shown
  in parentheses where it matters below). It tells refusals apart that
  share a status: only `device_disabled` and `credential_reuse` mean a
  disabled device; `user_disabled` clears up when the account is
  enabled again, and `attestation_refused` at a renewal leaves the
  current credential working.

| Status | Meaning | Client action |
| --- | --- | --- |
| 400 | Malformed body, bad CSR, wrong key type, missing/malformed key attestation when required (`bad_attestation`), or a missing, malformed or unproven new ML-DSA key (`bad_ml_dsa_key`) | Fix the request; don't retry as is |
| 401 | Missing, wrong, used or expired code; missing or unknown device credential (an expired one fails the TLS handshake, see [TLS](#tls)) | Setup needs a new code |
| 401 (`bad_signature`) | `ML-DSA-Signature` missing, malformed, or not valid for this request and connection with the credential's ML-DSA key | A bug or a lost ML-DSA key: don't retry as is; if it persists, setup needs a new code |
| 401 (`credential_superseded`) | The request came over a connection opened with a device credential that has since been replaced, or the credential was replaced while the request was handled | Close the connection and retry with the current credential |
| 403 | Device or user disabled, a superseded device credential was reused, or key attestation was refused (`attestation_refused`) | Stop; tell the user |
| 403 (`ml_dsa_key_required`) | The service requires an ML-DSA key and the request has none: an enrollment or renewal without `ML-DSA-Key`, a renewal without one for a credential that has one, or a credential without one | Stop; tell the user the phone or app can't make the required ML-DSA key |
| 413 | Body too large | Don't retry |
| 415 (`unsupported_media_type`) | A CSR POST without `Content-Type: application/pkcs10` | Fix the header and retry; no code was used up |
| 429 | Rate limited or too many certificates for this device; `Retry-After` in seconds | Wait at least that long |
| 502 | The certificate authority failed, or the key attestation status list is unavailable (`attestation_status_unavailable`) | Retry later |
| 500 | Other server error | Retry later |

`device/simpleenroll` checks, in this order, that the code is usable
(401 if it is missing, wrong, used or expired), the request body (400,
413), the new ML-DSA key and its proof (400, 403) and, if required, the
key attestations (400, 403, 502). None of
these use up the code, so the phone can fix the request and send it
again with the same code. Only then is the code used up: any answer
after that, success or not (403 `user_disabled`, 429, 502, 500), means
setup needs a new code. A 500 or 502 doesn't say whether the code got
that far; if retrying with it gets 401 `code_used`, it did.

Every endpoint that needs the device credential also checks that the
device's user is still enabled; a disabled user gets 403 on all of them.
These endpoints check the `ML-DSA-Signature` after the credential and
before anything else (401 `bad_signature`).

### Key attestation

The service can require Android hardware key attestation for the key in
a device credential, so the key is proven to have been generated in the
phone's TEE or StrongBox. The setup URI doesn't say whether this is
required. If it is, a `device/simpleenroll` or `device/simplereenroll`
without a usable attestation gets `400` with `bad_attestation`; the app
should then generate its key with an attestation challenge and retry
with the same code or credential. The service verifies the chain
offline. This is not Play Integrity and needs no Google API (except the
public revocation list); it works on stock Android and on
GrapheneOS, which reports `SelfSigned` verified boot with its own
verified-boot key; the service accepts `SelfSigned` only for OS keys it
has pinned. It may also refuse a phone whose security patch level is
too old (`403 attestation_refused`); updating the phone and retrying
with a new key fixes that.

On Android, the app generates the device key with the challenge and then
reads the certificate chain:

```java
KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(alias,
        KeyProperties.PURPOSE_SIGN)
    .setAttestationChallenge(challenge)
    // Optional. The server may require StrongBox; without that, fall
    // back to TEE if StrongBox is unavailable.
    .setIsStrongBoxBacked(true)
    .build();
// KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
//     .initialize(spec).generateKeyPair();

Certificate[] chain =
    keyStore.getCertificateChain(alias); // leaf first, then its issuers
```

The `Key-Attestation` request header is standard base64, without line
breaks, of the concatenated DER certificates of that chain (each
`getEncoded()`, leaf first). It must be the chain for the CSR's key. The
header is needed only when the service requires attestation; otherwise
it is ignored.

The ML-DSA key is attested the same way, with the same challenge, and
its chain is sent in `ML-DSA-Key` (see
[ML-DSA keys](#ml-dsa-keys-and-request-signatures)). It must be
generated in the TEE (StrongBox has no ML-DSA); a service that requires
StrongBox requires it only for the CSR's key. Both attestations must
come from the same phone and app: the same verified-boot key, boot state
and lock state, and the same attestation application ID.

The challenge is different per endpoint:

- `device/simpleenroll`: SHA-256 of the one-time code exactly as sent in
  `Authorization: Bearer`.
- `device/simplereenroll`: SHA-256 of the DER encoding of the device
  credential presented in TLS (the leaf certificate, not the code).

Android fixes the challenge when the key is generated. A renewal with
attestation therefore needs **new keys**, both generated with the hash of
the credential that is currently in use. The existing key cannot be
re-attested; using it, or using the old challenge, gets
`403 attestation_refused`. Generate the new key before sending the
renewal, keep using the old credential until the new one is stored, and
then switch to it as described under
[Device credential renewal](#device-credential-renewal).

If the service uses the public attestation revocation list, it refuses
attestation with `502 attestation_status_unavailable` while it has no
successfully fetched list, or when the last successful fetch is more
than seven days old. Retrying later is safe; a refused attestation does
not use up the one-time code.

### ML-DSA keys and request signatures

The device credential's key is EC, because Android's TLS stack can't
use ML-DSA for client certificates and StrongBox has no ML-DSA. So each
device credential has a second, post-quantum key: an ML-DSA-87 key the
app generates in the Android Keystore (TEE) with purpose SIGN and
`Digest.NONE` (`KeyProperties.KEY_ALGORITHM_ML_DSA_87`, Android 17 QPR1
and later). That key signs every request made with the credential, and
the signature is bound to the TLS connection. Forging the EC key alone
is then not enough to use a device credential.

Each device credential has its own ML-DSA key. A renewal sends a new
ML-DSA key with its CSR, and the renewed credential is used with that
new key only. The app keeps each credential and its ML-DSA key together
and deletes both together.

#### Registering the key

`device/simpleenroll` and `device/simplereenroll` carry two headers for
the new credential's ML-DSA key:

- `ML-DSA-Key`: standard base64, without line breaks, of the
  concatenated DER certificates of the key's Keystore chain
  (`keyStore.getCertificateChain(alias)`, leaf first), in the same
  format as `Key-Attestation`. The leaf's public key is the ML-DSA-87
  key; other parameter sets are refused. When the service requires key
  attestation, the chain is verified as an attestation chain (see
  [Key attestation](#key-attestation)); otherwise only the leaf's key
  is used, and a chain of just the leaf is enough. At most 16 KiB.
- `ML-DSA-Key-Proof`: a [request signature](#signing-a-request) made
  with the new key, proving the phone holds it.

A renewal's new ML-DSA key must differ from the current credential's.

A missing or malformed header, a key that isn't ML-DSA-87, or a proof
that doesn't verify gets `400 bad_ml_dsa_key`, unless the request has no
`ML-DSA-Key` at all and the service requires one, which gets
`403 ml_dsa_key_required`. Neither uses up the one-time code.

#### Signing a request

Every request authenticated with a device credential that has an ML-DSA
key carries `ML-DSA-Signature`: standard base64, without line breaks, of
the ML-DSA-87 signature (4627 bytes) made with that credential's key.
`ML-DSA-Key-Proof` is made the same way with the new key. On a renewal
both are present and sign the same message.

The signature is pure ML-DSA (FIPS 204, not HashML-DSA) with an empty
context string, over the concatenation of:

1. the 31 ASCII bytes `eap-enroll request signature v1` followed by
   one zero byte;
2. 32 bytes exported from this TLS connection
   ([RFC 8446, section 7.5](https://www.rfc-editor.org/rfc/rfc8446#section-7.5))
   with the label `EXPORTER-eap-enroll-request-signature` and an empty
   context;
3. SHA-256 of the DER encoding of the client certificate presented in
   this connection's handshake (the leaf only), or 32 zero bytes when
   none was presented (`device/simpleenroll`);
4. SHA-256 of the request body exactly as sent (for a CSR, the base64
   text, including any line breaks); for a request without a body,
   SHA-256 of the empty string;
5. the method, one space and the path, in ASCII, for example
   `POST /.well-known/est/wifi/simpleenroll`. The path is the endpoint's
   path as listed above, without a query string.

The exported value ties the signature to one TLS connection: it can't be
replayed on another connection, and a party that intercepts the
connection with a forged server certificate gets a different value than
the service. Several requests on the same connection each sign their own
method, path and body.

The service checks the signature after the TLS client certificate and
before anything else. A missing, malformed or wrong signature gets
`401 bad_signature`. The service does not disable the device for it,
but it logs it as a warning: a valid client certificate with a wrong
signature means a bug in the app or a forged EC key.

On Android, `android.net.ssl.SSLSockets.exportKeyingMaterial(socket,
label, new byte[0], 32)` returns the exported value once the handshake
has finished. The header has to be computed after the handshake and
before the request is written, which `HttpsURLConnection` doesn't allow
(it takes its headers before it connects); the app needs an HTTP client
that hands it the connected `SSLSocket` first.

#### Devices without an ML-DSA key

A device credential issued without an ML-DSA key (by an older app, or
on a phone that can't make one) sends no `ML-DSA-Signature`; any it
sends is ignored. A service that requires ML-DSA keys refuses such
credentials outright with `403 ml_dsa_key_required`; the phone then
needs a new code (and an app and Android version that can make the
key). A service that doesn't require them yet accepts them, and a
renewal may add an ML-DSA key: a phone that has such a credential and
can make an ML-DSA key should renew right away, before the service
starts requiring keys.

Once a device credential has an ML-DSA key, every request with it needs
`ML-DSA-Signature`, and every renewal needs a new ML-DSA key, whatever
the service's configuration.

### `wifi/confirm`

After the phone has connected to Wi-Fi with a new certificate, it sends
that certificate's serial number: `text/plain`, hex, with or without
colons, any case, at most 256 bytes. The service revokes the device's
Wi-Fi certificates that were issued before that one and answers `204`.
Repeating the request is harmless. `400` means the serial isn't a
current Wi-Fi certificate of this device (`unknown_serial`,
`revoked_serial`, or `expired_serial` when it expired before it was
confirmed): don't retry it, but request a new Wi-Fi certificate. `502`
means revoking failed (retry later).

Until the phone confirms, older Wi-Fi certificates stay valid, so a new
certificate that doesn't work never leaves the phone without Wi-Fi.

Reaching the service proves nothing about Wi-Fi (the phone may use
mobile data or a VPN), so the app must not confirm because a request
succeeded. Android tells the app when it connected through the app's own
network suggestion: `WifiManager.ACTION_WIFI_NETWORK_SUGGESTION_POST_CONNECTION`,
sent only for a suggestion built with `setIsAppInteractionRequired(true)`
and only to an app that may read scan results (precise location
permission, location on). Once the suggestion holds only the new
certificate, that broadcast means the new certificate worked; the
confirmation itself may then go over any network. Without the
permission, the app doesn't confirm, and older certificates simply
expire.

### `wifi/profile`

The network the certificates are for, so the app needs no manual
settings. `404` if the service has no profile configured.

```json
{
  "ssid": "Example Net",
  "server_domain": "radius.example.org",
  "server_ca_certificates": ["<base64 DER>"],
  "wifi_key_curves": ["P-521", "P-384"]
}
```

- `ssid`: the network name.
- `server_domain`: the RADIUS server's certificate name, for
  `WifiEnterpriseConfig.setDomainSuffixMatch()`.
- `server_ca_certificates`: the CA certificates that issued the RADIUS
  server's certificate, for `setCaCertificates()`. These aren't the
  `wifi/cacerts` certificates, which issued the client certificates.
- `wifi_key_curves`: the curves `wifi/simpleenroll` accepts for the Wi-Fi
  key, strongest first: `P-521`, `P-384` or both. The phone makes its key
  on the first one it can and fails with a clear error if it can't make
  any of them. A client that gets no such field (an older service) uses
  P-384. A P-521 key works only over TLS 1.3: in TLS 1.2 the RADIUS
  server checks the client key's curve against the client's supported
  groups, and Android offers no P-521 group. So a phone with a P-521 key
  sets the network's minimum TLS version to 1.3.

## Device credential renewal

The old device credential keeps working after `device/simplereenroll`
until the phone first authenticates with the new one; then the service
retires the older credentials of that device. So the phone must switch to
the new credential right after renewing and keep the old one until it
has.

Each renewal comes with new keys (the device key may be reused without
key attestation, the ML-DSA key never is). The renewed credential works
only together with the ML-DSA key sent with its renewal, so the phone
keeps the new keys of the renewal whose answer it stored and deletes
the others.

If a renewal fails or its answer is lost, the phone keeps the old
credential and simply renews again with it. Each renewal with the same
credential retires the credential the previous one issued if that was
never used, so the phone must only ever use the credential from the last
renewal answer it got.

Once the phone has stored the renewed credential it must never use the
old one again, and it must not send requests with the old credential
concurrently with the renewal. Using a superseded credential is treated
as a copied credential: the service disables the device, revokes its
certificates and answers 403. The device then needs a new code. The one
exception is a connection that was opened before the credential was
superseded, such as a pooled keep-alive or HTTP/2 connection: requests
on it get `401 credential_superseded` and the device stays enabled.
Close such connections when switching, as described under [TLS](#tls).

When a phone is set up again, disable its old device with
`eap-enroll disable` instead of leaving it to expire.

## Lifetimes

Set by the service (`wifi_ttl`, `device_ttl`, for example 60 days and
a year); read them from the issued certificates. Renew at about 2/3 of
the lifetime. When a
device credential expires or is revoked, the phone needs a new code.
