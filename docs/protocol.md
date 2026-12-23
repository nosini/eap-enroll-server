# Protocol

The client's reference: how a phone gets its certificates. The protocol is
based on EST ([RFC 7030](https://www.rfc-editor.org/rfc/rfc7030), with the
[RFC 8951](https://www.rfc-editor.org/rfc/rfc8951) clarifications) over
HTTPS, with custom extensions (Bearer one-time codes, Android key
attestation, ML-DSA and SLH-DSA request signatures, a signed server proof,
and extra `wifi/` endpoints) so it is not drop-in compatible with generic
EST clients. It uses two labels:

- `device`: the device credential, a client certificate for this service
  only. Its key stays in the phone's keystore. Two more keys belong to
  each device credential and sign every request made with it: a second
  keystore key, for ML-DSA (see
  [ML-DSA keys](#ml-dsa-keys-and-request-signatures)), and a software
  key, for SLH-DSA (see [SLH-DSA keys](#slh-dsa-keys)).
- `wifi`: the EAP-TLS client certificate. Every request uses a new key.

## Setup URI

The administrator runs `eap-enroll code` and shows the result as a QR
code:

```
eapenroll://setup?ca=<fingerprint>&code=<code>&slh=<fingerprint>&url=<service URL>&v=1
```

Parameters may come in any order and are URL-encoded. Unknown ones are
ignored.

| Parameter | Value |
| --- | --- |
| `v` | `1`. Refuse other versions. |
| `url` | Base URL of the service, `https://host[:port]`, no path. |
| `ca` | Lowercase hex SHA-256 of the DER encoding of a CA certificate in the service's TLS chain (its issuing or root CA). The service always sends that certificate in its chain. The client uses the served certificate with this fingerprint as its only trust anchor for the service and verifies the rest of the chain and the host name against it. |
| `code` | One-time code: 32 characters of RFC 4648 base32 (`A-Z`, `2-7`). Valid for minutes, single use. |
| `slh` | Lowercase hex SHA-256 of the service's 64-byte SLH-DSA public key. The app pins it and sends the code only over a connection with a [server proof](#server-proof) by that key. Absent if the service has no such key. Refuse a link with a malformed value. |

## TLS

TLS 1.3 and HTTP/1.1 only. The server asks for a client certificate but
doesn't require one; requests without one fail on the endpoints that
need it (401).

The server's key exchange groups are `X25519MLKEM768`,
`SecP384r1MLKEM1024`, P-384 and P-521. It can be set to refuse
connections that used one of the last two, which have no ML-KEM: every
request on such a connection, `server/proof` included, then gets
`403 pq_key_exchange_required` before anything else is checked. That
uses up no code and says nothing about the device or its credential.

A client certificate that is sent is verified in the TLS handshake:
one that has expired, or that isn't from the device CA, makes the
handshake fail with a TLS alert (`certificate_expired`, `unknown_ca` or
`bad_certificate`) before any HTTP answer. So:

- Offer the device credential only on the endpoints that need it, never
  on `cacerts` or `device/simpleenroll`. Otherwise a phone whose
  credential has expired can't even set itself up again with a new code.
- Check the credential's expiry before using it. An expired credential
  needs a new code; don't try the handshake.
- Don't conclude anything from the alert itself. It comes before the
  [server proof](#server-proof), so any server can send it. Only the
  credential's own expiry date says that it has expired.

The server doesn't resume TLS sessions, so every new connection
presents the credential the phone holds now. A connection keeps the
client certificate of its handshake, though: after switching to a
renewed device credential (see
[Device credential renewal](#device-credential-renewal)), close the
HTTP client's pooled connections and drop its TLS session cache before
the next request.

## Server proof

The TLS certificate proves the service with elliptic curves (or RSA)
only. So the service also has an SLH-DSA-SHA2-256f key pair, and signs a
value of each connection with it. A phone that has the key pinned sends
nothing but the proof request before that signature has verified: no
code, no CSR and no other request.

### Request and answer

`POST server/proof`, with `Content-Length: 0` and without
authentication. The answer is `200` with
`Content-Type: application/octet-stream` and exactly 49,920 bytes:

1. the service's SLH-DSA public key, 64 bytes (`PK.seed`, then
   `PK.root`);
2. its signature, 49,856 bytes, over the
   [version 2 message](#signed-message-version-2) with purpose `server`.

The app checks that the SHA-256 of the public key is one of its pins,
and that the signature verifies with that key over the message the app
built itself: from its own end of the connection and the server
certificate it received in the handshake. Signatures are randomised, so
every answer is different.

One proof covers its connection, in both directions, until it closes.
More requests may follow on the same connection, each after the previous
answer.

- The service keeps the connection open after a proof. It closes a
  connection on which no new request starts for 30 seconds, so the app
  makes its new keys before it connects.
- The answer doesn't depend on the client certificate. A disabled
  device or a superseded credential also gets a proof; the refusal is
  the answer to the next request. A proof request doesn't count as using
  the credential: it doesn't retire an older one, and it isn't reuse of
  a superseded one.
- Each proof costs the service a signature, so proofs are limited per
  client address (`429 rate_limited`) and in number at the same time
  (`503 busy`). The limit leaves room for setting up a phone with one
  connection per request.
- A request with a body gets `413`. A service without an SLH-DSA key
  answers `404`.

### Rules for the app

These hold for every connection of an app that has at least one pin, also
for the endpoints without authentication. During setup, the pin is the
one from the setup link (see [Pins](#pins)).

- **Same connection.** The proof and the requests after it use the same
  `SSLSocket`. If that closes, or the proof's answer has
  `Connection: close`, the next request isn't sent. A new connection
  starts with a new proof. Nothing may reconnect silently, and nothing is
  sent ahead of the verified proof (no pipelining).
- **Nothing before the proof is final.** Until the proof has verified,
  every answer comes from an unknown server: any status, such as a bare
  403, `pq_key_exchange_required`, 404 or 429; a wrong or malformed
  signature; a key that isn't pinned; a TLS alert. The app logs it, keeps
  its credential, keys and schedule, and tries again later. It uses its
  own waiting time, not the answer's `Retry-After`. It never marks the
  phone as disabled, stops renewing or deletes anything because of such
  an answer. If this goes on, the app's warning about the approaching
  expiry tells the user.
- **No way around it.** An app with a pin never goes on without a proof,
  also when the service answers 404 to `server/proof`.
- During setup, the code hasn't been sent yet at this point, so the same
  link can be tried again.
- Only on a proven connection do answers have the meanings listed under
  [Responses](#responses).

An app without a pin relies on the TLS certificate alone and takes the
listed meanings as they are, until it has pins. It sends `server/proof`
only to check its first pins, as described under [Pins](#pins).

### Pins

- **Setup:** the link's `slh` value is the only pin for the setup's own
  connections, from the first one. It replaces the pins of an earlier
  enrollment only when the new device credential is stored. If the setup
  fails before that, the earlier enrollment keeps its pins. After a setup
  with a link without `slh`, the app has no pin.
- **Updates:** `wifi/profile` lists the service's current fingerprints in
  `server_slh_dsa_keys`: the active key's, and usually that of a standby
  key whose private half is kept offline. The app replaces its pins with
  that list each time it gets one, but only from a proven connection, and
  only if the list contains the key that proved this connection. If it
  doesn't, the app keeps its pins and logs that. A proof by any pinned
  key is accepted. The app fetches `wifi/profile` at least with every
  Wi-Fi renewal.
- **First pins of an enrolled phone:** an app with a credential but no
  pin takes the list from `wifi/profile` over a connection without a
  proof. It then sends `server/proof` on the same connection, and stores
  the list as its pins only if the proof verifies with a key in the
  list. If not, it still has no pin, logs that, and tries again with the
  next `wifi/profile`. Once it has pins, it needs a proof on every
  connection.
- A profile whose list is absent, empty or malformed doesn't change the
  pins. An app that has pins never goes back to having none, except by a
  new setup.

To rotate, the service makes the standby key active and lists a new
standby key. Phones that have fetched the list since the previous
rotation follow by themselves. A phone that missed two rotations no
longer has a valid pin and needs a new setup link.

## Endpoints

All paths are under `/.well-known/est/`.

| Request | Authentication | Body | Response |
| --- | --- | --- | --- |
| `POST server/proof` | none | | the service's SLH-DSA key and signature (see [Server proof](#server-proof)) |
| `GET wifi/cacerts` | none | | CA chain of the Wi-Fi certificates |
| `GET device/cacerts` | none | | CA chain of the device credentials |
| `POST device/simpleenroll` | `Authorization: Bearer <code>` | CSR for the keystore key | device credential + chain |
| `POST wifi/simpleenroll` | device credential | CSR for a new key | Wi-Fi certificate + chain |
| `POST device/simplereenroll` | device credential | CSR, same or new key | new device credential + chain |
| `POST wifi/confirm` | device credential | serial of the working Wi-Fi certificate | `204`, older Wi-Fi certificates revoked |
| `GET wifi/profile` | device credential | | Wi-Fi network settings (JSON) |

"Device credential" means the TLS client certificate and a signature
header for each other key the credential has: `ML-DSA-Signature`,
`SLH-DSA-Signature` or both. `device/simpleenroll` and
`device/simplereenroll` also carry the new credential's keys
(`ML-DSA-Key`, `ML-DSA-Key-Proof`, `SLH-DSA-Key`, `SLH-DSA-Key-Proof`).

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
- The binary headers `Key-Attestation`, `ML-DSA-Key`, `ML-DSA-Key-Proof`,
  `ML-DSA-Signature`, `SLH-DSA-Key`, `SLH-DSA-Key-Proof` and
  `SLH-DSA-Signature` all have the same encoding: standard base64 with
  padding and without line breaks. Each is sent at most once and never
  empty; one that isn't needed is left out. An empty, repeated or
  otherwise malformed header counts as present and gets that header's
  error: `401 bad_signature` for the two signatures, `400` for the
  others.
- `Key-Attestation` and `ML-DSA-Key` may each have at most 16,384
  characters. That is the length of the base64 text; the certificates in
  it can have at most 12,288 bytes.
- All request headers together may be at most 192 KiB (196,608 bytes) and
  must arrive within 30 seconds. More gets a `431` without an
  `Enroll-Error`. The largest request, a renewal with both signatures,
  both new keys and two chains of the maximum length, has 178,152 bytes in
  the binary headers.
- The request target is exactly the endpoint's path as listed above. A
  query string (even an empty one), percent-encoding, `//`, `.` or `..`
  gets `400 bad_path`, so the path that was sent is always the path that
  was signed.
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

An app with a pinned service key applies this table only to answers on a
proven connection (see [Rules for the app](#rules-for-the-app)).

| Status | Meaning | Client action |
| --- | --- | --- |
| 400 | A request target that isn't exactly an endpoint's path (`bad_path`), malformed body, bad CSR, wrong key type, missing/malformed key attestation when required (`bad_attestation`), or a missing, malformed or unproven new ML-DSA or SLH-DSA key (`bad_ml_dsa_key`, `bad_slh_dsa_key`) | Fix the request; don't retry as is |
| 401 | Missing, wrong, used or expired code; missing or unknown device credential (an expired one fails the TLS handshake, see [TLS](#tls)) | Setup needs a new code |
| 401 (`bad_signature`) | `ML-DSA-Signature` or `SLH-DSA-Signature` missing, malformed, or not valid for this request and connection with the credential's key | A bug or a lost key: don't retry as is; if it persists, setup needs a new code |
| 401 (`credential_superseded`) | The request came over a connection opened with a device credential that has since been replaced, or the credential was replaced while the request was handled | Close the connection and retry with the current credential |
| 403 | Device or user disabled, a superseded device credential was reused, or key attestation was refused (`attestation_refused`) | Stop; tell the user |
| 403 (`ml_dsa_key_required`) | The service requires an ML-DSA key and the request has none: an enrollment or renewal without `ML-DSA-Key`, a renewal without one for a credential that has one, or a credential without one | Stop; tell the user the phone or app can't make the required ML-DSA key |
| 403 (`slh_dsa_key_required`) | The same for an SLH-DSA key and `SLH-DSA-Key` | Stop; tell the user the app can't make the required SLH-DSA key, or that the phone needs a new code |
| 403 (`pq_key_exchange_required`) | The connection's key exchange has no ML-KEM and the service requires it (see [TLS](#tls)) | Not a disabled device: keep the credential, tell the user that the phone's TLS doesn't support it, and try again later on a new connection |
| 413 | Body too large | Don't retry |
| 415 (`unsupported_media_type`) | A CSR POST without `Content-Type: application/pkcs10` | Fix the header and retry; no code was used up |
| 429 | Rate limited or too many certificates for this device; `Retry-After` in seconds | Wait at least that long |
| 503 (`busy`) | `server/proof` only: too many proofs at the same time | Try again later on a new connection |
| 502 | The certificate authority failed, or the key attestation status list is unavailable (`attestation_status_unavailable`) | Retry later |
| 500 | Other server error | Retry later |

`device/simpleenroll` checks, in this order, that the code is usable
(401 if it is missing, wrong, used or expired), the request body (400,
413), the new ML-DSA key and its proof (400, 403), the new SLH-DSA key
and its proof (400, 403) and, if required, the key attestations (400,
403, 502). None of these use up the code, so the phone can fix the
request and send it again with the same code. Only then is the code used
up: any answer after that, success or not (403 `user_disabled`, 429,
502, 500), means setup needs a new code. A 500 or 502 doesn't say
whether the code got that far; if retrying with it gets 401 `code_used`,
it did.

Every endpoint that needs the device credential also checks that the
device's user is still enabled; a disabled user gets 403 on all of them.
These endpoints check the `ML-DSA-Signature` and then the
`SLH-DSA-Signature` after the credential and before anything else (401
`bad_signature`). One check comes earlier: on `device/simplereenroll`
with a credential that signs the version 2 message, the values of
`Key-Attestation`, `ML-DSA-Key` and `SLH-DSA-Key` are decoded first,
because that message covers them. A malformed one gets its own `400` (see
[SLH-DSA keys](#slh-dsa-keys)).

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
its certificates are ignored. Whenever a signature on the request covers
the [version 2 message](#signed-message-version-2), the header must be
well-formed even then, because that message covers its value
(`400 bad_attestation` otherwise).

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
  is used, and a chain of just the leaf is enough. At most 16,384
  characters of base64.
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
`ML-DSA-Key-Proof` is made the same way with the new key.

There are two versions of the signed message. Version 1, below, is for
credentials and requests without an SLH-DSA key;
[Which message is signed](#which-message-is-signed) says when version 2
applies. On a renewal where both signatures use version 1, they sign the
same message.

The signature is pure ML-DSA (FIPS 204, not HashML-DSA) with an empty
context string, for both versions. The version 1 message is the
concatenation of:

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
credentials with `403 ml_dsa_key_required` after checking any SLH-DSA
signature required by the credential. The phone then
needs a new code (and an app and Android version that can make the
key). A service that doesn't require them yet accepts them, and a
renewal may add an ML-DSA key: a phone that has such a credential and
can make an ML-DSA key should renew right away, before the service
starts requiring keys.

Once a device credential has an ML-DSA key, every request with it needs
`ML-DSA-Signature`, and every renewal needs a new ML-DSA key, whatever
the service's configuration.

### SLH-DSA keys

Each device credential can have a third key, for
SLH-DSA-SHA2-256f (FIPS 205). Its security rests on SHA-2 alone, so using
a credential that has all three keys means breaking elliptic curves,
module lattices and SHA-2. The key has the same life as the ML-DSA key:
each credential has its own, a renewal sends a new one, and it is kept
and deleted together with its credential.

The ML-DSA and SLH-DSA keys are independent. A phone that can't make an ML-DSA key can still
have an SLH-DSA key; it then sends none of the `ML-DSA-*` headers, which
works only if the service doesn't require ML-DSA keys.

The app sends SLH-DSA headers only to a service it has a pin for (see
[Pins](#pins)); another service may not know them. A service that
requires SLH-DSA keys always has a key of its own.

#### Headers

Encoded like the other binary headers (see [Requests](#requests)):

| Header | Value | Length | Sent with |
| --- | --- | --- | --- |
| `SLH-DSA-Signature` | signature by the current credential's key | 49,856 bytes, 66,476 characters | every request with a credential that has an SLH-DSA key, except `server/proof` |
| `SLH-DSA-Key` | the new public key: `PK.seed`, then `PK.root` | 64 bytes, 88 characters | `device/simpleenroll`, `device/simplereenroll` |
| `SLH-DSA-Key-Proof` | signature by the new key | 49,856 bytes, 66,476 characters | every request with `SLH-DSA-Key` |

All are pure SLH-DSA (not HashSLH-DSA) with an empty context string, over
the [version 2 message](#signed-message-version-2).

- A malformed `SLH-DSA-Key`, a missing, malformed or wrong
  `SLH-DSA-Key-Proof`, a proof without a key, or a key that any
  credential already has, gets `400 bad_slh_dsa_key`.
- No `SLH-DSA-Key` where one is needed gets `403 slh_dsa_key_required`.
  It is needed when the service requires SLH-DSA keys and at every
  renewal of a credential that has one. A service that requires them
  also refuses every request with a credential that has none.
- A missing, malformed or wrong `SLH-DSA-Signature` gets
  `401 bad_signature`, the same answer as for `ML-DSA-Signature`. Both
  must be valid if the credential has both keys.
- None of these uses up a one-time code.
- The version 2 message covers the decoded values of `Key-Attestation`,
  `ML-DSA-Key` and `SLH-DSA-Key`. If one of them can't be decoded, the
  request is refused for that header (`400 bad_attestation`,
  `bad_ml_dsa_key` or `bad_slh_dsa_key`) before any signature is checked.

#### Which message is signed

| Signature by | Version 1 | Version 2 |
| --- | --- | --- |
| the current credential's keys (`ML-DSA-Signature`, `SLH-DSA-Signature`) | the credential has no SLH-DSA key | it has one |
| the new keys (`ML-DSA-Key-Proof`, `SLH-DSA-Key-Proof`) | the request has no `SLH-DSA-Key` | it has one |

So when a renewal adds the first SLH-DSA key to a device,
`ML-DSA-Signature` covers the version 1 message and both proofs cover the
version 2 message. The service knows which applies from the stored
credential and the presence of `SLH-DSA-Key`, and never accepts the other
version.

#### Signed message, version 2

ML-DSA and SLH-DSA sign the same bytes, the concatenation of:

| | Length | Value |
| --- | --- | --- |
| 1 | 24 | the ASCII bytes `eap-enroll signature v2` and one zero byte |
| 2 | 16 | the purpose in ASCII, padded with zero bytes at the end: `request` for `ML-DSA-Signature` and `SLH-DSA-Signature`, `new-key` for `ML-DSA-Key-Proof` and `SLH-DSA-Key-Proof`, `server` for the [server proof](#server-proof) |
| 3 | 64 | TLS exporter value of this connection ([RFC 8446, section 7.5](https://www.rfc-editor.org/rfc/rfc8446#section-7.5)) with an empty context and the label `EXPORTER-eap-enroll-signature-v2`, or `EXPORTER-eap-enroll-server-proof` for purpose `server` |
| 4 | 64 | SHA-512 of the DER encoding of the leaf certificate the signer presented in this connection's handshake: the client's, or the server's for purpose `server`; 64 zero bytes if the client presented none |
| 5 | 64 | the new keys, see below; 64 zero bytes if there are none |
| 6 | 64 | SHA-512 of the request body exactly as sent (for a CSR, the base64 text, including any line breaks); without a body, SHA-512 of the empty string |
| 7 | rest | the method, one space and the path, in ASCII, as in version 1 |

Item 5 is the SHA-512 of the decoded (binary) values of these three
headers, in this order, each preceded by its length in bytes as a 4-byte
big-endian number: `Key-Attestation`, `ML-DSA-Key`, `SLH-DSA-Key`. An
absent header counts as length 0 with no value; an empty one is refused.
It is 64 zero bytes if the request has none of the three, and always on
endpoints other than `device/simpleenroll` and `device/simplereenroll`,
where these headers have no meaning.

The purpose keeps a new key's proof from passing as a request signature.
Item 5 makes each new key vouch for the others, which ties the software
SLH-DSA key to the attested ML-DSA key.

On Android, `SSLSockets.exportKeyingMaterial(socket, label, new byte[0],
64)` returns item 3.

#### Test vectors

The certificates and chains are replaced by short ASCII strings, so these
check the message format only. Inputs:

- exporter value: the 64 bytes `00` to `3f`
- client certificate: `client certificate`
- server certificate: `server certificate`
- `Key-Attestation`, decoded: `attestation chain`
- `ML-DSA-Key`, decoded: `ML-DSA key chain`
- body: `TUlJQg==`
- SLH-DSA key: from the seeds `SK.seed`, `SK.prf` and `PK.seed`, which
  are the 96 bytes `00` to `5f`. The public key, also the decoded
  `SLH-DSA-Key`, is

```
404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
42cffe64ddbd6731063752684df77c8b58c225dc6b491208916b654ea1393176
```

Each vector also has the SHA-256 of the deterministic SLH-DSA signature
(`opt_rand` is `PK.seed`) by that key over the message, with the empty
context string. Signatures in the protocol are randomised, so they differ
from these.

**Renewal**, purpose `request`, with all three headers,
`POST /.well-known/est/device/simplereenroll`, 339 bytes:

```
6561702d656e726f6c6c207369676e6174757265207632007265717565737400
0000000000000000000102030405060708090a0b0c0d0e0f1011121314151617
18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
38393a3b3c3d3e3faf077d55ba93d17a0b8db74ae34936605cb93b0e2f914d4a
f4e60719621fbaa887aae24db3e9a02248f5f5db38fb5d6aa44cc6f1ff1dcc45
4a0bd1fbd9d55394780552e7caaec5be1e9e3fafb98bbb56f14b2306bdb4aeae
dec06914e0353f9d9449d7a59b88fa850c7c2da361075d11c1abb66dc770e8d2
99d88c27bb85e02ed71706aae611d591ea9ad06ee71b5c03e14dac0271880e7d
d8bcdc1bf0cbf9a9ac718939b5a1f6effa4ff6926d556af60be503de2bba4db3
294745370cf7e427504f5354202f2e77656c6c2d6b6e6f776e2f6573742f6465
766963652f73696d706c657265656e726f6c6c
```

SHA-256 of the signature:
`b9b3b63bb9cbb4bd5a3f7cc2897811eacef1be28c2fb8da38057277fca3335c2`

**Setup**, purpose `new-key`, no client certificate, `SLH-DSA-Key` as the
only one of the three headers,
`POST /.well-known/est/device/simpleenroll`, 337 bytes:

```
6561702d656e726f6c6c207369676e6174757265207632006e65772d6b657900
0000000000000000000102030405060708090a0b0c0d0e0f1011121314151617
18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
38393a3b3c3d3e3f000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000f4b9e67fa947361080b0a7b9a37cc158705babcb8834aaa9
751be531ed6c7cf658ee61b6b3fdbedb4ff6e78d8a25fced1cf9c78a17772aae
a79ff36630fe09cbd71706aae611d591ea9ad06ee71b5c03e14dac0271880e7d
d8bcdc1bf0cbf9a9ac718939b5a1f6effa4ff6926d556af60be503de2bba4db3
294745370cf7e427504f5354202f2e77656c6c2d6b6e6f776e2f6573742f6465
766963652f73696d706c65656e726f6c6c
```

SHA-256 of the signature:
`43481e267c005b54954088ff63a3d2cd9b36bec6985a09f521797ec6c7730559`

**Server proof**, purpose `server`, no body,
`POST /.well-known/est/server/proof`, 330 bytes:

```
6561702d656e726f6c6c207369676e6174757265207632007365727665720000
0000000000000000000102030405060708090a0b0c0d0e0f1011121314151617
18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
38393a3b3c3d3e3f5de467f4a21e590767a7913c191f2408c7fc4fa38d5387e6
450a57d57cdec70dc54060231dad2e081ddbd992928a858f70fdbf34424ba81f
6bd3b1a7ad3c7b86000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc
83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81
a538327af927da3e504f5354202f2e77656c6c2d6b6e6f776e2f6573742f7365
727665722f70726f6f66
```

SHA-256 of the signature:
`7cc745a87a7d0493f5279f6278652341e1d6bf1f91fdb1f7940b3233dc066c51`

#### The key in the app

No Android Keystore has SLH-DSA, so this is a software key. It adds to
the other two keys, which stay in hardware, and replaces neither.

- At rest, the 128-byte private key is encrypted with an AES-256-GCM key
  in the Android Keystore, in StrongBox if possible, new for each
  credential. That key is made without `setUnlockedDeviceRequired`,
  because renewals run in the background.
- The decrypted private key is wiped from memory right after signing, in
  a `finally` block.
- Signatures are randomised (hedged): `opt_rand` is 32 new random bytes
  each time. The deterministic variant is only for test vectors.
- The app shows the key to the user as a software key encrypted with a
  StrongBox or TEE key, never as a TEE key or as attested.

#### Devices without an SLH-DSA key

A credential without an SLH-DSA key keeps working as long as the service
doesn't require one; an `SLH-DSA-Signature` sent with it is ignored. A
renewal may add a key. A phone that has pins and such a credential should
renew right away, before the service starts requiring keys: after that,
an otherwise valid request with that credential gets
`403 slh_dsa_key_required` and the phone needs a new code.

Once a device credential has an SLH-DSA key, every request with it needs
`SLH-DSA-Signature`, and every renewal needs a new SLH-DSA key, whatever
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
  "wifi_key_curves": ["P-521", "P-384"],
  "server_slh_dsa_keys": ["<active key's SHA-256>", "<standby key's SHA-256>"]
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
- `server_slh_dsa_keys`: the fingerprints the app pins for the
  [server proof](#server-proof), each in the format of the setup URI's
  `slh`. The active key's is always in the list; the order has no
  meaning. Absent if the service has no SLH-DSA key. A service that has
  one always has a `wifi/profile`.

## Device credential renewal

The old device credential keeps working after `device/simplereenroll`
until the phone first authenticates with the new one; then the service
retires the older credentials of that device. So the phone must switch to
the new credential right after renewing and keep the old one until it
has.

Each renewal comes with new keys (the device key may be reused without
key attestation, the ML-DSA and SLH-DSA keys never are). The renewed
credential works only together with the ML-DSA and SLH-DSA keys sent
with its renewal, so the phone keeps the new keys of the renewal whose
answer it stored and deletes the others.

If a renewal fails or its answer is lost, the phone keeps the old
credential and simply renews again with it. Each renewal with the same
credential retires the credential the previous one issued if that was
never used, so the phone must only ever use the credential from the last
renewal answer it got.

Once the phone has stored the renewed credential it must never use the
old one again, and it must not send requests with the old credential
concurrently with the renewal. The service checks all signatures required
by the old credential even if it now requires another key as well.
Using a superseded credential with valid signatures counts as reuse.
The service disables the device, revokes its certificates and answers
403. The device then needs a new code. Two exceptions apply.

- Once the service requires either post-quantum key, an EC-only
  credential gets `403 ml_dsa_key_required` or `403 slh_dsa_key_required`
  without disabling the device.
- On a connection opened before the credential was superseded, such as
  a pooled keep-alive connection, reuse detection returns
  `401 credential_superseded` and the device stays enabled. Close such
  connections when switching, as described under [TLS](#tls).

When a phone is set up again, disable its old device with
`eap-enroll disable` instead of leaving it to expire.

## Lifetimes

Set by the service (`wifi_ttl`, `device_ttl`, for example 60 days and
a year); read them from the issued certificates. Renew at about 2/3 of
the lifetime. When a
device credential expires or is revoked, the phone needs a new code.
