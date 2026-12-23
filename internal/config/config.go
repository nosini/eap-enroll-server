// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package config loads and validates the service's JSON configuration.
package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Duration is a Go duration string ("2160h"). Text keeps the spelling
// from the file, because it is sent to OpenBao as is and an AppRole
// policy can pin that exact value.
type Duration struct {
	D    time.Duration
	Text string
}

// UnmarshalJSON accepts a Go duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"720h\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration{D: v, Text: s}
	return nil
}

// OpenBao holds the connection to OpenBao and the paths the service uses.
type OpenBao struct {
	Address        string `json:"address"`
	CAFile         string `json:"ca_file"`
	TLSServerName  string `json:"tls_server_name"`
	RoleIDFile     string `json:"role_id_file"`
	SecretIDFile   string `json:"secret_id_file"`
	AppRoleMount   string `json:"approle_mount"`
	WifiMount      string `json:"wifi_mount"`
	WifiRole       string `json:"wifi_role"`
	DeviceMount    string `json:"device_mount"`
	DeviceRole     string `json:"device_role"`
	KVMount        string `json:"kv_mount"`
	UserGroupsPath string `json:"user_groups_path"`
}

// WifiProfile is the network the phones configure: SSID, the RADIUS
// server's name and the CA that issued the RADIUS server certificate.
type WifiProfile struct {
	SSID         string `json:"ssid"`
	ServerDomain string `json:"server_domain"`
	ServerCAFile string `json:"server_ca_file"`
}

// KeyAttestation configures optional Android hardware key attestation
// for device credential keys.
type KeyAttestation struct {
	RootsFile        string   `json:"roots_file"`
	StatusURL        string   `json:"status_url"`
	RequireStrongBox bool     `json:"require_strongbox"`
	VerifiedBootKeys []string `json:"verified_boot_keys"`
	MaxPatchAge      Duration `json:"max_patch_age"`
	AppPackage       string   `json:"app_package"`
	AppSigningCerts  []string `json:"app_signing_certs"`
}

// ServerSLHDSA is the service's own SLH-DSA key, which proves the service
// to the phones (server/proof).
type ServerSLHDSA struct {
	// KeyFile is the active private key, PKCS#8 PEM.
	KeyFile string `json:"key_file"`
	// StandbyKey is the fingerprint (hex SHA-256 of the raw public key)
	// of the key that replaces the active one; its private half is kept
	// elsewhere.
	StandbyKey string `json:"standby_key"`
}

// Config is the whole configuration file.
type Config struct {
	Listen            string   `json:"listen"`
	MetricsListen     string   `json:"metrics_listen"`
	PublicURL         string   `json:"public_url"`
	TLSCertFile       string   `json:"tls_cert_file"`
	TLSKeyFile        string   `json:"tls_key_file"`
	SetupCAFile       string   `json:"setup_ca_file"`
	DeviceCAFile      string   `json:"device_ca_file"`
	WifiCACertsFile   string   `json:"wifi_cacerts_file"`
	DeviceCACertsFile string   `json:"device_cacerts_file"`
	Database          string   `json:"database"`
	CodeTTL           Duration `json:"code_ttl"`
	WifiTTL           Duration `json:"wifi_ttl"`
	DeviceTTL         Duration `json:"device_ttl"`
	OpenBao           OpenBao  `json:"openbao"`
	// WifiProfile is optional; without it wifi/profile answers 404.
	WifiProfile *WifiProfile `json:"wifi_profile"`
	// KeyAttestation is optional; without it device credentials don't
	// need hardware key attestation.
	KeyAttestation *KeyAttestation `json:"key_attestation"`
	// WifiKeyCurves are the curves accepted for Wi-Fi keys (default
	// P-384), from WifiKeyCurveNames. Phones pick the strongest they can
	// make; the RADIUS role must sign all of them.
	WifiKeyCurves []string `json:"wifi_key_curves"`
	// RequireMLDSAKey refuses device credentials without an ML-DSA key,
	// and enrollments and renewals that don't register one. Without it,
	// credentials that have an ML-DSA key still need it on every request.
	RequireMLDSAKey bool `json:"require_ml_dsa_key"`
	// ServerSLHDSA is optional; without it server/proof answers 404 and
	// phones have nothing to pin.
	ServerSLHDSA *ServerSLHDSA `json:"server_slh_dsa"`
	// RequireSLHDSAKey is RequireMLDSAKey for SLH-DSA keys. It needs
	// ServerSLHDSA: phones send SLH-DSA headers only to a service whose
	// key they have pinned.
	RequireSLHDSAKey bool `json:"require_slh_dsa_key"`
	// RequirePQKeyExchange refuses every request on a connection whose
	// key exchange has no ML-KEM.
	RequirePQKeyExchange bool `json:"require_pq_key_exchange"`
}

// WifiKeyCurveNames are the curves wifi_key_curves may name, strongest
// first. P-256 is too weak for a Wi-Fi key.
var WifiKeyCurveNames = []string{"P-521", "P-384"}

// hostname matches a DNS name (letters, digits, hyphens, dots).
var hostname = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// pathSegment matches a mount, role or KV path: no empty segments, no "..".
var pathSegment = regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$`)

// fingerprint matches a lowercase hex SHA-256, as phones compare it.
var fingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)

// URLParts says which optional parts CheckHTTPSURL allows.
type URLParts int

const (
	URLPath  URLParts = 1 << iota // a path
	URLQuery                      // a query
)

// CheckHTTPSURL checks that raw is an https URL with a host name and,
// if it names a port, a valid one, without user info or fragment, not
// even an empty "#". A path and a query are only allowed if parts says
// so, and then a query must not be empty ("?").
func CheckHTTPSURL(raw string, parts URLParts) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return err
	case !strings.HasPrefix(raw, "https://") || u.Opaque != "":
		return errors.New("must start with https://")
	case u.User != nil:
		return errors.New("must not contain user info")
	case u.Hostname() == "":
		return errors.New("must name a host")
	case strings.Contains(raw, "#"):
		return errors.New("must not have a fragment")
	case u.ForceQuery || (u.RawQuery != "" && parts&URLQuery == 0):
		return errors.New("must not have a query")
	case (u.Path != "" || u.RawPath != "") && parts&URLPath == 0:
		return errors.New("must not have a path, not even /")
	}
	if strings.HasSuffix(u.Host, ":") {
		return errors.New("has an empty port")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("has an invalid port %q", p)
		}
	}
	return nil
}

// Load reads, defaults and validates a configuration file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// dec.More would miss a stray } or ]: nothing but EOF may follow.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: trailing data after the JSON object", path)
	}
	c.defaults()
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) defaults() {
	if c.CodeTTL.Text == "" {
		c.CodeTTL = Duration{D: 15 * time.Minute, Text: "15m"}
	}
	if c.WifiKeyCurves == nil {
		c.WifiKeyCurves = []string{"P-384"}
	}
	o := &c.OpenBao
	set := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	set(&o.AppRoleMount, "approle")
	set(&o.WifiMount, "pki-radius")
	set(&o.WifiRole, "eap-client")
	set(&o.DeviceMount, "pki-enroll")
	set(&o.DeviceRole, "device")
	set(&o.KVMount, "kv")
	set(&o.UserGroupsPath, "apps/freeradius/user-groups")
}

func (c *Config) validate() error {
	var errs []error
	need := func(name, v string) {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	file := func(name, v string, optional bool) {
		if v == "" {
			if !optional {
				errs = append(errs, fmt.Errorf("%s is required", name))
			}
			return
		}
		if st, err := os.Stat(v); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		} else if !st.Mode().IsRegular() {
			errs = append(errs, fmt.Errorf("%s: %s is not a regular file", name, v))
		}
	}
	// secretFile additionally requires key and credential files to be
	// 0640 or stricter: no execute bits, no group or other write, and
	// nothing at all for others. A stat failure was
	// already reported by file.
	secretFile := func(name, v string) {
		if v == "" {
			return
		}
		st, err := os.Stat(v)
		if err != nil || !st.Mode().IsRegular() {
			return
		}
		if mode := st.Mode().Perm(); mode&^0o640 != 0 {
			errs = append(errs, fmt.Errorf("%s %s has mode %04o, must be 0640 or stricter", name, v, mode))
		}
	}
	need("listen", c.Listen)
	if c.MetricsListen != "" {
		addr, err := netip.ParseAddrPort(c.MetricsListen)
		ip := addr.Addr()
		if err != nil || !ip.IsLoopback() || ip.Is4In6() || ip.Zone() != "" || addr.Port() == 0 {
			errs = append(errs, errors.New("metrics_listen requires a native IPv4 or IPv6 loopback address without a zone and a nonzero port"))
		}
	}
	need("database", c.Database)
	// It goes into the QR code verbatim and the client appends
	// /.well-known/est/..., so not even a trailing slash.
	if err := CheckHTTPSURL(c.PublicURL, 0); err != nil {
		errs = append(errs, fmt.Errorf("public_url must be https://host[:port] without path (not even /), query or fragment: %w", err))
	}
	file("tls_cert_file", c.TLSCertFile, false)
	file("tls_key_file", c.TLSKeyFile, false)
	secretFile("tls_key_file", c.TLSKeyFile)
	file("setup_ca_file", c.SetupCAFile, false)
	file("device_ca_file", c.DeviceCAFile, false)
	file("wifi_cacerts_file", c.WifiCACertsFile, false)
	file("device_cacerts_file", c.DeviceCACertsFile, false)
	if c.WifiTTL.D < time.Hour {
		errs = append(errs, errors.New("wifi_ttl is required and at least 1h"))
	}
	if c.DeviceTTL.D < time.Hour {
		errs = append(errs, errors.New("device_ttl is required and at least 1h"))
	}
	if c.CodeTTL.D < time.Minute || c.CodeTTL.D > 24*time.Hour {
		errs = append(errs, errors.New("code_ttl must be between 1m and 24h"))
	}
	o := c.OpenBao
	// The client sends every request to this URL with /v1/... appended;
	// user info, a query or a fragment would go along.
	if err := CheckHTTPSURL(o.Address, URLPath); err != nil {
		errs = append(errs, fmt.Errorf("openbao.address must be an https URL: %w", err))
	}
	// Required: the AppRole secret ID goes to this server at every login,
	// so it must not be any server with a publicly trusted certificate.
	file("openbao.ca_file", o.CAFile, false)
	file("openbao.role_id_file", o.RoleIDFile, false)
	file("openbao.secret_id_file", o.SecretIDFile, false)
	secretFile("openbao.role_id_file", o.RoleIDFile)
	secretFile("openbao.secret_id_file", o.SecretIDFile)
	for name, v := range map[string]string{
		"approle_mount": o.AppRoleMount, "wifi_mount": o.WifiMount, "wifi_role": o.WifiRole,
		"device_mount": o.DeviceMount, "device_role": o.DeviceRole, "kv_mount": o.KVMount,
		"user_groups_path": o.UserGroupsPath,
	} {
		if !pathSegment.MatchString(v) {
			errs = append(errs, fmt.Errorf("openbao.%s %q is not a valid path", name, v))
		}
	}
	if len(c.WifiKeyCurves) == 0 {
		errs = append(errs, errors.New("wifi_key_curves must name at least one curve"))
	}
	for i, name := range c.WifiKeyCurves {
		if !slices.Contains(WifiKeyCurveNames, name) {
			errs = append(errs, fmt.Errorf("wifi_key_curves[%d] %q is not one of %s", i, name, strings.Join(WifiKeyCurveNames, ", ")))
		} else if slices.Index(c.WifiKeyCurves, name) != i {
			errs = append(errs, fmt.Errorf("wifi_key_curves[%d] %q is listed twice", i, name))
		}
	}
	if p := c.WifiProfile; p != nil {
		if len(p.SSID) == 0 || len(p.SSID) > 32 || !utf8.ValidString(p.SSID) {
			errs = append(errs, errors.New("wifi_profile.ssid must be 1-32 bytes of UTF-8"))
		}
		if !hostname.MatchString(p.ServerDomain) {
			errs = append(errs, errors.New("wifi_profile.server_domain must be a DNS name"))
		}
		file("wifi_profile.server_ca_file", p.ServerCAFile, false)
	}
	if k := c.ServerSLHDSA; k != nil {
		file("server_slh_dsa.key_file", k.KeyFile, false)
		secretFile("server_slh_dsa.key_file", k.KeyFile)
		if k.StandbyKey != "" && !fingerprint.MatchString(k.StandbyKey) {
			errs = append(errs, errors.New("server_slh_dsa.standby_key must be a lowercase hex SHA-256 (64 digits)"))
		}
		// Phones learn about a new key only from wifi/profile; without
		// one, rotating the key would lock them all out.
		if c.WifiProfile == nil {
			errs = append(errs, errors.New("server_slh_dsa requires wifi_profile"))
		}
	} else if c.RequireSLHDSAKey {
		errs = append(errs, errors.New("require_slh_dsa_key requires server_slh_dsa"))
	}
	if a := c.KeyAttestation; a != nil {
		file("key_attestation.roots_file", a.RootsFile, false)
		// Required: without the revocation list, chains from leaked
		// attestation keys that Google has revoked still pass.
		if err := CheckHTTPSURL(a.StatusURL, URLPath|URLQuery); err != nil {
			errs = append(errs, fmt.Errorf("key_attestation.status_url is required and must be an https URL: %w", err))
		}
		for i, k := range a.VerifiedBootKeys {
			if k == "" {
				errs = append(errs, fmt.Errorf("key_attestation.verified_boot_keys[%d] is empty", i))
				continue
			}
			if _, err := hex.DecodeString(k); err != nil {
				errs = append(errs, fmt.Errorf("key_attestation.verified_boot_keys[%d] is not hex: %w", i, err))
			}
		}
		// Patch levels may name only the month, so a phone updated at
		// the start of a month is a month behind at its end.
		if a.MaxPatchAge.Text != "" && a.MaxPatchAge.D < 31*24*time.Hour {
			errs = append(errs, errors.New("key_attestation.max_patch_age must be at least 744h (31 days)"))
		}
		// Required: a renewal's challenge is the hash of the presented
		// credential, which whoever holds a copy knows, so without the app
		// check any Android device could attest a key for that copy.
		if a.AppPackage == "" {
			errs = append(errs, errors.New("key_attestation.app_package is required"))
		}
		if len(a.AppSigningCerts) == 0 {
			errs = append(errs, errors.New("key_attestation.app_signing_certs is required"))
		}
		for i, s := range a.AppSigningCerts {
			b, err := hex.DecodeString(s)
			if err != nil || len(b) != sha256.Size {
				errs = append(errs, fmt.Errorf("key_attestation.app_signing_certs[%d] must be a hex SHA-256 (32 bytes)", i))
			}
		}
	}
	if o.WifiMount == o.DeviceMount {
		errs = append(errs, errors.New("openbao.wifi_mount and device_mount must differ"))
	}
	return errors.Join(errs...)
}

// ParsePEMCertificates parses PEM certificates and nothing else: only
// whitespace may surround the blocks, and every BEGIN block in the data
// must parse (pem.Decode skips a corrupt block to reach the next good
// one, which would otherwise hide the bad one). On an error it also
// returns the certificates parsed until then, so a caller that must
// act on a partly parsed answer can still find their serials.
func ParsePEMCertificates(data []byte) ([]*x509.Certificate, error) {
	raw := data
	var certs []*x509.Certificate
	for {
		raw = bytes.TrimLeft(raw, " \t\r\n")
		if len(raw) == 0 {
			break
		}
		if !bytes.HasPrefix(raw, []byte("-----BEGIN ")) {
			return certs, errors.New("PEM data that isn't a certificate")
		}
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			return certs, errors.New("malformed PEM block")
		}
		if block.Type != "CERTIFICATE" {
			return certs, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return certs, err
		}
		certs = append(certs, cert)
	}
	if bytes.Count(data, []byte("-----BEGIN")) != len(certs) {
		return certs, errors.New("malformed PEM block")
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate")
	}
	return certs, nil
}

// ReadCertificates reads all certificates from a PEM file; it fails on
// anything else in the file and on an empty file.
func ReadCertificates(path string) ([]*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	certs, err := ParsePEMCertificates(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return certs, nil
}

// SetupFingerprint is the lowercase hex SHA-256 of the setup CA's DER
// encoding; the file must hold exactly one certificate, which must be a CA.
func (c *Config) SetupFingerprint() (string, error) {
	certs, err := ReadCertificates(c.SetupCAFile)
	if err != nil {
		return "", err
	}
	if len(certs) != 1 {
		return "", fmt.Errorf("%s: expected exactly one certificate, found %d", c.SetupCAFile, len(certs))
	}
	if !certs[0].IsCA {
		return "", fmt.Errorf("%s: not a CA certificate", c.SetupCAFile)
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}
