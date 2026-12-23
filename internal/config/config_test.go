// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, dir string, v map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(v)
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func valid(t *testing.T) (string, map[string]any) {
	dir := t.TempDir()
	f := func(name string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte("x"), 0o600)
		return p
	}
	return dir, map[string]any{
		"listen": ":8443", "public_url": "https://enroll.example.org:8443",
		"tls_cert_file": f("c"), "tls_key_file": f("k"), "setup_ca_file": f("s"),
		"device_ca_file": f("d"), "wifi_cacerts_file": f("w"), "device_cacerts_file": f("dc"),
		"database": filepath.Join(dir, "db"), "wifi_ttl": "2160h", "device_ttl": "8760h",
		"openbao": map[string]any{
			"address": "https://openbao.example.org:8200", "ca_file": f("ca"),
			"role_id_file": f("r"), "secret_id_file": f("sec"),
		},
	}
}

func TestLoad(t *testing.T) {
	dir, v := valid(t)
	c, err := Load(write(t, dir, v))
	if err != nil {
		t.Fatal(err)
	}
	if c.WifiTTL.Text != "2160h" || c.CodeTTL.Text != "15m" || c.OpenBao.WifiMount != "pki-radius" ||
		c.OpenBao.DeviceRole != "device" || c.OpenBao.UserGroupsPath != "apps/freeradius/user-groups" {
		t.Errorf("defaults: %+v", c)
	}
}

func TestWifiKeyCurves(t *testing.T) {
	dir, v := valid(t)
	c, err := Load(write(t, dir, v))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.WifiKeyCurves, []string{"P-384"}) {
		t.Fatalf("default wifi_key_curves %v", c.WifiKeyCurves)
	}
	for _, curves := range [][]string{{"P-521"}, {"P-384", "P-521"}, {"P-521", "P-384"}} {
		dir, v := valid(t)
		v["wifi_key_curves"] = curves
		c, err := Load(write(t, dir, v))
		if err != nil || !slices.Equal(c.WifiKeyCurves, curves) {
			t.Errorf("wifi_key_curves %v: %v, %v", curves, c, err)
		}
	}
}

func TestRequireMLDSAKey(t *testing.T) {
	dir, v := valid(t)
	c, err := Load(write(t, dir, v))
	if err != nil || c.RequireMLDSAKey {
		t.Fatalf("default: %v %v", c.RequireMLDSAKey, err)
	}
	v["require_ml_dsa_key"] = true
	if c, err = Load(write(t, dir, v)); err != nil || !c.RequireMLDSAKey {
		t.Errorf("true: %v %v", c.RequireMLDSAKey, err)
	}
	v["require_ml_dsa_key"] = "yes"
	if _, err := Load(write(t, dir, v)); err == nil {
		t.Error("a string was accepted")
	}
}

func TestKeyAttestation(t *testing.T) {
	dir, v := valid(t)
	roots := filepath.Join(dir, "att-roots.pem")
	if err := os.WriteFile(roots, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("ab", 32)
	v["key_attestation"] = map[string]any{
		"roots_file":         roots,
		"status_url":         "https://android.googleapis.com/attestation/status",
		"require_strongbox":  true,
		"verified_boot_keys": []string{"AABB", "ccdd"},
		"max_patch_age":      "2160h",
		"app_package":        "org.example.eapenroll",
		"app_signing_certs":  []string{digest},
	}
	c, err := Load(write(t, dir, v))
	if err != nil {
		t.Fatal(err)
	}
	a := c.KeyAttestation
	if a == nil || a.RootsFile != roots || !a.RequireStrongBox || a.AppPackage != "org.example.eapenroll" ||
		len(a.VerifiedBootKeys) != 2 || len(a.AppSigningCerts) != 1 || a.MaxPatchAge.D != 2160*time.Hour {
		t.Fatalf("key_attestation: %+v", a)
	}

	cases := map[string]func(a map[string]any){
		"complete":           func(a map[string]any) {},
		"shortest patch age": func(a map[string]any) { a["max_patch_age"] = "744h" },
		"short patch age":    func(a map[string]any) { a["max_patch_age"] = "720h" },
		"zero patch age":     func(a map[string]any) { a["max_patch_age"] = "0s" },
		"bad patch age":      func(a map[string]any) { a["max_patch_age"] = "90d" },
		"missing roots":      func(a map[string]any) { delete(a, "roots_file") },
		"no status url":      func(a map[string]any) { delete(a, "status_url") },
		"http status url":    func(a map[string]any) { a["status_url"] = "http://enroll.example.org/status" },
		"status url no host": func(a map[string]any) { a["status_url"] = "https:///attestation/status" },
		"status url #":       func(a map[string]any) { a["status_url"] = "https://android.googleapis.com/attestation/status#" },
		"invalid boot key":   func(a map[string]any) { a["verified_boot_keys"] = []string{"not-hex"} },
		"empty boot key":     func(a map[string]any) { a["verified_boot_keys"] = []string{""} },
		"no app package":     func(a map[string]any) { delete(a, "app_package") },
		"no app certs":       func(a map[string]any) { delete(a, "app_signing_certs") },
		"no app check":       func(a map[string]any) { delete(a, "app_package"); delete(a, "app_signing_certs") },
		"short app digest":   func(a map[string]any) { a["app_signing_certs"] = []string{"ab"} },
		"non-hex app digest": func(a map[string]any) { a["app_signing_certs"] = []string{strings.Repeat("zz", 32)} },
	}
	for name, change := range cases {
		dir, v := valid(t)
		roots := filepath.Join(dir, "att-roots.pem")
		if err := os.WriteFile(roots, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		a := map[string]any{
			"roots_file":        roots,
			"status_url":        "https://android.googleapis.com/attestation/status",
			"app_package":       "org.example.eapenroll",
			"app_signing_certs": []string{digest},
		}
		change(a)
		v["key_attestation"] = a
		_, err := Load(write(t, dir, v))
		ok := name == "complete" || name == "shortest patch age"
		if ok && err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
		if !ok && err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"unknown field":   func(v map[string]any) { v["extra"] = 1 },
		"http public url": func(v map[string]any) { v["public_url"] = "http://enroll.example.org" },
		"url with path":   func(v map[string]any) { v["public_url"] = "https://enroll.example.org/x" },
		"trailing slash":  func(v map[string]any) { v["public_url"] = "https://enroll.example.org:8443/" },
		"empty query":     func(v map[string]any) { v["public_url"] = "https://enroll.example.org?" },
		"fragment":        func(v map[string]any) { v["public_url"] = "https://enroll.example.org#x" },
		"missing file":    func(v map[string]any) { v["device_ca_file"] = "/nonexistent" },
		"no wifi ttl":     func(v map[string]any) { delete(v, "wifi_ttl") },
		"bad duration":    func(v map[string]any) { v["device_ttl"] = "1 year" },
		"long code ttl":   func(v map[string]any) { v["code_ttl"] = "48h" },
		"path traversal":  func(v map[string]any) { v["openbao"].(map[string]any)["wifi_mount"] = "../sys" },
		"same mounts":     func(v map[string]any) { v["openbao"].(map[string]any)["device_mount"] = "pki-radius" },
		"http openbao":    func(v map[string]any) { v["openbao"].(map[string]any)["address"] = "http://openbao:8200" },
		"empty fragment":  func(v map[string]any) { v["public_url"] = "https://enroll.example.org#" },
		"no host":         func(v map[string]any) { v["public_url"] = "https://:8443" },
		"empty port":      func(v map[string]any) { v["public_url"] = "https://enroll.example.org:" },
		"port too large":  func(v map[string]any) { v["public_url"] = "https://enroll.example.org:99999" },
		"port 0":          func(v map[string]any) { v["public_url"] = "https://enroll.example.org:0" },
		"upper scheme":    func(v map[string]any) { v["public_url"] = "HTTPS://enroll.example.org" },
		"openbao no host": func(v map[string]any) { v["openbao"].(map[string]any)["address"] = "https://:8200" },
		"openbao userinfo": func(v map[string]any) {
			v["openbao"].(map[string]any)["address"] = "https://u:p@openbao.example.org:8200"
		},
		"openbao query": func(v map[string]any) {
			v["openbao"].(map[string]any)["address"] = "https://openbao.example.org:8200?foo=bar"
		},
		"openbao fragment": func(v map[string]any) {
			v["openbao"].(map[string]any)["address"] = "https://openbao.example.org:8200#frag"
		},
		"no openbao ca":      func(v map[string]any) { delete(v["openbao"].(map[string]any), "ca_file") },
		"no wifi key curves": func(v map[string]any) { v["wifi_key_curves"] = []string{} },
		"wifi key P-256":     func(v map[string]any) { v["wifi_key_curves"] = []string{"P-256"} },
		"wifi key lowercase": func(v map[string]any) { v["wifi_key_curves"] = []string{"p-521"} },
		"wifi key twice":     func(v map[string]any) { v["wifi_key_curves"] = []string{"P-521", "P-521"} },
	} {
		dir, v := valid(t)
		change(v)
		if _, err := Load(write(t, dir, v)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadTrailingData(t *testing.T) {
	for _, suffix := range []string{"}", "]", `} {"extra": 1}`, `] "garbage"`, `{}`, "x"} {
		dir, v := valid(t)
		p := write(t, dir, v)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, append(raw, "\n"+suffix...), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("trailing %q accepted", suffix)
		}
	}
	dir, v := valid(t)
	p := write(t, dir, v)
	raw, _ := os.ReadFile(p)
	if err := os.WriteFile(p, append(raw, " \n\t\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Errorf("trailing whitespace: %v", err)
	}
}

func TestCheckHTTPSURL(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		parts URLParts
	}{
		{"https://enroll.example.org", 0},
		{"https://enroll.example.org:8443", 0},
		{"https://192.0.2.1:8200", 0},
		{"https://[2001:db8::1]:8200", 0},
		{"https://openbao.example.org:8200/prefix", URLPath},
		{"https://android.googleapis.com/attestation/status", URLPath},
		{"https://status.example.org/list?format=json", URLPath | URLQuery},
	} {
		if err := CheckHTTPSURL(tc.raw, tc.parts); err != nil {
			t.Errorf("%s refused: %v", tc.raw, err)
		}
	}
	for _, tc := range []struct {
		raw   string
		parts URLParts
	}{
		{"https://enroll.example.org/", 0},
		{"https://enroll.example.org?a=b", URLPath},
		{"https://enroll.example.org/x?", URLPath | URLQuery},
		{"https:enroll.example.org", 0},
		{"https://[2001:db8::1]:", 0},
	} {
		if err := CheckHTTPSURL(tc.raw, tc.parts); err == nil {
			t.Errorf("%s accepted", tc.raw)
		}
	}
}

// The TLS key and the AppRole credential files must not be writable by
// the group or accessible by others: 0640 or stricter.
func TestSecretFileModes(t *testing.T) {
	pathOf := func(v map[string]any, field string) string {
		if field == "tls_key_file" {
			return v[field].(string)
		}
		return v["openbao"].(map[string]any)[strings.TrimPrefix(field, "openbao.")].(string)
	}
	for _, field := range []string{"tls_key_file", "openbao.role_id_file", "openbao.secret_id_file"} {
		for _, mode := range []os.FileMode{0o600, 0o640, 0o400} {
			dir, v := valid(t)
			p := pathOf(v, field)
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(write(t, dir, v)); err != nil {
				t.Errorf("%s mode %04o refused: %v", field, mode, err)
			}
		}
		for _, mode := range []os.FileMode{0o644, 0o660, 0o604, 0o602, 0o700, 0o740, 0o750} {
			dir, v := valid(t)
			p := pathOf(v, field)
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
			_, err := Load(write(t, dir, v))
			if err == nil {
				t.Errorf("%s mode %04o accepted", field, mode)
				continue
			}
			for _, want := range []string{field, p, fmt.Sprintf("%04o", mode), "0640 or stricter"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s mode %04o: error %q does not contain %q", field, mode, err, want)
				}
			}
		}
	}
}

// ReadCertificates accepts only PEM certificates surrounded by
// whitespace: junk around a block, or a corrupt block that pem.Decode
// would skip, is refused.
func TestReadCertificatesStrict(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0x1234), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	corrupt := "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"
	writeCerts := func(content string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "certs.pem")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, tc := range map[string]struct {
		content string
		want    int
	}{
		"one certificate":       {cert, 1},
		"whitespace around two": {"\n\t" + cert + " \r\n" + cert + "\n", 2},
	} {
		certs, err := ReadCertificates(writeCerts(tc.content))
		if err != nil || len(certs) != tc.want {
			t.Errorf("%s: %d certificates, %v; want %d", name, len(certs), err, tc.want)
		}
	}
	for name, tc := range map[string]struct {
		content string
		want    string
	}{
		"junk before":          {"garbage\n" + cert, "PEM data that isn't a certificate"},
		"junk between":         {cert + "garbage\n" + cert, "PEM data that isn't a certificate"},
		"junk after":           {cert + "garbage", "PEM data that isn't a certificate"},
		"corrupted then valid": {corrupt + cert, "malformed PEM block"},
		"valid then corrupted": {cert + corrupt, "malformed PEM block"},
		"empty":                {"", "no certificate"},
		"whitespace only":      {" \n\t", "no certificate"},
		"private key block": {string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})),
			"unexpected PEM block"},
	} {
		p := writeCerts(tc.content)
		certs, err := ReadCertificates(p)
		if err == nil || len(certs) != 0 {
			t.Errorf("%s: %d certificates, %v; want a refusal", name, len(certs), err)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), p) {
			t.Errorf("%s: error %q, want %q naming %s", name, err, tc.want, p)
		}
	}
}

func TestServerSLHDSA(t *testing.T) {
	profile := map[string]any{"ssid": "Example Net", "server_domain": "radius.example.org"}
	for name, c := range map[string]struct {
		change func(v map[string]any, key string)
		want   string // part of the error, "" for none
	}{
		"key and standby": {func(v map[string]any, key string) {
			v["server_slh_dsa"] = map[string]any{"key_file": key, "standby_key": strings.Repeat("0a", 32)}
		}, ""},
		"no standby": {func(v map[string]any, key string) {
			v["server_slh_dsa"] = map[string]any{"key_file": key}
			v["require_slh_dsa_key"] = true
			v["require_pq_key_exchange"] = true
		}, ""},
		"no key file": {func(v map[string]any, _ string) {
			v["server_slh_dsa"] = map[string]any{}
		}, "server_slh_dsa.key_file is required"},
		"uppercase standby": {func(v map[string]any, key string) {
			v["server_slh_dsa"] = map[string]any{"key_file": key, "standby_key": strings.Repeat("0A", 32)}
		}, "standby_key"},
		"short standby": {func(v map[string]any, key string) {
			v["server_slh_dsa"] = map[string]any{"key_file": key, "standby_key": "0a"}
		}, "standby_key"},
		"readable key file": {func(v map[string]any, key string) {
			os.Chmod(key, 0o644)
			v["server_slh_dsa"] = map[string]any{"key_file": key}
		}, "0640 or stricter"},
		"no wifi_profile": {func(v map[string]any, key string) {
			v["server_slh_dsa"] = map[string]any{"key_file": key}
			delete(v, "wifi_profile")
		}, "server_slh_dsa requires wifi_profile"},
		"required without server key": {func(v map[string]any, _ string) {
			v["require_slh_dsa_key"] = true
		}, "require_slh_dsa_key requires server_slh_dsa"},
	} {
		dir, v := valid(t)
		key := filepath.Join(dir, "slh")
		if err := os.WriteFile(key, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		p := map[string]any{"server_ca_file": key}
		for k, x := range profile {
			p[k] = x
		}
		v["wifi_profile"] = p
		c.change(v, key)
		_, err := Load(write(t, dir, v))
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestMetricsListen(t *testing.T) {
	dir, v := valid(t)
	for _, addr := range []string{"", "127.0.0.1:9400", "[::1]:9400"} {
		v["metrics_listen"] = addr
		if c, err := Load(write(t, dir, v)); err != nil || c.MetricsListen != addr {
			t.Errorf("%q: %v", addr, err)
		}
	}
	for _, addr := range []string{":9400", "0.0.0.0:9400", "[::]:9400", "localhost:9400", "192.0.2.1:9400", "127.0.0.1:0", "127.0.0.1:65536", "[::1%lo]:9400", "[::ffff:127.0.0.1]:9400"} {
		v["metrics_listen"] = addr
		if _, err := Load(write(t, dir, v)); err == nil || !strings.Contains(err.Error(), "metrics_listen") {
			t.Errorf("accepted %q: %v", addr, err)
		}
	}
}
