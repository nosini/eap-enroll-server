// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package config

import (
	"encoding/json"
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
