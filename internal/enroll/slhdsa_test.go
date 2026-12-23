// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"crypto/sha512"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/nosini/eap-enroll-server/internal/slhdsa"
)

// clientMessageV2 builds the version 2 message from the protocol
// description, independently of the service's signedMessageV2.
func clientMessageV2(purpose string, exporter, cert, keyHash, body []byte, method, path string) []byte {
	m := append([]byte("eap-enroll signature v2"), 0)
	m = append(m, (purpose + strings.Repeat("\x00", 16-len(purpose)))...)
	m = append(m, exporter...)
	if cert == nil {
		m = append(m, make([]byte, 64)...)
	} else {
		h := sha512.Sum512(cert)
		m = append(m, h[:]...)
	}
	m = append(m, keyHash...)
	h := sha512.Sum512(body)
	m = append(m, h[:]...)
	return append(m, method+" "+path...)
}

func genSLHKey(t testing.TB) *slhdsa.PrivateKey {
	t.Helper()
	k, err := slhdsa.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// serverKeyConfig configures a new server key (and the Wi-Fi profile it
// needs), and returns it.
func serverKeyConfig(t *testing.T, cfg map[string]any, dir string) *slhdsa.PrivateKey {
	t.Helper()
	k := genSLHKey(t)
	pem, err := k.PEM()
	if err != nil {
		t.Fatal(err)
	}
	cfg["server_slh_dsa"] = map[string]any{
		"key_file": writeFile(t, dir, "slh-dsa.pem", string(pem)), "standby_key": strings.Repeat("ab", 32),
	}
	cfg["wifi_profile"] = map[string]any{
		"ssid": "Home Net", "server_domain": "radius.example.org",
		"server_ca_file": writeFile(t, dir, "radius-ca.pem", pemCert(newRoot(t, "RADIUS CA").cert)),
	}
	return k
}

func TestSignedMessageV2Vectors(t *testing.T) {
	seq := func(from, to int) (b []byte) {
		for i := from; i < to; i++ {
			b = append(b, byte(i))
		}
		return b
	}
	root, _ := hex.DecodeString("42cffe64ddbd6731063752684df77c8b58c225dc6b491208916b654ea1393176")
	slhKey := append(seq(0x40, 0x60), root...)
	const est = "/.well-known/est/"
	for _, v := range []struct {
		name, purpose string
		cert          []byte
		keys          keyHeaders
		body, path    string
		want          string
	}{
		{"renewal", "request", []byte("client certificate"),
			keyHeaders{[]byte("attestation chain"), []byte("ML-DSA key chain"), slhKey},
			"TUlJQg==", est + "device/simplereenroll", `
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
766963652f73696d706c657265656e726f6c6c`},
		{"setup", "new-key", nil, keyHeaders{slhdsaKey: slhKey},
			"TUlJQg==", est + "device/simpleenroll", `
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
766963652f73696d706c65656e726f6c6c`},
		{"server", "server", []byte("server certificate"), keyHeaders{},
			"", est + "server/proof", `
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
727665722f70726f6f66`},
	} {
		got := signedMessageV2(v.purpose, seq(0, 64), v.cert, v.keys, []byte(v.body), "POST", v.path)
		if want := strings.ReplaceAll(v.want, "\n", ""); hex.EncodeToString(got) != want {
			t.Errorf("%s:\n got %x\nwant %s", v.name, got, want)
		}
	}
}
