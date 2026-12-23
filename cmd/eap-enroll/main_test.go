// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestServerKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	var created, shown bytes.Buffer
	if err := serverKey([]string{path}, &shown); err == nil {
		t.Error("a missing file was accepted without -new")
	}
	if err := serverKey([]string{"-new", path}, &created); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}\n$`).Match(created.Bytes()) {
		t.Errorf("output %q", created.String())
	}
	if err := serverKey([]string{path}, &shown); err != nil || shown.String() != created.String() {
		t.Errorf("fingerprint of the file %q %v, want %q", shown.String(), err, created.String())
	}
	before, _ := os.ReadFile(path)
	if err := serverKey([]string{"-new", path}, &shown); err == nil {
		t.Error("an existing key was overwritten")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("the key file changed")
	}
	if err := serverKey(nil, &shown); err == nil {
		t.Error("no file was accepted")
	}
}
