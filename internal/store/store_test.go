// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "enroll.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestCheckCode(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	hash := []byte("code-hash")
	if err := s.CheckCode(ctx, hash, now); !errors.Is(err, ErrCodeInvalid) {
		t.Errorf("unknown code: %v", err)
	}
	if err := s.CreateCode(ctx, hash, "alice", "Phone", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckCode(ctx, hash, now); err != nil {
		t.Errorf("usable code: %v", err)
	}
	if _, err := s.UseCode(ctx, hash, "00000000-0000-4000-8000-000000000001", now); err != nil {
		t.Fatalf("use code: %v", err)
	}
	if err := s.CheckCode(ctx, hash, now); !errors.Is(err, ErrCodeUsed) {
		t.Errorf("used code: %v", err)
	}

	// An expired code is reported as expired, and checking it doesn't
	// use it up.
	other := []byte("other-hash")
	if err := s.CreateCode(ctx, other, "alice", "Phone", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckCode(ctx, other, now.Add(time.Minute)); !errors.Is(err, ErrCodeExpired) {
		t.Errorf("expired code: %v", err)
	}
	if err := s.CheckCode(ctx, other, now); err != nil {
		t.Errorf("usable after an expiry check: %v", err)
	}
	if _, err := s.UseCode(ctx, other, "00000000-0000-4000-8000-000000000002", now); err != nil {
		t.Errorf("use after an expiry check: %v", err)
	}
}

func TestCertificateLimits(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	hash := []byte("code-hash")
	if err := s.CreateCode(ctx, hash, "alice", "Phone", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	dev, err := s.UseCode(ctx, hash, "00000000-0000-4000-8000-000000000003", now)
	if err != nil {
		t.Fatal(err)
	}
	add := func(kind, serial string, issued time.Time) error {
		_, err := s.AddCertificate(ctx, Certificate{
			Serial: serial, Kind: kind, DeviceID: dev.ID,
			Issued: issued, NotAfter: issued.Add(48 * time.Hour),
		}, "")
		return err
	}

	// The sixth valid Wi-Fi certificate is refused in the transaction.
	for i := 0; i < maxValidWifi; i++ {
		if err := add(KindWifi, fmt.Sprintf("wifi%d", i), now); err != nil {
			t.Fatalf("wifi %d: %v", i, err)
		}
	}
	if err := add(KindWifi, "wifi5", now); !errors.Is(err, ErrTooManyCertificates) {
		t.Errorf("sixth valid Wi-Fi certificate: %v", err)
	}
	if err := s.CheckIssue(ctx, dev.ID, KindWifi, "", now); !errors.Is(err, ErrTooManyCertificates) {
		t.Errorf("check at the valid cap: %v", err)
	}
	// A revoked certificate frees a slot.
	if err := s.MarkRevoked(ctx, KindWifi, "wifi0", now); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckIssue(ctx, dev.ID, KindWifi, "", now); err != nil {
		t.Errorf("check after revoking one: %v", err)
	}
	if err := add(KindWifi, "wifi5", now); err != nil {
		t.Errorf("add after revoking one: %v", err)
	}
	// Expired ones don't count as valid either.
	if err := s.CheckIssue(ctx, dev.ID, KindWifi, "", now.Add(3*24*time.Hour)); err != nil {
		t.Errorf("expired certificates count as valid: %v", err)
	}

	// Device credentials: five in 24 hours, revoked ones included, and
	// three valid at most.
	for i := 0; i < maxIssuedDevice; i++ {
		serial := fmt.Sprintf("device%d", i)
		if err := add(KindDevice, serial, now); err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
		if err := s.MarkRevoked(ctx, KindDevice, serial, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CheckIssue(ctx, dev.ID, KindDevice, "", now); !errors.Is(err, ErrTooManyCertificates) {
		t.Errorf("check at the 24 hour cap: %v", err)
	}
	// The transaction enforces it too, so concurrent requests that all
	// passed the check can't exceed it.
	if err := add(KindDevice, "device5", now); !errors.Is(err, ErrTooManyCertificates) {
		t.Errorf("add at the 24 hour cap: %v", err)
	}
	if err := add(KindDevice, "device5", now.Add(issuanceWindow+time.Minute)); err != nil {
		t.Errorf("add after the window: %v", err)
	}
	if err := s.CheckIssue(ctx, dev.ID, KindDevice, "", now.Add(issuanceWindow+time.Minute)); err != nil {
		t.Errorf("check after the window: %v", err)
	}
}

func TestPruneDevices(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	device := func(n int) Device {
		t.Helper()
		hash := []byte(fmt.Sprintf("code-%d", n))
		if err := s.CreateCode(ctx, hash, "alice", fmt.Sprintf("Phone %d", n), now, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		d, err := s.UseCode(ctx, hash, fmt.Sprintf("00000000-0000-4000-8000-%012d", n), now)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	add := func(d Device, kind, serial string, notAfter time.Time) {
		t.Helper()
		if _, err := s.AddCertificate(ctx, Certificate{
			Serial: serial, Kind: kind, DeviceID: d.ID, Issued: now.Add(-time.Hour), NotAfter: notAfter,
		}, ""); err != nil {
			t.Fatal(err)
		}
	}
	disable := func(d Device) {
		t.Helper()
		if _, _, err := s.DisableDevice(ctx, d.ID, now); err != nil {
			t.Fatal(err)
		}
	}

	// Enabled: never deleted, even without valid certificates.
	enabled := device(1)
	add(enabled, KindDevice, "d1", now.Add(-time.Minute))
	// Disabled, all certificates revoked: deleted.
	revoked := device(2)
	add(revoked, KindDevice, "d2", now.Add(time.Hour))
	add(revoked, KindWifi, "w2", now.Add(time.Hour))
	disable(revoked)
	for _, c := range []struct{ kind, serial string }{{KindDevice, "d2"}, {KindWifi, "w2"}} {
		if err := s.MarkRevoked(ctx, c.kind, c.serial, now); err != nil {
			t.Fatal(err)
		}
	}
	// Disabled, the unrevoked certificate has expired: deleted.
	expired := device(3)
	add(expired, KindWifi, "w3", now.Add(-time.Minute))
	disable(expired)
	// Disabled without certificates: deleted.
	empty := device(4)
	disable(empty)
	// Disabled but a certificate is still valid and unrevoked (the
	// revocation failed): kept for a disable rerun.
	unfinished := device(5)
	add(unfinished, KindWifi, "w5", now.Add(time.Hour))
	disable(unfinished)

	pruned, pending, err := s.PruneDevices(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(list []Device) []string {
		var out []string
		for _, d := range list {
			out = append(out, d.ID)
		}
		return out
	}
	if got, want := fmt.Sprint(ids(pruned)), fmt.Sprint([]string{revoked.ID, expired.ID, empty.ID}); got != want {
		t.Errorf("pruned %s, want %s", got, want)
	}
	if got, want := fmt.Sprint(ids(pending)), fmt.Sprint([]string{unfinished.ID}); got != want {
		t.Errorf("pending %s, want %s", got, want)
	}
	for _, d := range []Device{revoked, expired, empty} {
		if _, err := s.Device(ctx, d.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("device %s still there: %v", d.ID, err)
		}
	}
	for _, c := range []struct{ kind, serial string }{{KindDevice, "d2"}, {KindWifi, "w2"}, {KindWifi, "w3"}} {
		if _, err := s.Certificate(ctx, c.kind, c.serial); !errors.Is(err, ErrNotFound) {
			t.Errorf("certificate %s %s still there: %v", c.kind, c.serial, err)
		}
	}
	for _, d := range []Device{enabled, unfinished} {
		if _, err := s.Device(ctx, d.ID); err != nil {
			t.Errorf("device %s deleted: %v", d.ID, err)
		}
	}
	if _, err := s.Certificate(ctx, KindWifi, "w5"); err != nil {
		t.Errorf("pending device's certificate deleted: %v", err)
	}

	// Once the revocation is recorded, the next prune deletes it.
	if err := s.MarkRevoked(ctx, KindWifi, "w5", now); err != nil {
		t.Fatal(err)
	}
	pruned, pending, err = s.PruneDevices(ctx, now)
	if err != nil || len(pruned) != 1 || pruned[0].ID != unfinished.ID || len(pending) != 0 {
		t.Errorf("second prune: %v %v %v", ids(pruned), ids(pending), err)
	}
}

func TestCredentialUse(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	hash := []byte("code-hash")
	if err := s.CreateCode(ctx, hash, "alice", "Phone", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	dev, err := s.UseCode(ctx, hash, "00000000-0000-4000-8000-000000000005", now)
	if err != nil {
		t.Fatal(err)
	}
	// renew records serial as issued with presented and returns the
	// unused credentials that superseded.
	renew := func(serial, presented string) ([]string, error) {
		return s.AddCertificate(ctx, Certificate{
			Serial: serial, Kind: KindDevice, DeviceID: dev.ID, Issued: now, NotAfter: now.Add(time.Hour),
		}, presented)
	}
	add := func(serial, presented string) []string {
		t.Helper()
		got, err := renew(serial, presented)
		if err != nil {
			t.Fatalf("add %s with %q: %v", serial, presented, err)
		}
		return got
	}
	state := func(serial string) Certificate {
		t.Helper()
		c, err := s.Certificate(ctx, KindDevice, serial)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	add("a", "")
	if err := s.UseCredential(ctx, dev.ID, "a", now); err != nil {
		t.Fatalf("use a: %v", err)
	}
	if c := state("a"); c.Used == nil || c.Superseded != nil {
		t.Errorf("a after use: %+v", c)
	}
	if err := s.UseCredential(ctx, "00000000-0000-4000-8000-000000000006", "a", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("another device's credential: %v", err)
	}

	// Two renewals with a; recording c replaces b, which was never used.
	if got := add("b", "a"); len(got) != 0 {
		t.Fatalf("first renewal superseded %v", got)
	}
	if got := add("c", "a"); len(got) != 1 || got[0] != "b" {
		t.Fatalf("second renewal superseded %v", got)
	}
	if c := state("b"); c.Superseded == nil {
		t.Error("b not superseded")
	}
	if c := state("a"); c.Superseded != nil {
		t.Error("the presented credential was superseded")
	}
	if err := s.UseCredential(ctx, dev.ID, "b", now); !errors.Is(err, ErrSuperseded) {
		t.Errorf("use of a replaced renewal: %v", err)
	}

	// Using c supersedes a; a is then refused.
	if err := s.UseCredential(ctx, dev.ID, "c", now); err != nil {
		t.Fatalf("use c: %v", err)
	}
	if err := s.UseCredential(ctx, dev.ID, "a", now); !errors.Is(err, ErrSuperseded) {
		t.Errorf("use of a superseded credential: %v", err)
	}
	// A request that authenticated with a before c was used can't record
	// anything any more, neither a renewal nor a Wi-Fi certificate.
	if _, err := renew("x", "a"); !errors.Is(err, ErrSuperseded) {
		t.Errorf("renewal with a superseded credential: %v", err)
	}
	if _, err := s.AddCertificate(ctx, Certificate{
		Serial: "w", Kind: KindWifi, DeviceID: dev.ID, Issued: now, NotAfter: now.Add(time.Hour),
	}, "a"); !errors.Is(err, ErrSuperseded) {
		t.Errorf("Wi-Fi certificate with a superseded credential: %v", err)
	}
	if err := s.CheckIssue(ctx, dev.ID, KindWifi, "a", now); !errors.Is(err, ErrSuperseded) {
		t.Errorf("check with a superseded credential: %v", err)
	}
	if _, err := s.Certificate(ctx, KindDevice, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("refused renewal recorded: %v", err)
	}
	if _, err := renew("x", "nonexistent"); !errors.Is(err, ErrNotFound) {
		t.Errorf("renewal with an unknown credential: %v", err)
	}
	// Used credentials are never replaced as unused.
	if got := add("d", "c"); len(got) != 0 {
		t.Errorf("renewal with c superseded %v", got)
	}

	list, err := s.SupersededCertificates(ctx, dev.ID, now)
	if err != nil || len(list) != 2 || list[0].Serial != "a" || list[1].Serial != "b" {
		t.Fatalf("superseded: %+v %v", list, err)
	}
	if err := s.MarkRevoked(ctx, KindDevice, "a", now); err != nil {
		t.Fatal(err)
	}
	if list, err := s.SupersededCertificates(ctx, dev.ID, now); err != nil || len(list) != 1 {
		t.Errorf("superseded after revoking one: %+v %v", list, err)
	}

	// Superseded credentials don't count as valid: c and d.
	var valid int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM certificates`).Scan(&valid); err != nil || valid != 4 {
		t.Fatalf("certificates: %d %v", valid, err)
	}
	add("e", "") // the third valid one
	if err := s.CheckIssue(ctx, dev.ID, KindDevice, "", now); !errors.Is(err, ErrTooManyCertificates) {
		t.Errorf("check at the cap: %v", err)
	}
}

// Unused renewals don't count against the valid cap for the next renewal
// with the same credential, which replaces them. A database where they
// weren't replaced (before the replacing moved into AddCertificate's
// transaction) recovers with the next renewal.
func TestRenewalAtValidCap(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	hash := []byte("code-hash")
	if err := s.CreateCode(ctx, hash, "alice", "Phone", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	dev, err := s.UseCode(ctx, hash, "00000000-0000-4000-8000-000000000013", now)
	if err != nil {
		t.Fatal(err)
	}
	add := func(serial, presented string) ([]string, error) {
		return s.AddCertificate(ctx, Certificate{
			Serial: serial, Kind: KindDevice, DeviceID: dev.ID, Issued: now, NotAfter: now.Add(time.Hour),
		}, presented)
	}
	// a is in use; b and c are unused renewals that weren't replaced.
	for _, serial := range []string{"a", "b", "c"} {
		if _, err := add(serial, ""); err != nil {
			t.Fatal(err)
		}
		if serial == "a" {
			if err := s.UseCredential(ctx, dev.ID, "a", now); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.CheckIssue(ctx, dev.ID, KindDevice, "", now); !errors.Is(err, ErrTooManyCertificates) {
		t.Fatalf("not at the cap: %v", err)
	}
	if err := s.CheckIssue(ctx, dev.ID, KindDevice, "a", now); err != nil {
		t.Errorf("check for a renewal with a: %v", err)
	}
	if got, err := add("d", "a"); err != nil || len(got) != 2 || got[0] != "b" || got[1] != "c" {
		t.Errorf("renewal with a: superseded %v, %v", got, err)
	}
}

// Another device's credential can't authorise issuing.
func TestCheckIssueOtherDevice(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	var devs []Device
	for i, id := range []string{"00000000-0000-4000-8000-000000000011", "00000000-0000-4000-8000-000000000012"} {
		hash := []byte(fmt.Sprintf("code-%d", i))
		if err := s.CreateCode(ctx, hash, "alice", "Phone", now, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		d, err := s.UseCode(ctx, hash, id, now)
		if err != nil {
			t.Fatal(err)
		}
		devs = append(devs, d)
	}
	if _, err := s.AddCertificate(ctx, Certificate{
		Serial: "a", Kind: KindDevice, DeviceID: devs[0].ID, Issued: now, NotAfter: now.Add(time.Hour),
	}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddCertificate(ctx, Certificate{
		Serial: "w", Kind: KindWifi, DeviceID: devs[1].ID, Issued: now, NotAfter: now.Add(time.Hour),
	}, "a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("another device's credential: %v", err)
	}
	if _, _, err := s.DisableDevice(ctx, devs[0].ID, now); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckIssue(ctx, devs[0].ID, KindWifi, "a", now); !errors.Is(err, ErrDeviceDisabled) {
		t.Errorf("disabled device: %v", err)
	}
}

// createVersion1 creates a version 1 database, in the rollback journal
// mode a new SQLite file has.
func createVersion1(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE codes (hash BLOB PRIMARY KEY, username TEXT NOT NULL, label TEXT NOT NULL,
			created INTEGER NOT NULL, expires INTEGER NOT NULL, used INTEGER) STRICT`,
		`CREATE TABLE devices (id TEXT PRIMARY KEY, username TEXT NOT NULL, label TEXT NOT NULL,
			created INTEGER NOT NULL, disabled INTEGER) STRICT`,
		`CREATE TABLE certificates (serial TEXT NOT NULL,
			kind TEXT NOT NULL CHECK (kind IN ('device', 'wifi')),
			device_id TEXT NOT NULL REFERENCES devices(id), issued INTEGER NOT NULL,
			not_after INTEGER NOT NULL, revoked INTEGER, PRIMARY KEY (kind, serial)) STRICT`,
		`CREATE INDEX certificates_device ON certificates(device_id)`,
		`INSERT INTO devices VALUES ('d', 'alice', 'Phone', 1, NULL)`,
		`INSERT INTO certificates VALUES ('old', 'device', 'd', 1, 9999999999, 5)`,
		`INSERT INTO certificates VALUES ('new', 'device', 'd', 2, 9999999999, NULL)`,
		`INSERT INTO certificates VALUES ('w', 'wifi', 'd', 2, 9999999999, 7)`,
		`PRAGMA user_version = 1`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
}

// The upgrade from the previous release: version 2 gains the ML-DSA key
// column, existing credentials keep their state and have no key.
func TestMigrateFromVersion2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE codes (hash BLOB PRIMARY KEY, username TEXT NOT NULL, label TEXT NOT NULL,
			created INTEGER NOT NULL, expires INTEGER NOT NULL, used INTEGER) STRICT`,
		`CREATE TABLE devices (id TEXT PRIMARY KEY, username TEXT NOT NULL, label TEXT NOT NULL,
			created INTEGER NOT NULL, disabled INTEGER) STRICT`,
		`CREATE TABLE certificates (serial TEXT NOT NULL,
			kind TEXT NOT NULL CHECK (kind IN ('device', 'wifi')),
			device_id TEXT NOT NULL REFERENCES devices(id), issued INTEGER NOT NULL,
			not_after INTEGER NOT NULL, revoked INTEGER, used INTEGER, superseded INTEGER,
			PRIMARY KEY (kind, serial)) STRICT`,
		`CREATE INDEX certificates_device ON certificates(device_id)`,
		`INSERT INTO devices VALUES ('d', 'alice', 'Phone', 1, NULL)`,
		`INSERT INTO certificates VALUES ('old', 'device', 'd', 1, 9999999999, 5, 3, 4)`,
		`INSERT INTO certificates VALUES ('new', 'device', 'd', 2, 9999999999, NULL, 4, NULL)`,
		`PRAGMA user_version = 2`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	c, err := s.Certificate(ctx, KindDevice, "new")
	if err != nil || c.Used == nil || c.Used.Unix() != 4 || c.Superseded != nil || c.MLDSAKey != nil {
		t.Errorf("current credential after migration: %+v %v", c, err)
	}
	if c, err := s.Certificate(ctx, KindDevice, "old"); err != nil || c.Superseded == nil || c.Superseded.Unix() != 4 {
		t.Errorf("superseded credential after migration: %+v %v", c, err)
	}
	now := time.Now()
	if _, err := s.AddCertificate(ctx, Certificate{Serial: "next", Kind: KindDevice, DeviceID: "d",
		Issued: now, NotAfter: now.Add(time.Hour), MLDSAKey: []byte{1}}, "new"); err != nil {
		t.Fatal(err)
	}
	if c, err := s.Certificate(ctx, KindDevice, "next"); err != nil || len(c.MLDSAKey) != 1 {
		t.Errorf("credential with key after migration: %+v %v", c, err)
	}
	var version int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Errorf("version %d %v", version, err)
	}
}

func TestMigrateFromVersion1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.db")
	createVersion1(t, path)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	old, err := s.Certificate(ctx, KindDevice, "old")
	if err != nil || old.Superseded == nil || old.Superseded.Unix() != 5 {
		t.Errorf("revoked device credential after migration: %+v %v", old, err)
	}
	if c, err := s.Certificate(ctx, KindDevice, "new"); err != nil || c.Superseded != nil || c.Used != nil || c.MLDSAKey != nil {
		t.Errorf("current device credential after migration: %+v %v", c, err)
	}
	if c, err := s.Certificate(ctx, KindWifi, "w"); err != nil || c.Superseded != nil {
		t.Errorf("Wi-Fi certificate after migration: %+v %v", c, err)
	}
	if err := s.UseCredential(ctx, "d", "old", time.Now()); !errors.Is(err, ErrSuperseded) {
		t.Errorf("revoked credential after migration: %v", err)
	}
	var version int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Errorf("version %d %v", version, err)
	}
}

// A device credential keeps its ML-DSA key; one without has none.
func TestCertificateMLDSAKey(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	if err := s.CreateCode(ctx, []byte("h"), "alice", "Phone", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UseCode(ctx, []byte("h"), "d", now); err != nil {
		t.Fatal(err)
	}
	key := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	for _, c := range []Certificate{
		{Serial: "a", Kind: KindDevice, DeviceID: "d", Issued: now, NotAfter: now.Add(time.Hour), MLDSAKey: key},
		{Serial: "b", Kind: KindWifi, DeviceID: "d", Issued: now, NotAfter: now.Add(time.Hour)},
	} {
		if _, err := s.AddCertificate(ctx, c, ""); err != nil {
			t.Fatal(err)
		}
	}
	if c, err := s.Certificate(ctx, KindDevice, "a"); err != nil || string(c.MLDSAKey) != string(key) {
		t.Errorf("credential with a key: %x %v", c.MLDSAKey, err)
	}
	if c, err := s.Certificate(ctx, KindWifi, "b"); err != nil || c.MLDSAKey != nil {
		t.Errorf("certificate without a key: %x %v", c.MLDSAKey, err)
	}
}

// UseCredential checks in its transaction that the device is enabled, and
// DisableDevice reports whether it already was disabled.
func TestDisabledDeviceCredential(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	hash := []byte("code-hash")
	if err := s.CreateCode(ctx, hash, "alice", "Phone", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	dev, err := s.UseCode(ctx, hash, "00000000-0000-4000-8000-000000000014", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddCertificate(ctx, Certificate{
		Serial: "a", Kind: KindDevice, DeviceID: dev.ID, Issued: now, NotAfter: now.Add(time.Hour),
	}, ""); err != nil {
		t.Fatal(err)
	}
	d, already, err := s.DisableDevice(ctx, dev.ID, now)
	if err != nil || already || d.Disabled == nil || d.Disabled.Unix() != now.Unix() {
		t.Fatalf("disable: %+v %v %v", d, already, err)
	}
	if err := s.UseCredential(ctx, dev.ID, "a", now); !errors.Is(err, ErrDeviceDisabled) {
		t.Errorf("credential of a disabled device: %v", err)
	}
	if c, err := s.Certificate(ctx, KindDevice, "a"); err != nil || c.Used != nil {
		t.Errorf("credential of a disabled device marked used: %+v %v", c, err)
	}
	d, already, err = s.DisableDevice(ctx, dev.ID, now.Add(time.Hour))
	if err != nil || !already || d.Disabled == nil || d.Disabled.Unix() != now.Unix() {
		t.Errorf("disable again: %+v %v %v", d, already, err)
	}
	if _, _, err := s.DisableDevice(ctx, "00000000-0000-4000-8000-000000000015", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown device: %v", err)
	}
}

// TestOpenInvalidVersion checks that a database with a schema version
// this program can't have written is refused with an error.
func TestOpenInvalidVersion(t *testing.T) {
	for _, version := range []int{-1, schemaVersion + 1} {
		path := filepath.Join(t.TempDir(), "enroll.db")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, version)); err != nil {
			t.Fatal(err)
		}
		db.Close()
		if s, err := Open(path); err == nil {
			s.Close()
			t.Errorf("schema version %d accepted", version)
		}
	}
}

// TestConcurrentOpen opens a database from several connections at once,
// as the server and an admin command may: each must wait for the others
// instead of failing, and the database ends up in WAL mode. A new file
// and a version 1 one (which also needs migrating) start in rollback
// journal mode.
func TestConcurrentOpen(t *testing.T) {
	for _, version1 := range []bool{false, true} {
		for round := range 10 {
			path := filepath.Join(t.TempDir(), "enroll.db")
			if version1 {
				createVersion1(t, path)
			}
			errs := make(chan error, 8)
			var wg sync.WaitGroup
			for range cap(errs) {
				wg.Go(func() {
					s, err := Open(path)
					if err == nil {
						err = s.Close()
					}
					errs <- err
				})
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Errorf("version 1 %v, round %d: %v", version1, round, err)
				}
			}
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			var mode string
			var version int
			if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
				t.Errorf("version 1 %v, round %d: journal mode %q %v", version1, round, mode, err)
			}
			if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
				t.Errorf("version 1 %v, round %d: schema version %d %v", version1, round, version, err)
			}
			s.Close()
		}
	}
}

// TestUsedCredentialTakesNoWriteLock checks that authenticating with a
// credential that was used before doesn't wait for another writer, while
// the device and credential checks still apply.
func TestUsedCredentialTakesNoWriteLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now()
	hash := []byte("code-hash")
	if err := s.CreateCode(ctx, hash, "alice", "Phone", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	dev, err := s.UseCode(ctx, hash, "00000000-0000-4000-8000-000000000007", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, serial := range []string{"a", "b"} {
		if _, err := s.AddCertificate(ctx, Certificate{
			Serial: serial, Kind: KindDevice, DeviceID: dev.ID, Issued: now, NotAfter: now.Add(time.Hour),
		}, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UseCredential(ctx, dev.ID, "a", now); err != nil {
		t.Fatal(err)
	}

	// Another connection holds the write lock.
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tx, err := other.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	if err := s.UseCredential(short, dev.ID, "a", now); err != nil || time.Since(start) > time.Second {
		t.Errorf("used credential while another connection writes: %v after %v", err, time.Since(start))
	}
	if err := s.UseCredential(short, dev.ID, "missing", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown credential: %v", err)
	}
	if err := s.UseCredential(short, "00000000-0000-4000-8000-000000000008", "a", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown device: %v", err)
	}
	tx.Rollback()

	// Using b supersedes a; a is then refused without a write either.
	if err := s.UseCredential(ctx, dev.ID, "b", now); err != nil {
		t.Fatal(err)
	}
	if err := s.UseCredential(ctx, dev.ID, "a", now); !errors.Is(err, ErrSuperseded) {
		t.Errorf("superseded credential: %v", err)
	}
	if _, _, err := s.DisableDevice(ctx, dev.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := s.UseCredential(ctx, dev.ID, "b", now); !errors.Is(err, ErrDeviceDisabled) {
		t.Errorf("disabled device: %v", err)
	}
}

// Deleted content is zeroed and the pool is bounded.
func TestOpenSecureDeleteAndPoolLimit(t *testing.T) {
	s := newTestStore(t)
	var secureDelete int
	if err := s.db.QueryRow(`PRAGMA secure_delete`).Scan(&secureDelete); err != nil {
		t.Fatal(err)
	}
	if secureDelete != 1 {
		t.Errorf("secure_delete is %d, want 1", secureDelete)
	}
	if got := s.db.Stats().MaxOpenConnections; got != 8 {
		t.Errorf("MaxOpenConnections is %d, want 8", got)
	}
}

// An ML-DSA key is recorded once, globally: neither a second device nor
// a later A->B->A renewal on the same device may reuse it.
func TestMLDSAKeyGloballyUnique(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	device := func(id string) Device {
		t.Helper()
		hash := []byte("code-" + id)
		if err := s.CreateCode(ctx, hash, "alice", "Phone", now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		d, err := s.UseCode(ctx, hash, id, now)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d1 := device("00000000-0000-4000-8000-000000000021")
	d2 := device("00000000-0000-4000-8000-000000000022")
	keyA := []byte{0x30, 0x0a, 0x0a}
	keyB := []byte{0x30, 0x0b, 0x0b}
	keyC := []byte{0x30, 0x0c, 0x0c}
	add := func(d Device, serial, presented string, key []byte) error {
		_, err := s.AddCertificate(ctx, Certificate{
			Serial: serial, Kind: KindDevice, DeviceID: d.ID,
			Issued: now, NotAfter: now.Add(time.Hour), MLDSAKey: key,
		}, presented)
		return err
	}

	if err := add(d1, "a1", "", keyA); err != nil {
		t.Fatalf("first key A: %v", err)
	}
	// The same key on a second device is refused as reused, and the
	// certificate is not recorded.
	err := add(d2, "b1", "", keyA)
	if !errors.Is(err, ErrMLDSAKeyReused) || err == nil || !strings.Contains(err.Error(), "ML-DSA key already used") {
		t.Errorf("same key on a second device: %v, want ErrMLDSAKeyReused", err)
	}
	if _, err := s.Certificate(ctx, KindDevice, "b1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("refused certificate recorded: %v", err)
	}
	// A different key on the second device, and no key at all, are fine.
	if err := add(d2, "b1", "", keyC); err != nil {
		t.Errorf("different key on the second device: %v", err)
	}
	if err := add(d2, "b2", "", nil); err != nil {
		t.Errorf("no key on the second device: %v", err)
	}

	// A->B->A on one device: B is a fine renewal, A again is not, even
	// though A is no longer the newest key of the device.
	if err := add(d1, "a2", "a1", keyB); err != nil {
		t.Fatalf("renewal A->B: %v", err)
	}
	if err := add(d1, "a3", "a2", keyA); !errors.Is(err, ErrMLDSAKeyReused) {
		t.Errorf("renewal B->A with the original key: %v, want ErrMLDSAKeyReused", err)
	}
	if _, err := s.Certificate(ctx, KindDevice, "a3"); !errors.Is(err, ErrNotFound) {
		t.Errorf("refused A->A renewal recorded: %v", err)
	}
}

// createVersion3 creates a version 3 database (ML-DSA key column, no
// unique index) and runs the caller's inserts.
func createVersion3(t *testing.T, path string, inserts ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE codes (hash BLOB PRIMARY KEY, username TEXT NOT NULL, label TEXT NOT NULL,
			created INTEGER NOT NULL, expires INTEGER NOT NULL, used INTEGER) STRICT`,
		`CREATE TABLE devices (id TEXT PRIMARY KEY, username TEXT NOT NULL, label TEXT NOT NULL,
			created INTEGER NOT NULL, disabled INTEGER) STRICT`,
		`CREATE TABLE certificates (serial TEXT NOT NULL,
			kind TEXT NOT NULL CHECK (kind IN ('device', 'wifi')),
			device_id TEXT NOT NULL REFERENCES devices(id), issued INTEGER NOT NULL,
			not_after INTEGER NOT NULL, revoked INTEGER, used INTEGER, superseded INTEGER,
			mldsa_key BLOB, PRIMARY KEY (kind, serial)) STRICT`,
		`CREATE INDEX certificates_device ON certificates(device_id)`,
		`INSERT INTO devices VALUES ('d', 'alice', 'Phone', 1, NULL)`,
	}
	stmts = append(stmts, inserts...)
	stmts = append(stmts, `PRAGMA user_version = 3`)
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
}

// Migration from version 3 adds the unique index and keeps the data.
func TestMigrateFromVersion3(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.db")
	createVersion3(t, path,
		`INSERT INTO certificates VALUES ('a', 'device', 'd', 1, 9999999999, NULL, 2, NULL, x'0a0b')`,
		`INSERT INTO certificates VALUES ('b', 'device', 'd', 2, 9999999999, NULL, NULL, NULL, x'0c0d')`,
		`INSERT INTO certificates VALUES ('w', 'wifi', 'd', 2, 9999999999, NULL, NULL, NULL, NULL)`,
	)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if c, err := s.Certificate(ctx, KindDevice, "a"); err != nil || len(c.MLDSAKey) != 2 || c.MLDSAKey[0] != 0x0a {
		t.Errorf("credential a after migration: %+v %v", c, err)
	}
	if c, err := s.Certificate(ctx, KindDevice, "b"); err != nil || len(c.MLDSAKey) != 2 || c.MLDSAKey[0] != 0x0c {
		t.Errorf("credential b after migration: %+v %v", c, err)
	}
	var version int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Errorf("version %d %v, want %d", version, err, schemaVersion)
	}
	// The index is live: reusing a migrated key is refused as reused.
	now := time.Now()
	if _, err := s.AddCertificate(ctx, Certificate{
		Serial: "next", Kind: KindDevice, DeviceID: "d",
		Issued: now, NotAfter: now.Add(time.Hour), MLDSAKey: []byte{0x0a, 0x0b},
	}, ""); !errors.Is(err, ErrMLDSAKeyReused) {
		t.Errorf("migrated key reused after migration: %v, want ErrMLDSAKeyReused", err)
	}
}

// Duplicated ML-DSA keys in a version 3 database make the migration
// fail with a clear error; the data and version stay untouched.
func TestMigrateVersion3DuplicateMLDSAKeyFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.db")
	createVersion3(t, path,
		`INSERT INTO certificates VALUES ('a', 'device', 'd', 1, 9999999999, NULL, NULL, NULL, x'0102')`,
		`INSERT INTO certificates VALUES ('b', 'device', 'd', 2, 9999999999, NULL, NULL, NULL, x'0102')`,
	)
	s, err := Open(path)
	if err == nil {
		s.Close()
		t.Fatal("migration over duplicate ML-DSA keys accepted")
	}
	if !strings.Contains(err.Error(), "certificates_mldsa_key") || !strings.Contains(err.Error(), "UNIQUE") {
		t.Errorf("migration error %q, want it to name the ML-DSA key index and the UNIQUE failure", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version, count, indexes int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	db.QueryRow(`SELECT count(*) FROM certificates`).Scan(&count)
	db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = 'certificates_mldsa_key'`).Scan(&indexes)
	if version != 3 || count != 2 || indexes != 0 {
		t.Errorf("after failed migration: version %d, certificates %d, index %d; want 3, 2, 0", version, count, indexes)
	}
}

// Version 5 adds the SLH-DSA key. Credentials from before have none, and
// a key belongs to one credential only.
func TestMigrateFromVersion4(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.db")
	createVersion3(t, path,
		`INSERT INTO certificates VALUES ('a', 'device', 'd', 1, 9999999999, NULL, 2, NULL, x'0a0b')`,
		`CREATE UNIQUE INDEX certificates_mldsa_key ON certificates(mldsa_key) WHERE mldsa_key IS NOT NULL`,
	)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 4`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	testSLHDSAKeys(t, s, "a")
}

func TestSLHDSAKeys(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.db.Exec(`INSERT INTO devices VALUES ('d', 'alice', 'Phone', 1, NULL);
		INSERT INTO certificates (serial, kind, device_id, issued, not_after, mldsa_key)
		VALUES ('a', 'device', 'd', 1, 9999999999, x'0a0b')`); err != nil {
		t.Fatal(err)
	}
	testSLHDSAKeys(t, s, "a")
}

// testSLHDSAKeys tests a store with device d and its credential serial,
// which has the ML-DSA key 0a0b and no SLH-DSA key.
func testSLHDSAKeys(t *testing.T, s *Store, serial string) {
	t.Helper()
	ctx := context.Background()
	if c, err := s.Certificate(ctx, KindDevice, serial); err != nil || c.SLHDSAKey != nil || len(c.MLDSAKey) != 2 {
		t.Errorf("credential without SLH-DSA key: %+v %v", c, err)
	}
	add := func(serial string, mldsa, slhdsa []byte) error {
		now := time.Now()
		_, err := s.AddCertificate(ctx, Certificate{Serial: serial, Kind: KindDevice, DeviceID: "d",
			Issued: now, NotAfter: now.Add(time.Hour), MLDSAKey: mldsa, SLHDSAKey: slhdsa}, "")
		return err
	}
	key := []byte{1, 2, 3}
	if err := add("b", []byte{4}, key); err != nil {
		t.Fatal(err)
	}
	if c, err := s.Certificate(ctx, KindDevice, "b"); err != nil || string(c.SLHDSAKey) != string(key) {
		t.Errorf("stored key: %+v %v", c, err)
	}
	if err := add("c", []byte{5}, key); !errors.Is(err, ErrSLHDSAKeyReused) {
		t.Errorf("reused SLH-DSA key: %v", err)
	}
	if err := add("c", []byte{4}, []byte{6}); !errors.Is(err, ErrMLDSAKeyReused) {
		t.Errorf("reused ML-DSA key: %v", err)
	}
	for _, c := range []struct {
		key  []byte
		want bool
	}{{key, true}, {[]byte{6}, false}} {
		if used, err := s.SLHDSAKeyUsed(ctx, c.key); err != nil || used != c.want {
			t.Errorf("key %x used: %v %v", c.key, used, err)
		}
	}
}

func TestMetrics(t *testing.T) {
	s := newTestStore(t)
	now := time.Unix(100, 0)
	_, err := s.db.Exec(`
 INSERT INTO devices VALUES ('a','alice','phone',1,NULL),('b','bob','tablet',1,80);
 INSERT INTO certificates(serial,kind,device_id,issued,not_after,revoked,superseded,mldsa_key,slhdsa_key) VALUES
 ('1','device','a',1,101,NULL,NULL,x'01',x'02'),
 ('2','device','a',1,101,NULL,NULL,x'03',NULL),
 ('3','device','a',1,101,NULL,90,NULL,NULL),
 ('4','device','a',1,100,NULL,NULL,NULL,NULL),
 ('5','wifi','a',1,101,NULL,NULL,NULL,NULL),
 ('6','wifi','b',1,101,NULL,NULL,NULL,NULL),
 ('7','device','b',1,101,NULL,90,x'04',x'05'),
 ('8','wifi','b',1,101,90,NULL,NULL,NULL),
 ('9','wifi','b',1,100,NULL,NULL,NULL,NULL)`)
	if err != nil {
		t.Fatal(err)
	}
	want := Metrics{Enabled: 1, Disabled: 1, Active: 2, MLDSA: 2, SLHDSA: 1, PendingRevocations: 3}
	if got, err := s.Metrics(t.Context(), now); err != nil || got != want {
		t.Fatalf("metrics %+v, %v, want %+v", got, err, want)
	}
}
