package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A database written by an older engine is upgraded in place, keeping its data.
func TestMigratesOlderDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")

	// Build a version-1 database by hand, as the first engine release wrote it.
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(migrations[0] + `PRAGMA user_version = 1;`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO saves (id, workspace_id, kind, state, size, created_at) VALUES ('sv_old', 'ws_old', 'quick', 'ready', 42, 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if v, _ := st.Version(); v != SchemaVersion {
		t.Fatalf("schema version %d, want %d", v, SchemaVersion)
	}
	sv, err := st.GetSave(context.Background(), "sv_old")
	if err != nil {
		t.Fatal(err)
	}
	if sv.State != SaveReady || sv.Size != 42 || !sv.DeletedAt.IsZero() {
		t.Fatalf("save after migration: %+v", sv)
	}
	// the new column works
	if err := st.SoftDeleteSave(context.Background(), "sv_old", time.Now()); err != nil {
		t.Fatal(err)
	}
}

// Opening twice is a no-op the second time.
func TestMigrationsAreIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	for i := 0; i < 2; i++ {
		st, err := Open(path)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		st.Close()
	}
}

// A database from a newer engine is refused, never misread or downgraded.
func TestRefusesNewerDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, SchemaVersion+1)); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "newer than this engine") {
		t.Fatalf("want refusal, got %v", err)
	}
}

// Keys that existed before policies are marked legacy by the upgrade; keys
// made after are not (docs/design/policy.md).
func TestUpgradeMarksOlderKeysLegacy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	before := 14 // the schema just before policies
	if _, err := db.Exec(strings.Join(migrations[:before], "\n") + fmt.Sprintf(`PRAGMA user_version = %d;`, before)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO api_keys (id, name, scope, hash, created_at) VALUES ('key_old', 'old', 'write', 'h1', 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.InsertAPIKey(ctx, APIKey{ID: "key_new", Name: "new", Scope: "write", Hash: "h2", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	old, _ := st.GetAPIKey(ctx, "key_old")
	fresh, _ := st.GetAPIKey(ctx, "key_new")
	if !old.Legacy || fresh.Legacy {
		t.Fatalf("legacy: old %v, new %v; want true, false", old.Legacy, fresh.Legacy)
	}
	if err := st.PutPolicyDoc(ctx, PolicyDoc{JSON: `{"version":1}`, SHA256: "abc", AppliedBy: "operator", Source: "api", AppliedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if p, err := st.GetPolicyDoc(ctx); err != nil || p.JSON != `{"version":1}` || p.Source != "api" {
		t.Fatalf("policy back: %+v %v", p, err)
	}
}
