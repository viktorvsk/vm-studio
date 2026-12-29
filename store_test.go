package main

import (
	"context"
	"path/filepath"
	"testing"
)

func TestStoreMigratesOnceAndCountsRevisions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vm-studio.db")
	db, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := bumpRevision(ctx, db, "hosts"); err != nil {
		t.Fatal(err)
	}
	if err := bumpRevision(ctx, db, "hosts"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	revisions, err := storeRevisions(ctx, db)
	if err != nil || revisions["hosts"] != 2 {
		t.Fatalf("revisions = %v, %v", revisions, err)
	}
}
