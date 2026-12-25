//go:build ignore

// gen_bbolt_fixture generates a real Go bbolt database fixture for the Rust
// cache-file reader tests, shaped like the file official sing-box cache.go
// creates (bbolt.Open with NoFreelistSync and a 1s lock timeout).
//
// Module dependency (exact version the committed fixture was generated with):
//
//	github.com/sagernet/bbolt v0.0.0-20261124060517-2ab7bd6d2bff
//
// Regenerate from the repository root with a throwaway module around this
// file, e.g.:
//
//	mkdir -p /tmp/gen_bbolt_fixture
//	cp scripts/gen_bbolt_fixture.go /tmp/gen_bbolt_fixture/main.go
//	cd /tmp/gen_bbolt_fixture
//	cat > go.mod <<'EOF'
//	module gen_bbolt_fixture
//
//	go 1.25.0
//
//	require github.com/sagernet/bbolt v0.0.0-20261124060517-2ab7bd6d2bff
//
//	require golang.org/x/sys v0.48.0 // indirect
//	EOF
//	GOFLAGS=-mod=mod GOPROXY=off go run main.go \
//	    ~/workspace/sing-box-rust/crates/service/tests/fixtures/go_bbolt_cache.db
//
// Contents:
//   - bucket "selected":       "group-a" -> "node-1"
//   - bucket "mode":           "clash_mode" -> "Rule"
//   - bucket "fakeip_address": {198,18,0,1} -> "example.com"
//   - bucket "many":           600 entries, key "key-%06d" (i in [0,600)),
//     value "value-%06d-" followed by 80 'x' bytes (93 bytes total),
//     forcing multi-page branch/leaf structure
//   - bucket "outer" with nested bucket "inner": "k" -> "v"
//   - bucket "unknown_bucket": "keep" -> "me"
//
// Written in two write transactions (tx 1: everything plus many[0:300],
// tx 2: many[300:600]) so both meta pages are populated and txid >= 2.
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sagernet/bbolt"
)

func main() {
	out := "crates/service/tests/fixtures/go_bbolt_cache.db"
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	if err := run(out); err != nil {
		log.Fatalf("gen_bbolt_fixture: %v", err)
	}
}

func run(out string) error {
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	// Always start from a fresh file so txids/page layout are reproducible
	// and no stale buckets survive from a previous generation.
	if err := os.Remove(out); err != nil && !os.IsNotExist(err) {
		return err
	}

	// Same open shape as official sing-box cache.go.
	db, err := bbolt.Open(out, 0o600, &bbolt.Options{
		NoFreelistSync: true,
		Timeout:        time.Second,
	})
	if err != nil {
		return err
	}
	defer func() {
		if db != nil {
			db.Close()
		}
	}()

	put := func(b *bbolt.Bucket, key, value string) error {
		return b.Put([]byte(key), []byte(value))
	}
	manyValue := func(i int) string {
		return fmt.Sprintf("value-%06d-%s", i, strings.Repeat("x", 80))
	}

	// Write transaction 1: all small buckets + first half of "many".
	err = db.Update(func(tx *bbolt.Tx) error {
		fmt.Printf("write tx 1: txid=%d\n", tx.ID())

		selected, err := tx.CreateBucket([]byte("selected"))
		if err != nil {
			return err
		}
		if err := put(selected, "group-a", "node-1"); err != nil {
			return err
		}

		mode, err := tx.CreateBucket([]byte("mode"))
		if err != nil {
			return err
		}
		if err := put(mode, "clash_mode", "Rule"); err != nil {
			return err
		}

		fakeip, err := tx.CreateBucket([]byte("fakeip_address"))
		if err != nil {
			return err
		}
		if err := fakeip.Put([]byte{198, 18, 0, 1}, []byte("example.com")); err != nil {
			return err
		}

		outer, err := tx.CreateBucket([]byte("outer"))
		if err != nil {
			return err
		}
		inner, err := outer.CreateBucket([]byte("inner"))
		if err != nil {
			return err
		}
		if err := put(inner, "k", "v"); err != nil {
			return err
		}

		unknown, err := tx.CreateBucket([]byte("unknown_bucket"))
		if err != nil {
			return err
		}
		if err := put(unknown, "keep", "me"); err != nil {
			return err
		}

		many, err := tx.CreateBucket([]byte("many"))
		if err != nil {
			return err
		}
		for i := 0; i < 300; i++ {
			if err := put(many, fmt.Sprintf("key-%06d", i), manyValue(i)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	// Write transaction 2: second half of "many", so a second meta page
	// with a higher txid is committed.
	err = db.Update(func(tx *bbolt.Tx) error {
		fmt.Printf("write tx 2: txid=%d\n", tx.ID())
		many := tx.Bucket([]byte("many"))
		if many == nil {
			return fmt.Errorf("bucket many missing in tx 2")
		}
		for i := 300; i < 600; i++ {
			if err := put(many, fmt.Sprintf("key-%06d", i), manyValue(i)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	// Read back and verify before reporting success.
	err = db.View(func(tx *bbolt.Tx) error {
		check := func(bucket string, key, want []byte) error {
			b := tx.Bucket([]byte(bucket))
			if b == nil {
				return fmt.Errorf("bucket %q missing", bucket)
			}
			if got := b.Get(key); string(got) != string(want) {
				return fmt.Errorf("%s[%q] = %q, want %q", bucket, key, got, want)
			}
			return nil
		}
		if err := check("selected", []byte("group-a"), []byte("node-1")); err != nil {
			return err
		}
		if err := check("mode", []byte("clash_mode"), []byte("Rule")); err != nil {
			return err
		}
		if err := check("fakeip_address", []byte{198, 18, 0, 1}, []byte("example.com")); err != nil {
			return err
		}
		if err := check("unknown_bucket", []byte("keep"), []byte("me")); err != nil {
			return err
		}
		outer := tx.Bucket([]byte("outer"))
		if outer == nil {
			return fmt.Errorf("bucket %q missing", "outer")
		}
		inner := outer.Bucket([]byte("inner"))
		if inner == nil {
			return fmt.Errorf("nested bucket outer/inner missing")
		}
		if got := inner.Get([]byte("k")); string(got) != "v" {
			return fmt.Errorf("outer/inner[k] = %q, want %q", got, "v")
		}

		many := tx.Bucket([]byte("many"))
		if many == nil {
			return fmt.Errorf("bucket %q missing", "many")
		}
		stats := many.Stats()
		fmt.Printf("many: keyN=%d branchPageN=%d branchOverflowN=%d leafPageN=%d leafOverflowN=%d depth=%d\n",
			stats.KeyN, stats.BranchPageN, stats.BranchOverflowN,
			stats.LeafPageN, stats.LeafOverflowN, stats.Depth)
		if stats.KeyN != 600 {
			return fmt.Errorf("many keyN = %d, want 600", stats.KeyN)
		}
		for _, i := range []int{0, 299, 300, 599} {
			key := fmt.Sprintf("key-%06d", i)
			if got := many.Get([]byte(key)); string(got) != manyValue(i) {
				return fmt.Errorf("many[%q] = %q, want %q", key, got, manyValue(i))
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	fmt.Printf("pageSize=%d stats=%+v\n", db.Info().PageSize, db.Stats())
	if err := db.Close(); err != nil {
		return err
	}
	db = nil

	fi, err := os.Stat(out)
	if err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d bytes)\n", out, fi.Size())
	return nil
}
