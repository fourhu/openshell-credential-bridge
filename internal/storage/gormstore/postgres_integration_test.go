//go:build integration

package gormstore_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fourhu/openshell-credential-bridge/internal/storage"
	"github.com/fourhu/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/fourhu/openshell-credential-bridge/internal/storage/storetest"
)

var schemaSequence atomic.Uint64

func TestPostgresObjectStoreContract(t *testing.T) {
	dsn := postgresTestDSN(t)
	storetest.Run(t, func(t *testing.T) storage.ObjectStore {
		return openPostgresStore(t, isolatedPostgresDSN(t, dsn), []byte("postgres contract verifier"), true)
	})
}

func TestPostgresResourceVersionDefaultsAndMinimumRuntime(t *testing.T) {
	runtimeDSN := os.Getenv("POSTGRES_TEST_RUNTIME_DSN")
	if runtimeDSN == "" {
		t.Skip("POSTGRES_TEST_RUNTIME_DSN is not set")
	}
	for _, expression := range []string{"0", "GREATEST(1::bigint, 1::bigint)"} {
		t.Run(expression, func(t *testing.T) {
			ownerDSN := postgresTestDSN(t)
			initialized := isolatedPostgresDSN(t, ownerDSN)
			parsed, err := url.Parse(initialized)
			if err != nil {
				t.Fatal(err)
			}
			schema := parsed.Query().Get("search_path")
			admin, err := sql.Open("pgx", ownerDSN)
			if err != nil {
				t.Fatal(err)
			}
			defer admin.Close()
			store, err := gormstore.OpenPostgres(t.Context(), initialized, []byte("resource version verifier"), true)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.ExecContext(t.Context(), `ALTER TABLE `+schema+`.credential_objects ALTER COLUMN resource_version SET DEFAULT `+expression); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.ExecContext(t.Context(), `GRANT USAGE ON SCHEMA `+schema+` TO runtime`); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.ExecContext(t.Context(), `GRANT SELECT ON TABLE `+schema+`.bridge_metadata, `+schema+`.credential_objects TO runtime`); err != nil {
				t.Fatal(err)
			}
			runtimeURL, err := url.Parse(runtimeDSN)
			if err != nil {
				t.Fatal(err)
			}
			query := runtimeURL.Query()
			query.Set("search_path", schema)
			runtimeURL.RawQuery = query.Encode()
			runtime, err := gormstore.OpenPostgres(t.Context(), runtimeURL.String(), []byte("resource version verifier"), false)
			if err != nil {
				t.Fatalf("minimum runtime open with default %s = %v", expression, err)
			}
			if err := runtime.Close(); err != nil {
				t.Fatal(err)
			}
			storetest.Run(t, func(t *testing.T) storage.ObjectStore {
				return openPostgresStore(t, initialized, []byte("resource version verifier"), false)
			})
		})
	}
}

func TestPostgresRuntimeDoesNotCreateSchema(t *testing.T) {
	dsn := isolatedPostgresDSN(t, postgresTestDSN(t))
	store, err := gormstore.OpenPostgres(t.Context(), dsn, []byte("verifier"), false)
	if store != nil {
		_ = store.Close()
	}
	if !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("runtime open of empty schema = %v, want unavailable", err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var tables int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_name IN ('credential_objects', 'bridge_metadata')`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Fatalf("runtime created %d storage tables", tables)
	}
}

func TestPostgresRuntimeLeastPrivilege(t *testing.T) {
	ownerDSN := postgresTestDSN(t)
	runtimeDSN := os.Getenv("POSTGRES_TEST_RUNTIME_DSN")
	if runtimeDSN == "" {
		t.Skip("POSTGRES_TEST_RUNTIME_DSN is not set")
	}
	initialized := isolatedPostgresDSN(t, ownerDSN)
	parsed, err := url.Parse(initialized)
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Query().Get("search_path")
	admin, err := sql.Open("pgx", ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	store, err := gormstore.OpenPostgres(t.Context(), initialized, []byte("least privilege verifier"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), `GRANT USAGE ON SCHEMA `+schema+` TO runtime`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), `GRANT SELECT ON TABLE `+schema+`.bridge_metadata, `+schema+`.credential_objects TO runtime`); err != nil {
		t.Fatal(err)
	}
	runtimeURL, err := url.Parse(runtimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	query := runtimeURL.Query()
	query.Set("search_path", schema)
	runtimeURL.RawQuery = query.Encode()
	runtime, err := gormstore.OpenPostgres(t.Context(), runtimeURL.String(), []byte("least privilege verifier"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if _, err := runtime.Get(t.Context(), storage.Key{ObjectType: storage.TypeManaged, ID: "missing"}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("least-privilege Get = %v, want not found", err)
	}
}

func TestPostgresRejectsMissingTimestampDefaults(t *testing.T) {
	for _, column := range []string{"created_at", "updated_at"} {
		t.Run(column, func(t *testing.T) {
			dsn := postgresTestDSN(t)
			initialized := isolatedPostgresDSN(t, dsn)
			parsed, err := url.Parse(initialized)
			if err != nil {
				t.Fatal(err)
			}
			schema := parsed.Query().Get("search_path")
			admin, err := sql.Open("pgx", dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer admin.Close()
			store, err := gormstore.OpenPostgres(t.Context(), initialized, []byte("missing timestamp verifier"), true)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.ExecContext(t.Context(), `ALTER TABLE `+schema+`.credential_objects ALTER COLUMN `+column+` DROP DEFAULT`); err != nil {
				t.Fatal(err)
			}
			broken, err := gormstore.OpenPostgres(t.Context(), initialized, []byte("missing timestamp verifier"), false)
			if broken != nil {
				_ = broken.Close()
			}
			if !errors.Is(err, storage.ErrUnavailable) {
				t.Fatalf("missing %s default runtime open = %v, want unavailable", column, err)
			}
		})
	}
}

func TestPostgresRejectsMissingObjectPrimaryKey(t *testing.T) {
	dsn := postgresTestDSN(t)
	initialized := isolatedPostgresDSN(t, dsn)
	parsed, err := url.Parse(initialized)
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Query().Get("search_path")
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	store, err := gormstore.OpenPostgres(t.Context(), initialized, []byte("missing pk verifier"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	var constraint string
	if err := admin.QueryRowContext(t.Context(), `SELECT constraint_name FROM information_schema.table_constraints WHERE table_schema = $1 AND table_name = 'credential_objects' AND constraint_type = 'PRIMARY KEY'`, schema).Scan(&constraint); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), `ALTER TABLE `+schema+`.credential_objects DROP CONSTRAINT `+constraint); err != nil {
		t.Fatal(err)
	}
	broken, err := gormstore.OpenPostgres(t.Context(), initialized, []byte("missing pk verifier"), false)
	if broken != nil {
		_ = broken.Close()
	}
	if !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("missing primary key runtime open = %v, want unavailable", err)
	}
}

func TestPostgresRejectsMissingResourceVersionDefault(t *testing.T) {
	dsn := postgresTestDSN(t)
	initialized := isolatedPostgresDSN(t, dsn)
	parsed, err := url.Parse(initialized)
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Query().Get("search_path")
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	store, err := gormstore.OpenPostgres(t.Context(), initialized, []byte("missing default verifier"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), `ALTER TABLE `+schema+`.credential_objects ALTER COLUMN resource_version DROP DEFAULT`); err != nil {
		t.Fatal(err)
	}
	broken, err := gormstore.OpenPostgres(t.Context(), initialized, []byte("missing default verifier"), false)
	if broken != nil {
		_ = broken.Close()
	}
	if !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("missing resource version default runtime open = %v, want unavailable", err)
	}
}

func TestPostgresRejectsSplitSearchPathSchemas(t *testing.T) {
	dsn := postgresTestDSN(t)
	initialized := isolatedPostgresDSN(t, dsn)
	parsed, err := url.Parse(initialized)
	if err != nil {
		t.Fatal(err)
	}
	schemaA := parsed.Query().Get("search_path")
	schemaB := fmt.Sprintf("bridge_split_%d", time.Now().UnixNano())
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = admin.Close()
	})
	if _, err := admin.ExecContext(t.Context(), `CREATE SCHEMA `+schemaB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), `DROP SCHEMA `+schemaB+` CASCADE`); err != nil {
			t.Error(err)
		}
	})

	const verifier = "split schema verifier"
	store, err := gormstore.OpenPostgres(t.Context(), initialized, []byte(verifier), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), `ALTER TABLE `+schemaA+`.bridge_metadata SET SCHEMA `+schemaB); err != nil {
		t.Fatal(err)
	}

	query := parsed.Query()
	query.Set("search_path", schemaA+","+schemaB)
	parsed.RawQuery = query.Encode()
	split, err := gormstore.OpenPostgres(t.Context(), parsed.String(), []byte(verifier), false)
	if split != nil {
		_ = split.Close()
	}
	if !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("split-schema runtime open = %v, want unavailable", err)
	}
}

func TestPostgresSearchPathAppliesToPoolConnections(t *testing.T) {
	dsn := isolatedPostgresDSN(t, postgresTestDSN(t))
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	want := parsed.Query().Get("search_path")
	pool, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pool.SetMaxOpenConns(4)
	conns := make([]*sql.Conn, 0, 4)
	defer func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	}()
	for range 4 {
		conn, err := pool.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
		var got string
		if err := conn.QueryRowContext(t.Context(), `SELECT current_schema()`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("pooled current_schema = %q, want %q", got, want)
		}
	}
}

func TestPostgresConcurrentInitializationAndWrongKEK(t *testing.T) {
	dsn := isolatedPostgresDSN(t, postgresTestDSN(t))
	parsed, parseErr := url.Parse(dsn)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	query := parsed.Query()
	query.Set("default_transaction_isolation", "repeatable read")
	parsed.RawQuery = query.Encode()
	dsn = parsed.String()
	verifier := []byte("shared postgres verifier")
	const initializers = 8
	start := make(chan struct{})
	results := make(chan error, initializers)
	var storesMu sync.Mutex
	stores := make([]*gormstore.Store, 0, initializers)
	for range initializers {
		go func() {
			<-start
			store, err := gormstore.OpenPostgres(t.Context(), dsn, verifier, true)
			if err == nil {
				storesMu.Lock()
				stores = append(stores, store)
				storesMu.Unlock()
			}
			results <- err
		}()
	}
	close(start)
	for range initializers {
		if err := <-results; err != nil {
			t.Errorf("concurrent initialize: %v", err)
		}
	}
	for _, store := range stores {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}
	if t.Failed() {
		return
	}
	wrong, err := gormstore.OpenPostgres(t.Context(), dsn, []byte("wrong verifier"), false)
	if wrong != nil {
		_ = wrong.Close()
	}
	if !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("wrong verifier open = %v, want unavailable", err)
	}
	runtime := openPostgresStore(t, dsn, verifier, false)
	if _, err := runtime.Get(t.Context(), storage.Key{ObjectType: storage.TypeManaged, ID: "missing"}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("runtime get = %v, want not found", err)
	}
}

func postgresTestDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_TEST_DSN is not set")
	}
	return dsn
}

func isolatedPostgresDSN(t *testing.T, dsn string) string {
	t.Helper()
	parsed, err := url.Parse(dsn)
	if err != nil || parsed.Scheme == "" {
		t.Fatal("POSTGRES_TEST_DSN must be a URL DSN")
	}
	schema := fmt.Sprintf("bridge_test_%d_%d", time.Now().UnixNano(), schemaSequence.Add(1))
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), `CREATE SCHEMA `+schema); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, `DROP SCHEMA `+schema+` CASCADE`); err != nil {
			t.Error(err)
		}
		if err := admin.Close(); err != nil {
			t.Error(err)
		}
	})
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func openPostgresStore(t *testing.T, dsn string, verifier []byte, initialize bool) *gormstore.Store {
	t.Helper()
	store, err := gormstore.OpenPostgres(t.Context(), dsn, verifier, initialize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return store
}
