package main

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite" // pure-Go driver: no cgo, so the portal cross-compiles
)

// schema is applied on every start. Each statement is idempotent, so this
// doubles as the migration story for a project this size: adding a column
// means adding an ALTER here, guarded by its own IF NOT EXISTS.
const schema = `
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    os_project_id TEXT    NOT NULL DEFAULT '',
    os_user_id    TEXT    NOT NULL DEFAULT '',
    is_admin      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
`

// OpenDB opens the portal's own database and applies the schema.
//
// WAL lets the session reaper write while requests are reading, and the busy
// timeout means a concurrent write waits rather than failing outright: both
// matter because every HTTP request touches this database.
func OpenDB(path string) (*sql.DB, error) {
	dsn := fmt.Sprintf(
		"file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(on)",
		path,
	)

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", path, err)
	}

	// SQLite takes one writer at a time. Letting database/sql open a pool of
	// connections just moves the contention, so the pool is kept small and the
	// busy timeout above does the waiting.
	db.SetMaxOpenConns(4)

	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("reach database %s: %w", path, err)
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	return db, nil
}
