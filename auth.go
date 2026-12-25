package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// ---------------------------------------------------------------------------
// Authentication.
//
// The portal owns accounts; OpenStack owns tenancy. Registering does both, in
// that order, and the two must not drift apart: an account without a Keystone
// project cannot do anything, and a Keystone project without an account is
// litter nobody will ever clean up.
//
// Everything else in the portal talks to the Authenticator interface and never
// to the implementation, so this file is the only place that knows passwords
// are bcrypt hashes in SQLite.
// ---------------------------------------------------------------------------

// Common authentication errors. Handlers check for these with errors.Is.
var (
	ErrEmailTaken       = errors.New("auth: email already registered")
	ErrInvalidLogin     = errors.New("auth: invalid email or password")
	ErrUserNotFound     = errors.New("auth: user not found")
	ErrPasswordTooShort = errors.New("auth: password must be at least 8 characters")
)

// minPasswordLength is the only password rule enforced. Composition rules
// ("one capital, one symbol") push people towards predictable passwords;
// length is what actually costs an attacker time.
const minPasswordLength = 8

// User is a customer of the portal.
//
// The portal owns Email and the password; OpenStack owns everything the
// OS-prefixed fields point at. OSProjectID is the important one: it is the
// customer's isolated tenancy, and every OpenStack call the portal makes on
// their behalf is scoped to it.
type User struct {
	ID          int64
	Email       string
	OSProjectID string // Keystone project ("the sealed box" for this customer)
	OSUserID    string // Keystone user, created for completeness and auditing
	IsAdmin     bool
}

// Authenticator is the contract the rest of the portal depends on.
//
// Implementations must be safe for concurrent use: the HTTP server calls these
// from many goroutines at once.
type Authenticator interface {
	// Register creates a new customer. It returns ErrEmailTaken if the email
	// already exists, and ErrPasswordTooShort for weak passwords.
	Register(ctx context.Context, email, password string) (*User, error)

	// Login verifies credentials. It returns ErrInvalidLogin for both a
	// missing user and a wrong password, so that an attacker cannot use the
	// error to discover which emails are registered.
	Login(ctx context.Context, email, password string) (*User, error)

	// ByID fetches a user. The session middleware calls this on every request,
	// so it should be cheap.
	ByID(ctx context.Context, id int64) (*User, error)

	// List returns every user. Used by the admin page.
	List(ctx context.Context) ([]*User, error)
}

// SQLiteAuth stores accounts in SQLite and passwords as bcrypt hashes.
//
// It holds no mutex: concurrency is the database's problem, and SQLite is
// better at it than a map and a lock would be.
type SQLiteAuth struct {
	db    *sql.DB
	cloud *Cloud

	// decoy is a valid bcrypt hash of a value nobody knows. Login compares
	// against it when the email is unknown, so that a request for a missing
	// account costs the same as one for a real account. Without it, response
	// time alone tells an attacker which addresses are registered.
	decoy []byte
}

// NewSQLiteAuth returns an Authenticator backed by db, creating each
// customer's tenancy through cloud.
func NewSQLiteAuth(db *sql.DB, cloud *Cloud) (*SQLiteAuth, error) {
	secret, err := randomID()
	if err != nil {
		return nil, fmt.Errorf("auth: generate decoy secret: %w", err)
	}
	decoy, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("auth: generate decoy hash: %w", err)
	}
	return &SQLiteAuth{db: db, cloud: cloud, decoy: decoy}, nil
}

// normalizeEmail makes addresses compare the way people expect them to, so
// that "Ops@Example.com " and "ops@example.com" are one account and not two.
func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// Register creates the account row first, then the OpenStack tenancy.
//
// That order is deliberate. The row carries the UNIQUE constraint on email, so
// claiming it first is what makes two simultaneous signups for the same
// address resolve to one winner. Only the winner goes on to create a Keystone
// project, which is the expensive and un-rollback-able half. If that half
// fails, the row is removed again, leaving nothing behind.
func (a *SQLiteAuth) Register(ctx context.Context, email, password string) (*User, error) {
	email = normalizeEmail(email)
	if email == "" {
		return nil, ErrInvalidLogin
	}
	if len(password) < minPasswordLength {
		return nil, ErrPasswordTooShort
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("auth: hash password: %w", err)
	}

	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("auth: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	// The first account to register runs the platform. Counted inside the
	// transaction so two simultaneous first signups cannot both become admin.
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&existing); err != nil {
		return nil, fmt.Errorf("auth: count users: %w", err)
	}
	isAdmin := existing == 0

	res, err := tx.ExecContext(ctx,
		`INSERT INTO users (email, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?)`,
		email, string(hash), boolToInt(isAdmin), time.Now().Unix(),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrEmailTaken
		}
		return nil, fmt.Errorf("auth: insert user: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("auth: read new user id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		if isUniqueViolation(err) {
			return nil, ErrEmailTaken
		}
		return nil, fmt.Errorf("auth: commit user: %w", err)
	}

	// The email is now ours. Build the tenancy that makes the account usable.
	tenant, err := a.cloud.CreateTenant(ctx, email)
	if err != nil {
		// Give the address back rather than leaving a login that can never
		// reach OpenStack. Use a background context: the request may already
		// be cancelled, and this cleanup still has to happen.
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, delErr := a.db.ExecContext(cleanup, `DELETE FROM users WHERE id = ?`, id); delErr != nil {
			return nil, fmt.Errorf("auth: create tenancy: %w (and the half-made account %d could not be removed: %v)", err, id, delErr)
		}
		return nil, fmt.Errorf("auth: create tenancy: %w", err)
	}

	if _, err := a.db.ExecContext(ctx,
		`UPDATE users SET os_project_id = ?, os_user_id = ? WHERE id = ?`,
		tenant.ProjectID, tenant.UserID, id,
	); err != nil {
		return nil, fmt.Errorf("auth: record tenancy: %w", err)
	}

	return &User{
		ID:          id,
		Email:       email,
		OSProjectID: tenant.ProjectID,
		OSUserID:    tenant.UserID,
		IsAdmin:     isAdmin,
	}, nil
}

// Login verifies a password and returns the account behind it.
func (a *SQLiteAuth) Login(ctx context.Context, email, password string) (*User, error) {
	email = normalizeEmail(email)

	var (
		u    User
		hash string
	)
	err := a.db.QueryRowContext(ctx,
		`SELECT id, email, password_hash, os_project_id, os_user_id, is_admin
		   FROM users WHERE email = ?`, email,
	).Scan(&u.ID, &u.Email, &hash, &u.OSProjectID, &u.OSUserID, &u.IsAdmin)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		// Spend the same time as a real comparison, then give the same answer.
		_ = bcrypt.CompareHashAndPassword(a.decoy, []byte(password))
		return nil, ErrInvalidLogin
	case err != nil:
		return nil, fmt.Errorf("auth: look up %s: %w", email, err)
	}

	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return nil, ErrInvalidLogin
	}

	// An account whose tenancy was never recorded cannot do anything, and
	// letting it in would only produce confusing failures further on.
	if u.OSProjectID == "" {
		return nil, ErrInvalidLogin
	}
	return &u, nil
}

// ByID fetches one account. Called on every authenticated request.
func (a *SQLiteAuth) ByID(ctx context.Context, id int64) (*User, error) {
	var u User
	err := a.db.QueryRowContext(ctx,
		`SELECT id, email, os_project_id, os_user_id, is_admin FROM users WHERE id = ?`, id,
	).Scan(&u.ID, &u.Email, &u.OSProjectID, &u.OSUserID, &u.IsAdmin)

	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrUserNotFound
	case err != nil:
		return nil, fmt.Errorf("auth: look up user %d: %w", id, err)
	}
	return &u, nil
}

// List returns every account, oldest first, for the admin page.
func (a *SQLiteAuth) List(ctx context.Context) ([]*User, error) {
	rows, err := a.db.QueryContext(ctx,
		`SELECT id, email, os_project_id, os_user_id, is_admin FROM users ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("auth: list users: %w", err)
	}
	defer rows.Close()

	var out []*User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Email, &u.OSProjectID, &u.OSUserID, &u.IsAdmin); err != nil {
			return nil, fmt.Errorf("auth: scan user: %w", err)
		}
		out = append(out, &u)
	}
	return out, rows.Err()
}

// isUniqueViolation reports whether err is SQLite refusing a duplicate.
//
// The driver does not export a typed error for this, so the message is all
// there is to match on. Both wordings appear depending on the statement.
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "constraint failed: UNIQUE")
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Compile-time check that the implementation satisfies the interface.
var _ Authenticator = (*SQLiteAuth)(nil)
