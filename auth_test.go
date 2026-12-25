package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// These tests describe the contract any Authenticator must satisfy. They run
// against the real SQLiteAuth, on a database created fresh for each test, so
// they check the implementation people actually log in through.
//
// Note that they need a live OpenStack, because Register creates a real
// Keystone project. Run them with:
//
//	PORTAL_OS_AUTH_URL=http://172.16.63.131/identity go test ./...
//
// Skip them when OpenStack is not available rather than failing, so that
// `go test` stays useful offline.

func newTestAuth(t *testing.T) Authenticator {
	t.Helper()

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	cloud, err := NewCloud(context.Background(), cfg)
	if err != nil {
		t.Skipf("no reachable OpenStack, skipping: %v", err)
	}

	// A throwaway database per test, removed with the temp directory, so one
	// test can never see another's accounts.
	db, err := OpenDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("database: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	auth, err := NewSQLiteAuth(db, cloud)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	return auth
}

func TestRegisterThenLogin(t *testing.T) {
	auth := newTestAuth(t)
	ctx := context.Background()

	email := uniqueEmail()
	user, err := auth.Register(ctx, email, "correct-horse")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	if user.OSProjectID == "" {
		t.Error("Register must create a Keystone project and record its ID")
	}

	got, err := auth.Login(ctx, email, "correct-horse")
	if err != nil {
		t.Fatalf("Login after Register: %v", err)
	}
	if got.ID != user.ID {
		t.Errorf("Login returned user %d, want %d", got.ID, user.ID)
	}
}

func TestLoginRejectsWrongPassword(t *testing.T) {
	auth := newTestAuth(t)
	ctx := context.Background()

	email := uniqueEmail()
	if _, err := auth.Register(ctx, email, "correct-horse"); err != nil {
		t.Fatalf("Register: %v", err)
	}

	_, err := auth.Login(ctx, email, "wrong-password")
	if !errors.Is(err, ErrInvalidLogin) {
		t.Errorf("Login with wrong password returned %v, want ErrInvalidLogin", err)
	}
}

func TestLoginOnUnknownEmailLooksIdentical(t *testing.T) {
	auth := newTestAuth(t)

	// An attacker must not be able to tell a registered email from an
	// unregistered one by reading the error.
	_, err := auth.Login(context.Background(), uniqueEmail(), "anything")
	if !errors.Is(err, ErrInvalidLogin) {
		t.Errorf("Login with unknown email returned %v, want ErrInvalidLogin", err)
	}
}

func TestRegisterRejectsDuplicateEmail(t *testing.T) {
	auth := newTestAuth(t)
	ctx := context.Background()

	email := uniqueEmail()
	if _, err := auth.Register(ctx, email, "correct-horse"); err != nil {
		t.Fatalf("first Register: %v", err)
	}

	_, err := auth.Register(ctx, email, "correct-horse")
	if !errors.Is(err, ErrEmailTaken) {
		t.Errorf("duplicate Register returned %v, want ErrEmailTaken", err)
	}
}

func TestRegisterRejectsShortPassword(t *testing.T) {
	auth := newTestAuth(t)

	_, err := auth.Register(context.Background(), uniqueEmail(), "short")
	if !errors.Is(err, ErrPasswordTooShort) {
		t.Errorf("short password returned %v, want ErrPasswordTooShort", err)
	}
}

func TestByIDFindsRegisteredUser(t *testing.T) {
	auth := newTestAuth(t)
	ctx := context.Background()

	user, err := auth.Register(ctx, uniqueEmail(), "correct-horse")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	got, err := auth.ByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("ByID: %v", err)
	}
	if got.Email != user.Email {
		t.Errorf("ByID returned %q, want %q", got.Email, user.Email)
	}
}

// uniqueEmail returns an address no earlier test has used, so repeated runs do
// not collide on Keystone project names.
func uniqueEmail() string {
	id, _ := randomID()
	return "t" + id[:10] + "@portal.test"
}

// The two tests below cover what moving accounts into SQLite was for. They
// each create a real Keystone project, like the rest of this file.

func TestEmailIsCaseAndSpaceInsensitive(t *testing.T) {
	auth := newTestAuth(t)
	ctx := context.Background()

	email := uniqueEmail()
	if _, err := auth.Register(ctx, email, "password123"); err != nil {
		t.Fatalf("register: %v", err)
	}

	// Somebody typing their address back with different capitalisation, or
	// with a space the browser helpfully added, is the same person.
	if _, err := auth.Login(ctx, "  "+strings.ToUpper(email)+" ", "password123"); err != nil {
		t.Errorf("login with differently cased email: got %v, want success", err)
	}

	// And it must not be possible to claim the same address twice by varying
	// the case, which would produce two accounts for one person.
	if _, err := auth.Register(ctx, strings.ToUpper(email), "password123"); !errors.Is(err, ErrEmailTaken) {
		t.Errorf("re-register with different case: got %v, want ErrEmailTaken", err)
	}
}

func TestAccountsSurviveARestart(t *testing.T) {
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	cloud, err := NewCloud(context.Background(), cfg)
	if err != nil {
		t.Skipf("no reachable OpenStack, skipping: %v", err)
	}

	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "restart.db")
	email := uniqueEmail()

	// First run of the portal: somebody registers.
	first, err := OpenDB(path)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	auth, err := NewSQLiteAuth(first, cloud)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	registered, err := auth.Register(ctx, email, "password123")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	first.Close()

	// The portal restarts. The account, and the Keystone project behind it,
	// must still be there and still be connected to each other.
	second, err := OpenDB(path)
	if err != nil {
		t.Fatalf("reopen database: %v", err)
	}
	defer second.Close()
	auth2, err := NewSQLiteAuth(second, cloud)
	if err != nil {
		t.Fatalf("auth after restart: %v", err)
	}

	back, err := auth2.Login(ctx, email, "password123")
	if err != nil {
		t.Fatalf("login after restart: %v", err)
	}
	if back.ID != registered.ID {
		t.Errorf("user id after restart: got %d, want %d", back.ID, registered.ID)
	}
	if back.OSProjectID != registered.OSProjectID {
		t.Errorf("project after restart: got %q, want %q", back.OSProjectID, registered.OSProjectID)
	}
}
