package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"log"
	"net/http"
	"time"
)

// sessionCookie is the name of the cookie holding the opaque session ID.
// The cookie never contains the user's identity or any credential, only a
// random lookup key for the server-side map below.
const sessionCookie = "portal_session"

// sessionTTL is how long a login lasts without activity.
const sessionTTL = 8 * time.Hour

// SessionStore keeps sessions in the portal's database.
//
// They live beside the accounts rather than in a map, so a restart no longer
// signs everybody out: an admin can deploy a fix in the middle of the day
// without a customer losing the page they were watching.
type SessionStore struct {
	db *sql.DB
}

// NewSessionStore returns a store over db and starts a goroutine that deletes
// expired rows once a minute, so the table does not grow without bound.
func NewSessionStore(db *sql.DB) *SessionStore {
	s := &SessionStore{db: db}
	go s.reapLoop()
	return s
}

// Create records a new session for the user and returns its ID.
func (s *SessionStore) Create(userID int64) (string, error) {
	id, err := randomID()
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(
		`INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)`,
		id, userID, time.Now().Add(sessionTTL).Unix(),
	)
	if err != nil {
		return "", err
	}
	return id, nil
}

// Lookup returns the user ID behind a session, sliding its expiry forward.
// The second return value reports whether the session exists and is valid.
func (s *SessionStore) Lookup(id string) (int64, bool) {
	var (
		userID    int64
		expiresAt int64
	)
	err := s.db.QueryRow(
		`SELECT user_id, expires_at FROM sessions WHERE id = ?`, id,
	).Scan(&userID, &expiresAt)
	if err != nil {
		return 0, false
	}

	if time.Now().Unix() > expiresAt {
		s.Destroy(id)
		return 0, false
	}

	// Slide the expiry so an active session does not expire under someone.
	// A failure here is not worth refusing the request over: the session is
	// valid right now, and the next request will try again.
	if _, err := s.db.Exec(
		`UPDATE sessions SET expires_at = ? WHERE id = ?`,
		time.Now().Add(sessionTTL).Unix(), id,
	); err != nil {
		log.Printf("session: extend %s: %v", id[:8], err)
	}
	return userID, true
}

// Destroy removes a session, used on logout.
func (s *SessionStore) Destroy(id string) {
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE id = ?`, id); err != nil {
		log.Printf("session: destroy: %v", err)
	}
}

// reapLoop deletes expired sessions periodically.
func (s *SessionStore) reapLoop() {
	for range time.Tick(time.Minute) {
		if _, err := s.db.Exec(
			`DELETE FROM sessions WHERE expires_at < ?`, time.Now().Unix(),
		); err != nil {
			log.Printf("session: reap: %v", err)
		}
	}
}

// setCookie writes the session cookie.
//
// HttpOnly keeps JavaScript from reading it, which blocks the usual XSS
// session-theft path. Secure is deliberately left off so the cookie works over
// plain HTTP on localhost during development; turn it on behind TLS.
func setCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

// clearCookie expires the session cookie in the browser.
func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// randomID returns 32 bytes of cryptographic randomness, URL-safe encoded.
// crypto/rand, never math/rand: a guessable session ID is a login bypass.
func randomID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
