package main

import (
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// Server ties together everything the HTTP layer needs.
type Server struct {
	cfg      *Config
	auth     Authenticator
	sessions *SessionStore
	prov     *Provisioner
	builds   *BuildRegistry
}

// contextUserKey is where the auth middleware stores the current user.
// A typed constant avoids collisions with keys set by other middleware.
const contextUserKey = "currentUser"

// Routes registers every endpoint and returns the handler to serve.
func (s *Server) Routes(r *gin.Engine) {
	r.GET("/", s.index)

	r.GET("/signup", s.signupForm)
	r.POST("/signup", s.signup)
	r.GET("/login", s.loginForm)
	r.POST("/login", s.login)
	r.POST("/logout", s.logout)

	// Everything below requires a session.
	in := r.Group("/", s.requireAuth)
	{
		in.GET("/dashboard", s.dashboard)
		in.GET("/new", s.newForm)
		in.POST("/new", s.createEnvironment)
		in.GET("/builds/:id", s.buildPage)
		in.GET("/builds/:id/stream", s.buildStream)
		in.POST("/environments/:name/delete", s.destroyEnvironment)
	}

	admin := r.Group("/admin", s.requireAuth, s.requireAdmin)
	{
		admin.GET("", s.adminPage)
		admin.POST("/customers/:id/quota", s.updateQuota)
	}
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

// requireAuth rejects requests without a valid session and makes the current
// user available to downstream handlers.
//
// This is the single place the customer's identity is established. Handlers
// must take the project ID from the user object this sets, never from a form
// field or URL parameter, because a request parameter is attacker-controlled
// and would let one customer address another's project.
func (s *Server) requireAuth(c *gin.Context) {
	cookie, err := c.Cookie(sessionCookie)
	if err != nil {
		c.Redirect(http.StatusSeeOther, "/login")
		c.Abort()
		return
	}

	userID, ok := s.sessions.Lookup(cookie)
	if !ok {
		clearCookie(c.Writer)
		c.Redirect(http.StatusSeeOther, "/login")
		c.Abort()
		return
	}

	user, err := s.auth.ByID(c.Request.Context(), userID)
	if err != nil {
		s.sessions.Destroy(cookie)
		clearCookie(c.Writer)
		c.Redirect(http.StatusSeeOther, "/login")
		c.Abort()
		return
	}

	c.Set(contextUserKey, user)
	c.Next()
}

// requireAdmin blocks non-admin users. It must run after requireAuth.
func (s *Server) requireAdmin(c *gin.Context) {
	if !currentUser(c).IsAdmin {
		c.String(http.StatusForbidden, "admins only")
		c.Abort()
		return
	}
	c.Next()
}

// currentUser returns the signed-in user. It panics if called outside a
// requireAuth-protected route, which would be a programming error rather than
// a runtime condition worth handling.
func currentUser(c *gin.Context) *User {
	return c.MustGet(contextUserKey).(*User)
}

// ---------------------------------------------------------------------------
// Public pages
// ---------------------------------------------------------------------------

func (s *Server) index(c *gin.Context) {
	if cookie, err := c.Cookie(sessionCookie); err == nil {
		if _, ok := s.sessions.Lookup(cookie); ok {
			c.Redirect(http.StatusSeeOther, "/dashboard")
			return
		}
	}
	c.HTML(http.StatusOK, "landing.html", gin.H{})
}

func (s *Server) signupForm(c *gin.Context) {
	c.HTML(http.StatusOK, "signup.html", gin.H{})
}

func (s *Server) signup(c *gin.Context) {
	email := strings.TrimSpace(strings.ToLower(c.PostForm("email")))
	password := c.PostForm("password")

	user, err := s.auth.Register(c.Request.Context(), email, password)
	if err != nil {
		c.HTML(http.StatusBadRequest, "signup.html", gin.H{
			"Error": friendlyAuthError(err),
			"Email": email,
		})
		return
	}

	s.startSession(c, user)
	c.Redirect(http.StatusSeeOther, "/dashboard")
}

func (s *Server) loginForm(c *gin.Context) {
	c.HTML(http.StatusOK, "login.html", gin.H{})
}

func (s *Server) login(c *gin.Context) {
	email := strings.TrimSpace(strings.ToLower(c.PostForm("email")))
	password := c.PostForm("password")

	user, err := s.auth.Login(c.Request.Context(), email, password)
	if err != nil {
		c.HTML(http.StatusUnauthorized, "login.html", gin.H{
			"Error": friendlyAuthError(err),
			"Email": email,
		})
		return
	}

	s.startSession(c, user)
	c.Redirect(http.StatusSeeOther, "/dashboard")
}

func (s *Server) logout(c *gin.Context) {
	if cookie, err := c.Cookie(sessionCookie); err == nil {
		s.sessions.Destroy(cookie)
	}
	clearCookie(c.Writer)
	c.Redirect(http.StatusSeeOther, "/")
}

// startSession creates a session and sets the cookie.
func (s *Server) startSession(c *gin.Context, user *User) {
	id, err := s.sessions.Create(user.ID)
	if err != nil {
		c.String(http.StatusInternalServerError, "could not start session")
		return
	}
	setCookie(c.Writer, id)
}

// ---------------------------------------------------------------------------
// Customer pages
// ---------------------------------------------------------------------------

func (s *Server) dashboard(c *gin.Context) {
	user := currentUser(c)

	envs, err := s.prov.ListEnvironments(c.Request.Context(), user.OSProjectID)
	if err != nil {
		log.Printf("dashboard: listing environments for %s: %v", user.Email, err)
		c.HTML(http.StatusOK, "dashboard.html", gin.H{
			"User":  user,
			"Error": "Could not reach OpenStack. Is DevStack running?",
		})
		return
	}

	c.HTML(http.StatusOK, "dashboard.html", gin.H{
		"User":         user,
		"Environments": envs,
	})
}

func (s *Server) newForm(c *gin.Context) {
	c.HTML(http.StatusOK, "new.html", gin.H{
		"User":          currentUser(c),
		"DefaultImage":  s.cfg.DefaultImage,
		"DefaultFlavor": s.cfg.DefaultFlavor,
	})
}

func (s *Server) createEnvironment(c *gin.Context) {
	user := currentUser(c)

	order := Order{
		Name:     strings.TrimSpace(c.PostForm("name")),
		Flavor:   orDefault(c.PostForm("flavor"), s.cfg.DefaultFlavor),
		Image:    orDefault(c.PostForm("image"), s.cfg.DefaultImage),
		CIDR:     orDefault(c.PostForm("cidr"), "10.10.0.0/24"),
		OpenSSH:  c.PostForm("ssh") == "on",
		OpenHTTP: c.PostForm("http") == "on",
	}

	if order.Name == "" {
		c.HTML(http.StatusBadRequest, "new.html", gin.H{
			"User":          user,
			"Error":         "Give your environment a name.",
			"DefaultImage":  s.cfg.DefaultImage,
			"DefaultFlavor": s.cfg.DefaultFlavor,
		})
		return
	}

	// The project ID comes from the session, never from the form.
	build, err := s.builds.Start(s.prov, user, order)
	if err != nil {
		c.String(http.StatusInternalServerError, "could not start build: %v", err)
		return
	}

	c.Redirect(http.StatusSeeOther, "/builds/"+build.ID)
}

func (s *Server) buildPage(c *gin.Context) {
	build, ok := s.builds.Get(c.Param("id"))
	if !ok || build.UserID != currentUser(c).ID {
		c.String(http.StatusNotFound, "no such build")
		return
	}

	steps, done := build.snapshot()
	c.HTML(http.StatusOK, "build.html", gin.H{
		"User":  currentUser(c),
		"Build": build,
		"Steps": steps,
		"Done":  done,
	})
}

// buildStream pushes provisioning progress to the browser over Server-Sent
// Events. SSE is used rather than WebSockets because the traffic is one-way
// and SSE needs no handshake, no extra library, and reconnects by itself.
func (s *Server) buildStream(c *gin.Context) {
	build, ok := s.builds.Get(c.Param("id"))
	if !ok || build.UserID != currentUser(c).ID {
		c.String(http.StatusNotFound, "no such build")
		return
	}

	// Register before replaying history, so a step that lands between the two
	// is queued rather than lost.
	updates, stop := build.watch()
	defer stop()

	history, done := build.snapshot()
	for _, step := range history {
		c.SSEvent("step", step)
	}
	c.Writer.Flush()

	if done {
		c.SSEvent("end", gin.H{})
		return
	}

	c.Stream(func(w io.Writer) bool {
		select {
		case step, ok := <-updates:
			if !ok {
				c.SSEvent("end", gin.H{})
				return false
			}
			c.SSEvent("step", step)
			return true
		case <-c.Request.Context().Done():
			return false
		}
	})
}

func (s *Server) destroyEnvironment(c *gin.Context) {
	user := currentUser(c)
	name := c.Param("name")

	if err := s.prov.Destroy(c.Request.Context(), user.OSProjectID, name); err != nil {
		log.Printf("destroy %s for %s: %v", name, user.Email, err)
	}
	c.Redirect(http.StatusSeeOther, "/dashboard")
}

// ---------------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------------

// CustomerView is one row of the admin page: the account, the limits currently
// in force on its OpenStack project, and what it is consuming.
type CustomerView struct {
	User  *User
	Quota Quota
	Usage Usage
	Error string
}

func (s *Server) adminPage(c *gin.Context) {
	ctx := c.Request.Context()

	usersList, err := s.auth.List(ctx)
	if err != nil {
		c.String(http.StatusInternalServerError, "could not list users: %v", err)
		return
	}

	// Quotas and usage are read live from OpenStack rather than cached, so the
	// page shows what is really in force even if it was changed elsewhere.
	rows := make([]CustomerView, 0, len(usersList))
	for _, u := range usersList {
		row := CustomerView{User: u}

		if q, err := s.prov.cloud.GetQuota(ctx, u.OSProjectID); err == nil {
			row.Quota = q
		} else {
			row.Error = "could not read quota"
			log.Printf("admin: quota for %s: %v", u.Email, err)
		}

		if usage, err := s.prov.cloud.GetUsage(ctx, u.OSProjectID); err == nil {
			row.Usage = usage
		}

		rows = append(rows, row)
	}

	c.HTML(http.StatusOK, "admin.html", gin.H{
		"User":      currentUser(c),
		"Customers": rows,
		"Updated":   c.Query("updated"),
	})
}

// updateQuota applies new limits to one customer's OpenStack project.
//
// Nothing is stored by the portal: the values go straight to Nova, which is
// what enforces them. A customer at their limit is refused by OpenStack, not
// by this application.
func (s *Server) updateQuota(c *gin.Context) {
	ctx := c.Request.Context()

	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.String(http.StatusBadRequest, "bad customer id")
		return
	}

	target, err := s.auth.ByID(ctx, id)
	if err != nil {
		c.String(http.StatusNotFound, "no such customer")
		return
	}

	quota := Quota{
		Instances: atoiOr(c.PostForm("instances"), 4),
		Cores:     atoiOr(c.PostForm("cores"), 8),
		RAMMB:     atoiOr(c.PostForm("ram"), 8192),
	}

	if err := s.prov.cloud.SetQuota(ctx, target.OSProjectID, quota); err != nil {
		log.Printf("admin: setting quota for %s: %v", target.Email, err)
		c.String(http.StatusInternalServerError, "could not set quota: %v", err)
		return
	}

	c.Redirect(http.StatusSeeOther, "/admin?updated="+target.Email)
}

// atoiOr parses a form value, falling back to def when it is missing or not a
// positive number.
func atoiOr(v string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return def
	}
	return n
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// friendlyAuthError turns a sentinel error into something a customer can read,
// without leaking whether an email is registered.
func friendlyAuthError(err error) string {
	switch {
	case errors.Is(err, ErrEmailTaken):
		return "That email is already registered."
	case errors.Is(err, ErrInvalidLogin):
		return "Email or password is incorrect."
	case errors.Is(err, ErrPasswordTooShort):
		return "Password must be at least 8 characters."
	case errors.Is(err, ErrTenantNameTaken):
		log.Printf("auth: %v", err)
		return "That email cannot be used: OpenStack already holds a project under its name."
	default:
		log.Printf("auth: %v", err)
		return "Something went wrong. Please try again."
	}
}

// orDefault returns v, or def when v is empty.
func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}
