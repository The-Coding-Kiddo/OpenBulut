// Command portal is a self-service cloud control panel built on top of
// OpenStack.
//
// Customers sign up here, each gets their own isolated OpenStack project with
// quotas, and they order complete environments from a single form rather than
// wiring networks, routers, firewall rules and servers together by hand.
//
// The portal is a separate application from OpenStack. It talks to the same
// public REST APIs that Horizon does, which means it could run anywhere and
// could manage more than one OpenStack region.
//
// Run it with:
//
//	PORTAL_OS_AUTH_URL=http://172.16.63.131/identity go run .
package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// templatesFS embeds the HTML templates into the compiled binary, so the
// finished program is a single file with no assets to copy alongside it.
//
//go:embed templates/*.html
var templatesFS embed.FS

// staticFS embeds the stylesheet the same way, so the binary carries its own
// assets and can be copied to a server on its own.
//
//go:embed static
var staticFS embed.FS

func main() {
	log.SetFlags(log.Ltime)

	cfg, err := LoadConfig()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	// Authenticating at startup fails fast with a clear message if OpenStack
	// is unreachable, rather than every page breaking mysteriously later.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	log.Printf("connecting to OpenStack at %s", cfg.AuthURL)
	cloud, err := NewCloud(ctx, cfg)
	if err != nil {
		log.Fatalf("openstack: %v", err)
	}
	log.Printf("connected as %s", cfg.AdminUser)

	db, err := OpenDB(cfg.DBPath)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer db.Close()
	log.Printf("accounts and sessions in %s", cfg.DBPath)

	auth, err := NewSQLiteAuth(db, cloud)
	if err != nil {
		log.Fatalf("auth: %v", err)
	}

	srv := &Server{
		cfg:      cfg,
		auth:     auth,
		sessions: NewSessionStore(db),
		prov:     NewProvisioner(cloud),
		builds:   NewBuildRegistry(),
	}

	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	// funcMap holds small helpers the templates need. Keeping logic out of
	// templates and in Go keeps the HTML readable.
	funcMap := template.FuncMap{
		// dict builds a map inline, which is how a page passes a title to the
		// shared head template: {{template "head" (dict "Title" "Sign in")}}.
		// Go templates cannot construct maps on their own.
		"dict": func(values ...any) (map[string]any, error) {
			if len(values)%2 != 0 {
				return nil, errors.New("dict: odd number of arguments")
			}
			m := make(map[string]any, len(values)/2)
			for i := 0; i < len(values); i += 2 {
				key, ok := values[i].(string)
				if !ok {
					return nil, errors.New("dict: keys must be strings")
				}
				m[key] = values[i+1]
			}
			return m, nil
		},

		// pct returns usage as a percentage of a limit, clamped to 100 and
		// safe when the limit is zero or unlimited (-1).
		"pct": func(used, limit int) int {
			if limit <= 0 {
				return 0
			}
			p := used * 100 / limit
			if p > 100 {
				p = 100
			}
			return p
		},

		// barClass picks the colour of a usage bar: quiet until three quarters,
		// amber approaching the limit, red at it.
		"barClass": func(used, limit int) string {
			if limit <= 0 {
				return ""
			}
			switch p := used * 100 / limit; {
			case p >= 100:
				return "full"
			case p >= 75:
				return "high"
			default:
				return ""
			}
		},

		// ago renders a build time the way a person would say it out loud.
		"ago": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			plural := func(n int, unit string) string {
				if n == 1 {
					return fmt.Sprintf("1 %s ago", unit)
				}
				return fmt.Sprintf("%d %ss ago", n, unit)
			}
			switch d := time.Since(t); {
			case d < time.Minute:
				return "just now"
			case d < time.Hour:
				return plural(int(d.Minutes()), "minute")
			case d < 24*time.Hour:
				return plural(int(d.Hours()), "hour")
			default:
				return plural(int(d.Hours()/24), "day")
			}
		},

		// statusClass maps both OpenStack server states and build step states
		// onto the three indicator colours the stylesheet defines.
		"statusClass": func(status string) string {
			switch status {
			case "ACTIVE", "done":
				return "ok"
			case "ERROR", "failed":
				return "bad"
			default:
				return "busy"
			}
		},
	}

	tmpl := template.Must(
		template.New("").Funcs(funcMap).ParseFS(templatesFS, "templates/*.html"),
	)
	r.SetHTMLTemplate(tmpl)

	// Serve the embedded stylesheet at /static/app.css.
	staticRoot, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatalf("static assets: %v", err)
	}
	r.StaticFS("/static", http.FS(staticRoot))

	srv.Routes(r)

	log.Printf("portal listening on %s", cfg.Listen)
	server := &http.Server{
		Addr:    cfg.Listen,
		Handler: r,

		// No WriteTimeout: the provisioning progress stream is a long-lived
		// SSE response and a write deadline would cut it off mid-build.
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server: %v", err)
	}
}
