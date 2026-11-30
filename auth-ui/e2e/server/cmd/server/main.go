// Command server is a loopback-only real AuthKit fixture, never a deployment entrypoint.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/open-rails/authkit"
	"github.com/open-rails/authkit/auth-ui/e2e/server/harness"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/notify"
	"github.com/open-rails/authkit/verify"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:4780", "loopback listener")
	origin := flag.String("origin", "http://localhost:4780", "browser origin")
	dist := flag.String("dist", "", "built auth-ui package")
	app := flag.String("app", "", "built critical host application")
	flag.Parse()
	host, _, err := net.SplitHostPort(*addr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("critical fixture requires a loopback listener")
	}
	if err := run(*addr, *origin, *dist, *app); err != nil {
		log.Fatal(err)
	}
}

func run(addr, origin, dist, app string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()
	isolatedID, err := iam.ParseTenantID("00000000-0000-4000-8000-000000001291")
	if err != nil {
		return err
	}
	// This loopback fixture maps one host-known selector to one provisioned
	// directory. Selection runs through the same public mount as platform login.
	requestTenant := func(r *http.Request) (iam.TenantID, error) {
		if r.Header.Get("X-Critical-Tenant") == "isolated" {
			return isolatedID, nil
		}
		return iam.TenantID{}, nil
	}
	rt, err := harness.New(ctx, origin, "critical_ui", pool, "main", requestTenant)
	if err != nil {
		return err
	}
	defer rt.Close(context.WithoutCancel(ctx))
	if err = rt.Start(ctx); err != nil {
		return err
	}
	if err = rt.CreateTenant(ctx, iam.Tenant{ID: isolatedID, Slug: "isolated"}); err != nil {
		return err
	}
	isolated, err := rt.ForTenant(ctx, isolatedID)
	if err != nil {
		return err
	}
	limited, err := harness.New(ctx, origin+"/limited", "critical_ui_limited", pool, "limited", nil)
	if err != nil {
		return err
	}
	defer limited.Close(context.WithoutCancel(ctx))
	if err = limited.Start(ctx); err != nil {
		return err
	}
	unproved, err := harness.New(ctx, origin+"/unproved", "critical_ui_unproved", pool, "unproved", nil)
	if err != nil {
		return err
	}
	defer unproved.Close(context.WithoutCancel(ctx))
	if err = unproved.Start(ctx); err != nil {
		return err
	}
	// A deployment nobody administers yet: its Start logs the setup link.
	firstrun, err := harness.New(ctx, origin+"/firstrun", "critical_ui_firstrun", pool, "firstrun", nil)
	if err != nil {
		return err
	}
	defer firstrun.Close(context.WithoutCancel(ctx))
	if err = firstrun.Start(ctx); err != nil {
		return err
	}
	// A deployment without email: invitations are handed over as links.
	noemail, err := harness.New(ctx, origin+"/noemail", "critical_ui_noemail", pool, "noemail", nil)
	if err != nil {
		return err
	}
	defer noemail.Close(context.WithoutCancel(ctx))
	if err = noemail.Start(ctx); err != nil {
		return err
	}
	mux := http.NewServeMux()
	if err = noemail.Mount(mux); err != nil {
		return err
	}
	if err = firstrun.Mount(mux); err != nil {
		return err
	}
	if err = rt.Mount(mux); err != nil {
		return err
	}
	if err = limited.Mount(mux); err != nil {
		return err
	}
	if err = unproved.Mount(mux); err != nil {
		return err
	}
	fixture(mux, rt, unproved, noemail, isolated)
	// A host API behind AuthKit's gate, as a host mounts one.
	mux.Handle("GET /api/whoami", verify.Required(rt.Client)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := verify.ClaimsFromContext(r.Context())
		reply(w, 200, map[string]string{"user_id": claims.UserID})
	})))
	mux.HandleFunc("GET /__fixture/setup-link", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, map[string]string{"url": firstrun.SetupLink()})
	})
	mux.Handle("GET /__package/", http.StripPrefix("/__package/", http.FileServer(http.Dir(dist))))
	mux.Handle("GET /__app/", http.StripPrefix("/__app/", http.FileServer(http.Dir(app))))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><link rel="stylesheet" href="/__package/styles.css"><title>AuthKit critical integration</title></head><body><div id="root"></div><script type="module" src="/__app/app.js"></script></body></html>`)
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	select {
	case err := <-failed:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	stop, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	return srv.Shutdown(stop)
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if value != nil {
		_ = json.NewEncoder(w).Encode(value)
	}
}

// All controls seed through trusted public host methods. Outcomes under test are
// observed through the real SDK/HTTP surface; no direct table mutations exist.
func fixture(mux *http.ServeMux, rt, unproved, noemail *harness.Runtime, isolated *authkit.Client) {
	mux.HandleFunc("POST /__fixture/notification", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			UserID, ID string
			Revision   int64
			Withdrawn  bool
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in); err != nil {
			reply(w, 400, map[string]string{"error": err.Error()})
			return
		}
		publisher, err := rt.Notifications(authkit.NotificationProducer{Name: "application", Origin: notify.OriginScope{System: "application", Scope: "critical-browser"}})
		if err == nil {
			if in.Withdrawn {
				err = publisher.Withdraw(r.Context(), []notify.Withdrawal{{RecipientID: in.UserID, ID: in.ID, Revision: in.Revision}})
			} else {
				err = publisher.Publish(r.Context(), []notify.Publication{{RecipientID: in.UserID, ID: in.ID, Revision: in.Revision, Kind: "export.ready", Data: json.RawMessage(`{"export_id":"browser"}`), CreatedAt: time.Unix(1700000000, 0)}})
			}
		}
		if err != nil {
			reply(w, 400, map[string]string{"error": err.Error()})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("GET /__fixture/deliveries", func(w http.ResponseWriter, r *http.Request) {
		outbox := rt.Outbox
		switch r.URL.Query().Get("profile") {
		case "unproved":
			outbox = unproved.Outbox
		case "noemail":
			outbox = noemail.Outbox
		}
		reply(w, 200, outbox.Messages("", r.URL.Query().Get("to")))
	})
	mux.HandleFunc("POST /__fixture/user", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email, Phone, Username, Password, RootRole, Profile string
			Verified, Isolated                                  bool
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in); err != nil {
			reply(w, 400, map[string]string{"error": err.Error()})
			return
		}
		client := rt.Client
		switch in.Profile {
		case "unproved":
			client = unproved.Client
		case "noemail":
			client = noemail.Client
		}
		if in.Isolated {
			client = isolated
		}
		u, err := client.CreateUser(r.Context(), iam.NewUser{Email: in.Email, Phone: in.Phone, Username: in.Username, Password: in.Password, EmailVerified: in.Verified && in.Email != "", PhoneVerified: in.Verified && in.Phone != ""})
		if err == nil && in.RootRole != "" {
			var role iam.Role
			role, err = client.Role("root:" + in.RootRole)
			if err == nil {
				_, err = client.EnsureUserRole(r.Context(), iam.RootGroup(), iam.UserByID(u.ID), role)
			}
		}
		if err != nil {
			reply(w, 400, map[string]string{"error": err.Error()})
			return
		}
		reply(w, 201, u)
	})
	mux.HandleFunc("POST /__fixture/group", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ UserID, Role string }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			reply(w, 400, map[string]string{"error": err.Error()})
			return
		}
		persona, err := rt.Persona(harness.Persona)
		if err != nil {
			reply(w, 500, map[string]string{"error": err.Error()})
			return
		}
		g, err := rt.CreateGroup(r.Context(), iam.NewGroup{Persona: persona})
		if err == nil && in.UserID != "" {
			if in.Role == "" {
				in.Role = "manager"
			}
			var role iam.Role
			role, err = rt.Role(harness.Persona + ":" + in.Role)
			if err == nil {
				_, err = rt.EnsureUserRole(r.Context(), iam.GroupByID(g.ID), iam.UserByID(in.UserID), role)
			}
		}
		if err != nil {
			reply(w, 400, map[string]string{"error": err.Error()})
			return
		}
		reply(w, 201, g)
	})
	mux.HandleFunc("POST /__fixture/mfa-required", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			UserID   string
			Required bool
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			reply(w, 400, map[string]string{"error": err.Error()})
			return
		}
		u, err := rt.UpdateUser(r.Context(), iam.SystemIdentity(), in.UserID, iam.UserUpdate{MFARequired: &in.Required})
		if err != nil {
			reply(w, 400, map[string]string{"error": err.Error()})
			return
		}
		reply(w, 200, u)
	})
}
