// pihole-graph serves a radial, planar graph of the domains each device
// looked up on a chosen day or range of days, one tab per client IP and one
// pane per top-level domain.
//
// It reads the SQLite database written by the grafana_pihole_tree collector
// (read-only) and never talks to the Pi-holes itself. Graphs are rebuilt on
// REFRESH_CRON, which by default runs at :07, :22, :37 and :52 -- every 15
// minutes, offset from the collector's own */15 polls so a rebuild never
// races an ingest.
//
// Environment:
//
//	LISTEN_ADDR      default ":3000"
//	DB_PATH          default "/var/lib/pihole-tree/tree.db"
//	REFRESH_CRON     default "7,22,37,52 * * * *"
//	TZ_NAME          default "America/New_York"
//	MAX_NODES        nodes per pane before pruning into "+N more", default 120
package main

import (
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/mehoggan/go_pihole_tree/internal/access"
	"github.com/mehoggan/go_pihole_tree/internal/blocks"
	"github.com/mehoggan/go_pihole_tree/internal/web"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func csv(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

// setupBlocking turns on manual blocking if BLOCK_DEVICE_IPS is set. It
// needs every setting: without a verified login anyone on the LAN could
// change the blocks.
func setupBlocking(srv *web.Server) error {
	devices := csv(os.Getenv("BLOCK_DEVICE_IPS"))
	if len(devices) == 0 {
		return nil
	}
	v := &access.Verifier{TeamURL: os.Getenv("ACCESS_TEAM_URL"), Aud: os.Getenv("ACCESS_AUD"), Admins: csv(os.Getenv("BLOCK_ADMINS"))}
	if v.TeamURL == "" || v.Aud == "" || len(v.Admins) == 0 {
		return errors.New("BLOCK_DEVICE_IPS needs ACCESS_TEAM_URL, ACCESS_AUD and BLOCK_ADMINS")
	}
	passwords := os.Getenv("PIHOLE_PASSWORDS")
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		b, err := os.ReadFile(filepath.Join(dir, "pihole_passwords"))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil {
			passwords = string(b)
		}
	}
	targets, err := blocks.ParseTargets(os.Getenv("PIHOLE_HOSTS"), passwords)
	if err != nil {
		return err
	}
	m, err := blocks.Open(env("BLOCKS_DB", "/var/lib/pihole-tree/blocks.db"), targets, devices)
	if err != nil {
		return err
	}
	srv.Blocks, srv.Access = m, v
	srv.Log.Info("manual blocking is on", "devices", devices, "piholes", len(targets))
	return nil
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	loc, err := time.LoadLocation(env("TZ_NAME", "America/New_York"))
	if err != nil {
		log.Error("bad TZ_NAME", "err", err)
		os.Exit(1)
	}
	maxNodes, err := strconv.Atoi(env("MAX_NODES", "120"))
	if err != nil || maxNodes < 2 {
		log.Error("bad MAX_NODES", "value", os.Getenv("MAX_NODES"))
		os.Exit(1)
	}
	refreshCron := env("REFRESH_CRON", "7,22,37,52 * * * *")

	srv := &web.Server{
		DBPath:       env("DB_PATH", "/var/lib/pihole-tree/tree.db"),
		MaxNodes:     maxNodes,
		RefreshEvery: 15 * time.Minute,
		Location:     loc,
		Log:          log,
	}
	if err := setupBlocking(srv); err != nil {
		log.Error("manual blocking is off", "err", err) // the graphs still work
	}
	go srv.Refresh()

	c := cron.New(cron.WithLocation(loc))
	if _, err := c.AddFunc(refreshCron, srv.Refresh); err != nil {
		log.Error("bad REFRESH_CRON", "value", refreshCron, "err", err)
		os.Exit(1)
	}
	c.Start()

	addr := env("LISTEN_ADDR", ":3000")
	hs := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Info("listening", "addr", addr, "db", srv.DBPath, "refresh", refreshCron, "max_nodes", maxNodes)
		if err := hs.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("listen", "err", err)
			os.Exit(1)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Info("shutting down")
	<-c.Stop().Done()
	hs.Close()
}
