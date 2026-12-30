# go_pihole_tree

A small Go web app that shows, for each device on the network, the domains it
looked up on any day or range of days in the last 30, as one radial graph
per top-level domain.

- **Dates**: today by default. Pick a range with the From/to calendars at
  the top right, or a preset: Today, Yesterday, Last 7 days, Last 30 days.
  The range is kept as you switch devices.
- **One tab per client IP** seen in the kept history, busiest in the range
  first. A device with no queries in the range has a greyed, dashed tab;
  opening it lists the days it was active, each a link to that day. A red
  badge counts that device's *flagged* queries (see below).
- **One pane per top-level domain** (`com`, `net`, …). The TLD is in the
  centre; each ring outward is one more domain label (`example` →
  `www.example.com`).
- **The number inside every node** is how many queries hit that domain or
  anything under it. Fill darkens with traffic.
- **Red** nodes are flagged domains; a red ring marks a node on the path to
  one. Flagged domains are also listed above the panes.
- Every graph is **planar**: no edge crosses another edge, and no edge
  passes through a node (see [Layout](#layout)).
- **Labels**: each leaf shows the full domain that was looked up
  (`api.github.com`), each inner node its own label part (`github`), and the
  centre its TLD (`.com`). Hover a node to see its full name and counts in
  the bar above the graph; click to pin it there.
- **Zoom and pan**: on a device's tab, click a graph (or hold Ctrl) and
  scroll to zoom around the cursor; drag to pan; double-click or ⟲ to reset.
  A pane's **open** link shows it full-window, where scrolling zooms
  straight away.

It reads the SQLite database written by
[grafana_pihole_tree](https://github.com/mehoggan/grafana_pihole_tree)'s
collector, read-only, and never contacts the Pi-holes itself.

## Data

| Collector column | Shown as |
|---|---|
| `domain_segments.hits` | the count inside each node |
| `domain_segments.risky_hits` | *flagged*: queries blocked by the collector's `NSFW_LIST_COMMENT` adlist |
| `domain_segments.day` | which days a range covers |
| `clients.name` | the name next to an IP in its tab |

Counts are summed across Pi-holes and over the days in the range. The
collector keeps 30 days (its `RETENTION_DAYS`); the date picker's earliest day
is the oldest one in the database. Days follow `TZ_NAME`, which should match
the collector's.

## Layout

Each leaf gets an equal angular slot, so every subtree owns a contiguous
wedge of the circle and sibling wedges never overlap. A node at depth *d*
sits on ring *d*, centred in its wedge. The rings are spaced so that
neighbouring nodes on a ring are always at least one node diameter plus a
gap apart.

The root's edges are straight spokes. Every other parent is joined to its
children by a *comb* drawn inside its own wedge and inside the band between
its ring and the next: a stem from the parent out to the band's middle, an
arc along the middle, and a drop to each child. Combs of different parents
live in disjoint wedges, and each band's inner half holds only stems while
its outer half holds only drops, so no two can cross.

`radial.Layout.Verify` checks all of this geometrically (node spacing,
edges vs. nodes, edges vs. edges). The tests run it over hundreds of random
trees, and the app runs it on every pane at every refresh and logs an error
if anything is ever off.

Labels stay off the graph too: leaf labels run outward along the leaf's
own empty slot, and internal labels sit beside their stem and stop before
the arc. Ring spacing is widened per band so inner labels (up to 24
characters) fit; leaf labels longer than 48 characters are shortened in
the middle, keeping the registered domain. The full name is always in the
hover bar.

Busy panes are pruned to `MAX_NODES` (flagged domains and their ancestors
first, then the busiest), with the rest folded into dashed "+N more" nodes.

## Resource use

Today's graphs are rendered to SVG on a schedule (`REFRESH_CRON`, default
every 15 minutes at `:07`/`:22`/`:37`/`:52`, offset from the collector's
`*/15` polls) and cached; page views just serve the cached HTML. Any other
range is rendered the first time a device is opened in it and cached until
the next refresh (30 days for the busiest device takes about 0.2 s). A page
whose range includes today reloads itself every 15 minutes, but waits while
you are zooming or panning so it doesn't reset your view; a past range never
reloads.

## Build and run

CGO is required (`mattn/go-sqlite3`).

```bash
CGO_ENABLED=1 go build -o pihole-graph ./cmd/pihole-graph
DB_PATH=/path/to/tree.db LISTEN_ADDR=127.0.0.1:3000 ./pihole-graph
```

Configuration (environment, see `deploy/pihole-graph.env.example`):

| Variable | Default |
|---|---|
| `LISTEN_ADDR` | `:3000` |
| `DB_PATH` | `/var/lib/pihole-tree/tree.db` |
| `REFRESH_CRON` | `7,22,37,52 * * * *` |
| `TZ_NAME` | `America/New_York` |
| `MAX_NODES` | `120` |

Routes: `/` (first tab), `/?ip=<ip>`, `/pane?ip=<ip>&tld=<tld>` (one pane,
full size), each taking optional `from` and `to` (`YYYY-MM-DD`, inclusive;
one alone means that day; the end is capped at today), `/activity` (queries per
device over time; optional `interval` in minutes, and `ip` to show one device),
`/healthz`, `/favicon.svg` and `/favicon.ico`.

The icon is a spider web drawn by `scripts/favicon.py`
(`python3 scripts/favicon.py > internal/web/static/favicon.svg`);
`favicon.ico` is the same image rasterised at 16, 32 and 48 px.

## Install as a service (on the collector's host)

```bash
CGO_ENABLED=1 go build -o pihole-graph ./cmd/pihole-graph
sudo install -m 0755 pihole-graph /usr/local/bin/pihole-graph
sudo mkdir -p /etc/pihole-graph
sudo cp deploy/pihole-graph.env.example /etc/pihole-graph/pihole-graph.env
sudo cp deploy/pihole-graph.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pihole-graph
journalctl -u pihole-graph -n 5   # expect: listening ..., refreshed clients=N panes=M
```

The unit runs as the collector's `pihole-tree` user, since SQLite needs to
write the database's `-shm` file even to read a WAL-mode database.

## Manual blocking (optional)

With a device picked on the Activity tab, each domain under a clicked bar gets
a toggle that blocks exactly that name for that device, on every Pi-hole. The
list below the table shows, searches and unblocks what was blocked this way.

- Each device gets its own Pi-hole group (`pihole-graph-<ip>`); its other
  groups are kept. Rules for other groups are never changed.
- The list lives in `BLOCKS_DB`. It covers only blocks made here, not
  blocklists or rules added in Pi-hole itself.
- Changes need a signed Cloudflare Access login for someone in `BLOCK_ADMINS`.
  Opened any other way, such as `http://<host>:3000`, the page is view-only.

To turn it on, fill in the settings at the end of
`deploy/pihole-graph.env.example`, then:

```bash
sudo install -D -m 0644 deploy/pihole-graph-blocking.conf /etc/systemd/system/pihole-graph.service.d/blocking.conf
sudo systemctl daemon-reload && sudo systemctl restart pihole-graph
journalctl -u pihole-graph -n 5   # expect: manual blocking is on
```
