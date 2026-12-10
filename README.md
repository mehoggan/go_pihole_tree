# go_pihole_tree

A small Go web app that shows, for each device on the network, the domains it
looked up today, as one radial graph per top-level domain.

- **One tab per client IP**, busiest first. A red badge counts that device's
  *flagged* queries (see below).
- **One pane per top-level domain** (`com`, `net`, …). The TLD is in the
  centre; each ring outward is one more domain label (`example` →
  `www.example.com`).
- **The number inside every node** is how many queries hit that domain or
  anything under it. Fill darkens with traffic.
- **Red** nodes are flagged domains; a red ring marks a node on the path to
  one. Flagged domains are also listed above the panes.
- Every graph is **planar**: no edge crosses another edge, and no edge
  passes through a node (see [Layout](#layout)).

It reads the SQLite database written by
[grafana_pihole_tree](https://github.com/mehoggan/grafana_pihole_tree)'s
collector, read-only, and never contacts the Pi-holes itself.

## Data

| Collector column | Shown as |
|---|---|
| `domain_segments.hits` | the count inside each node |
| `domain_segments.risky_hits` | *flagged*: queries blocked by the collector's `NSFW_LIST_COMMENT` adlist |
| `clients.name` | the name next to an IP in its tab |

Counts are summed across Pi-holes. The collector resets them at midnight, so
the app always shows "today".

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
the arc (truncated with `…`; the full name is in the tooltip).

Busy panes are pruned to `MAX_NODES` (flagged domains and their ancestors
first, then the busiest), with the rest folded into dashed "+N more" nodes.

## Resource use

Graphs are rendered to SVG on a schedule (`REFRESH_CRON`, default `:07` and
`:37`, offset from the collector's `*/15` polls) and cached; page views just
serve the cached HTML. The page reloads itself every 30 minutes. A refresh
of ~12 devices / ~100 panes takes a fraction of a second.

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
| `REFRESH_CRON` | `7,37 * * * *` |
| `TZ_NAME` | `America/New_York` |
| `MAX_NODES` | `120` |

Routes: `/` (first tab), `/?ip=<ip>`, `/pane?ip=<ip>&tld=<tld>` (one pane,
full size), `/healthz`.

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
