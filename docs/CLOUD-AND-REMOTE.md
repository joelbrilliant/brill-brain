# Running brill-brain Remotely and in the Cloud

`brill-brain` ships as a local-first SQLite database and stdio MCP server with zero network listeners by default. That keeps attack surface near zero and guarantees physical personal-vs-work separation on one machine.

If you want to share one vault across multiple laptops, a headless VPS, mobile bots, or cloud harnesses that accept remote MCP URLs (such as web agents or remote workers), you have three clean options and one trap to avoid.

---

## Option 1: Private SSH stdio MCP over Tailscale or WireGuard (Works Today)

If your primary vault lives on an always-on Mac mini, home server, or private VPS running Tailscale or WireGuard, any local MCP client (Claude Code, Codex, Cursor, Hermes, Gemini CLI) can tunnel `brill-brain serve` directly over SSH with zero extra server code and zero open ports.

### Example MCP config on a remote laptop

```json
{
  "mcpServers": {
    "brill-personal": {
      "command": "ssh",
      "args": [
        "-o", "BatchMode=yes",
        "-o", "ServerAliveInterval=30",
        "your-tailscale-host",
        "~/.local/bin/brill-brain", "serve", "--instance", "~/Brains/personal"
      ]
    }
  }
}
```

### Writing from the remote laptop

```sh
ssh your-tailscale-host '~/.local/bin/brill-brain remember "Prefer concise replies." --kind preference --confirmed --instance ~/Brains/personal'
```

**Why this works well:**
- Single SQLite writer on the host machine (zero WAL sync conflicts).
- Encrypted end-to-end by SSH + WireGuard with no public HTTPS endpoint.
- Works today on `brill-brain v1.1.0` with zero extra dependencies.

---

## Option 2: Self-Hosted Streamable HTTP MCP (`brill-brain serve-http`, Built In as of v1.1.0)

Browser and cloud harnesses (`claude.ai`, ChatGPT, Grok, Codex Cloud, mobile bots) cannot spawn local stdio processes. They require a **Streamable HTTP MCP** endpoint over HTTPS (`POST /mcp` supporting MCP `2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05`).

`brill-brain v1.1.0` includes a zero-dependency stdlib `serve-http` command:

```sh
# 1. Generate a per-client 256-bit bearer token (only its SHA-256 digest is written to disk at 0600)
brill-brain serve-http --init-token remote-agent --auth-file ~/.config/brill-brain/http-auth.json

# 2. Start the hardened read-only server on loopback behind Tailscale Funnel, Cloudflare Tunnel, or Caddy
brill-brain serve-http \
  --instance ~/Brains/personal \
  --host 127.0.0.1 \
  --port 8768 \
  --auth-file ~/.config/brill-brain/http-auth.json \
  --allow-host brain.example.com
```

### Architecture

```mermaid
graph LR
    A[Cloud / Mobile Harness] -->|HTTPS + Bearer Token| B[Tailscale Funnel / Cloudflare Access / Caddy]
    B -->|127.0.0.1:8768| C[brill-brain serve-http]
    C --> D[(Single bound vault: personal only)]
    E[Local CLI / SSH] -->|Direct writes| D
```

### Built-in hardening guarantees in `brill-brain serve-http`

1. **Bind loopback only (`127.0.0.1`).** Terminate TLS at Caddy, Nginx, Tailscale Funnel, or Cloudflare Tunnel. Never expose plain HTTP to the internet.
2. **Require per-client high-entropy bearer tokens stored as SHA-256 digests.** Compare digests in constant time (`hmac.compare_digest`) and never store raw tokens in `brain.toml` or logs.
3. **Keep the remote MCP endpoint read-only by default.** Expose `recall`, `brief`, `search`, `get`, `fact_get`, `records_query`, `preview`, `toc`, and `sessions_query` without granting unauthenticated remote deletes or arbitrary writes.
4. **Never mount your `work` vault on a personal or public endpoint.** Bind the HTTP server strictly to your `personal` vault (`VaultRouter` fail-closed scope) unless your employer explicitly approves remote access and you run a separate isolated server behind corporate SSO.
5. **Enforce request budgets and rate limits.** Cap request bodies (for example 64 KiB), enforce per-IP auth failure limits and per-token call budgets, validate `Origin` / `Host` headers, and set per-request deadlines.
6. **Keep `launchd` or `systemd` managing the daemon.** Set restrictive file permissions (`umask 077` / `0600` on auth token files and SQLite databases).

### Minimal VPS deployment recipe (Linux)

```sh
# 1. Install brill-brain on a small private VPS (1 vCPU / 512 MB RAM is plenty for SQLite + FTS5;
#    1 GB RAM if enabling local potion-base-8M semantic search with [potion])
python3 -m pip install "git+https://github.com/joelbrilliant/brill-brain.git@v1.1.0"

# 2. Initialise a dedicated personal vault
brill-brain setup --yes --name personal --scope personal --dir ~/Brains --principal "Alex Rivera" --no-connect

# 3. Back up nightly to encrypted offsite storage (includes consistent snapshots of brain.sqlite3 and sessions.sqlite3)
brill-brain backup --instance ~/Brains/personal --out ~/Backups/brill-$(date +%F)
```

---

## Option 3: Managed / Multi-Tenant Cloud Hosting (Architecture Notes)

If you are deploying `brill-brain` for a team or building a hosted service:

- **One SQLite database per tenant/vault** (for example on Fly Volumes, EBS, or isolated container storage) preserves physical isolation and keeps `forget()` + `VACUUM` raw-byte erasure guarantees intact per tenant.
- **Do not pool multiple users into one shared SQLite table** if you want clean physical erasure, per-user backups, or per-user `256 KiB` `potion` adapters (see [docs/PER-USER-ADAPTATION.md](PER-USER-ADAPTATION.md)).
- **Encrypt volumes at rest** and treat `brill-brain backup` export bundles as portable user data so any user can leave cloud hosting and return to local SQLite in one command.

---

## What Not to Do: Live SQLite Inside iCloud Drive, Dropbox, or Google Drive

**Never put your active `brain.sqlite3` or `sessions.sqlite3` folder directly inside a file-syncing cloud drive** (iCloud Drive, Dropbox, Google Drive, OneDrive):

1. **Silent database corruption:** SQLite runs in WAL mode (`brain.sqlite3-wal` + `brain.sqlite3-shm`). File-sync clients copy the three files asynchronously and out of order, which can corrupt active transactions when two machines write near the same time.
2. **Broken physical erasure:** Cloud drive version history retains older copies of `brain.sqlite3` even after `brill-brain forget` zeroes the local file with `VACUUM`.

If you want multi-device backups without a server, keep the live vault on local disk (`~/Brains/...`) and sync only encrypted `brill-brain backup` snapshots (remembering to rotate/prune old backup snapshots after erasing sensitive memories).
