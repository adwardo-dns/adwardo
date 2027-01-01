<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="crates/adwardo/ui/src/brand/adwardo-velocity-on-dark.svg">
    <img alt="Adwardo" src="crates/adwardo/ui/src/brand/adwardo-velocity-on-light.svg" width="256" height="60">
  </picture>
</h1>

[github.com/adwardo-dns/adwardo](https://github.com/adwardo-dns/adwardo) · [Code of conduct](CODE_OF_CONDUCT.md) · [Security policy](SECURITY.md) · [Sponsor @danez](https://github.com/sponsors/danez)

Adwardo is a DNS filtering server for 64-bit Linux and macOS. By default it runs **on loopback alongside an existing DNS service**. For a [LAN trial](#dns-access-and-rate-limits), choose a listener address and limit access to your clients. It includes a [forwarding resolver](crates/adwardo-dns/), a standalone [filtering engine](crates/adwardo-filter/), opt-in filter subscriptions and an authenticated control API. The first release targets a lightweight router replacement with AdGuard Home (AGH) rule compatibility. It supports [DoH and DoT upstreams](#encrypted-upstreams). The [local dashboard](#dashboard) includes filtering controls, live settings changes and optional RAM-only history. An optional [AGH control API](#home-assistant) supports Home Assistant and access-list scripts. DHCP stays with the existing service.

Adwardo is licensed under the [MIT license](LICENSE). The Rust implementation uses public specifications, independently written tests and observed behavior. Only the separate [comparison tools](validation/) use AGH and Go.

## Docker Compose

From the project root, run these commands on the Docker host. The [image](Dockerfile) packages the statically linked server and embedded dashboard in a `scratch` image. Only Docker with a current Compose plugin is needed on the host.

```sh
docker compose up -d --build --wait
docker compose exec adwardo adwardo --show-initial-password
```

To use a [published image](#checks-and-container-releases), set `ADWARDO_IMAGE=ghcr.io/adwardo-dns/adwardo:<version>` in the project’s `.env` file. Replace `<version>` with a published version without the leading `v`. Docker selects AMD64 or ARM64 automatically. Run `docker compose up -d --no-build --pull always --wait` on first start and after changing versions. Keep the same Compose project and data volume. Unset `ADWARDO_IMAGE` to return to local builds.

With a prebuilt trial archive, extract the matching `adwardo-docker-arm64.tar.gz` or `adwardo-docker-amd64.tar.gz` on the host. Enter its directory, run `docker load -i adwardo.tar`, then use `docker compose up -d --no-build --wait` instead of the build command. Use the same password command on first start.

Sign in as `admin` at [http://127.0.0.1:3000/](http://127.0.0.1:3000/). Use a private terminal. For a remote host, run `ssh -N -L 3000:127.0.0.1:3000 user@your-host` from your computer and open the same URL. After saving the password and verifying the login, remove the plaintext copy. The bcrypt hash stays in `/data/Adwardo.yaml`.

```sh
docker compose exec adwardo adwardo --remove-initial-password
```

The first `adwardo` names the Compose service and the second runs the binary. The image has no shell or BusyBox utilities. When upgrading, remove any old `wget` health check from your Compose file so Docker uses the image’s built-in check. Keep the existing data volume.

The [Compose file](compose.yaml) publishes DNS on host loopback port 1053 over UDP and TCP. New instances forward to [Cloudflare](https://developers.cloudflare.com/1.1.1.1/ip-addresses/) over **plain DNS** using `1.1.1.1` and `1.0.0.1`. There are no lists enabled initially. Under **Filters**, add a subscription or save `||probe.test^$dnsrewrite=192.0.2.42` as a custom rule. Both checks below should return `192.0.2.42` with that rule. Remove it after testing.

```sh
dig @127.0.0.1 -p 1053 probe.test A +short
dig @127.0.0.1 -p 1053 probe.test A +tcp +short
```

For a **single LAN client trial**, set `ADWARDO_DNS_IP` to an assigned private IPv4 address of the Docker host and `ADWARDO_DNS_PORT=53` in a project `.env` file. Check both ports are free first. Run `docker compose up -d --wait` and point only the test client at that address. The dashboard stays on host loopback. Change `ADWARDO_HTTP_PORT` if 3000 is taken. Avoid exposing DNS to the internet.

- The container runs as UID/GID 65532 with a read-only root filesystem. The named volume at `/data` holds the config, local files and subscription cache. Keep that volume and the Compose project name when updating. `docker compose down` retains the volume. Adding `--volumes` deletes the data.
- The image runs the regular binary with no flags. On first start, [the packaged defaults](docker/defaults.yaml) bind DNS and the dashboard to `0.0.0.0` inside the container. Compose publishes both on host loopback by default. Keep host networking off. Other containers on the same bridge can reach those listeners.
- The initial DNS allowlist covers IPv4 loopback and private IPv4 networks. Narrow it under **Clients** after checking the source address visible to Adwardo.
- Before the first start, set `ADWARDO_UPSTREAM` to one IP-based endpoint to replace the Cloudflare pair. Later changes go through **DNS settings** or the YAML file. For [encrypted forwarding](#encrypted-upstreams), configure DoT or DoH. Changing the environment never overrides a saved configuration.
- The image runs `adwardo --healthcheck` against the dashboard at `127.0.0.1:3000` inside the container. Use the DNS checks above to verify actual filtering. `docker compose logs adwardo` shows startup errors without printing the generated password.

### Checks and container releases

[GitHub Actions](.github/workflows/ci.yml) checks pull requests, pushes to `main`, manual runs and published GitHub releases. It checks version consistency and runs rustfmt, Clippy, workspace and dashboard tests, and the DNS, settings, history and GL.iNet integration suites. Cargo builds the dashboard with TypeScript and Vite. Separate Linux AMD64 and ARM64 jobs build the image and [test it through Compose](validation/container.py) on each architecture.

The first release uses one shared [changeset](.changeset/README.md). For subsequent releases, add a changeset for each change that affects a release artifact. After checks pass on `main`, the bot collects pending changes in one version PR. Merging it updates the workspace version and changelog without creating a tag or publishing a release.

Only a published [GitHub release](https://github.com/adwardo-dns/adwardo/releases) can publish images. Use a tag matching the workspace version, for example `v0.1.0` for `0.1.0`. After all checks pass, the release job uploads the tested images to `ghcr.io/adwardo-dns/adwardo` with `-amd64` and `-arm64` suffixes and combines them under the version tag. Only the current stable release updates `latest`. A tag push alone does not publish an image.

Each image carries [OCI labels](https://github.com/opencontainers/image-spec/blob/main/annotations.md#pre-defined-annotation-keys) for the name, description, project URL, documentation, source, license and version. CI adds the Git revision and build time. The release index shares the labels common to both architectures so [GHCR can display the description](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry#adding-a-description-to-multi-arch-images). Inspect the labels on a running container with `docker inspect --format '{{json .Config.Labels}}' "$(docker compose ps -q adwardo)"`.

Image publication uses GitHub’s built-in token. On first publication, check [package visibility](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry#pushing-container-images) before expecting anonymous pulls.

## Local trial

Build from the repository root with Rust, Node.js and pnpm. Development builds were tested with Node.js 24 and pnpm 10.32.1. Install the locked dashboard dependencies once and after lockfile changes. Cargo runs the type checker and Vite when dashboard inputs change. The router needs only the executable.

The [example](Adwardo.example.yaml) binds to `127.0.0.1:1053`. The two test names below are answered locally. Other allowed queries go to **Cloudflare over plaintext DNS**. Change `dns.upstream_dns` in a private copy to select another provider.

```sh
pnpm --dir crates/adwardo/ui install --frozen-lockfile
cargo build --locked --release -p adwardo
./target/release/adwardo -w work/trial -c Adwardo.example.yaml --check-config
./target/release/adwardo -w work/trial -c Adwardo.example.yaml
```

In another terminal, expect `192.0.2.42` over UDP and `NXDOMAIN` over TCP.

```sh
dig @127.0.0.1 -p 1053 local.example A +short
dig @127.0.0.1 -p 1053 ads.example A +tcp +noall +comments
```

Send `SIGHUP` to reload or press Ctrl-C to stop. A successful reload activates all lists and a fresh cache together. A failed reload keeps the previous configuration. Restart to change listeners or credentials.

## Service logs

Adwardo writes one line per service event to stderr with a UTC timestamp, severity and stable event name. Set `ADWARDO_LOG_LEVEL` before startup. Compose passes it through to the container.

| Level | What you see |
| --- | --- |
| `error` | Failed startup, listener, reload, filter refresh or settings operation |
| `warn` | Errors plus skipped rules, warnings about published changes and upstream DNS failures |
| `info` (default) | Warnings and errors plus first-run instructions, readiness, shutdown, reloads, changed filters and upstream recovery |
| `debug` | All of the above plus unchanged refreshes and pending filters |

An invalid level produces one warning and falls back to `info`. For example, start Compose with `ADWARDO_LOG_LEVEL=debug docker compose up -d` and inspect `docker compose logs adwardo`.

A manual refresh of a missing local list produces a line like this.

```text
2027-01-01T10:00:00.000000Z ERROR adwardo: Filter refresh failed event="filter_refresh_failed" trigger="manual" stage="open_filter" filter_id=7 reason="file_missing" retained_previous=true
```

Filter 7 still serves its previous rules. Restore the file and refresh again. A warning with `published=true` means the file change already took effect. Check storage before restarting if directory sync failed. For a rejected configuration, run `--check-config` with the same configuration and work directory to see validation details locally.

Adwardo logs the first management failure immediately. If the same operation fails again for the same reason, `repeated_failures` reports the number of suppressed messages once per minute. Filter IDs and HTTP status codes share a group when the operation and reason match.

Every 60 seconds, `upstream_failures` summarizes completed DNS lookups that had failed attempts. Healthy and idle periods stay quiet.

```text
2027-01-01T10:01:00.000000Z  WARN adwardo: Upstream DNS exchanges failed event="upstream_failures" failed_attempts=4 timeouts=4 transport_errors=0 retry_successes=0 fallback_successes=4 exhausted=0
```

Here, all four timeouts were followed by fallback answers. `retry_successes` counts answers from another primary attempt. `exhausted` counts lookups where every attempted server failed. A valid DNS reply, including `NXDOMAIN` or `SERVFAIL`, completes an exchange. The dashboard still counts `SERVFAIL` as a failed query.

Only a reply from the affected endpoint clears its failure state. `upstream_recovered` counts those transitions once per minute. A working fallback or a quiet minute cannot establish recovery. Rebuilding the upstream pool resets endpoint state.

A separate writer buffers up to 64 log lines. If stderr stalls, Adwardo drops excess lines so DNS and settings changes can continue. Shutdown waits up to 250 ms for the writer.

Service logs omit DNS names, client addresses, URLs, credentials and private paths. [Query history](#ram-history) is separate and opt-in. Adwardo creates no service log files. The host, Docker or GL.iNet procd controls collection and retention and may write to disk. On flash storage, check the host's log rotation settings.

## Dashboard

The [React and TypeScript dashboard](crates/adwardo/ui/) uses TanStack Query for explicit reads and SVG for charts. The executable contains three gzip assets. Browsers receive those bytes directly. Clients requesting identity encoding get an uncompressed response without a permanent second copy in memory. All runtime requests stay on the local origin.

For a disposable preview, build the release binary above and run `python3 -B validation/dashboard.py`. Open the printed loopback address in a browser. Use the test account printed by the script only for this preview. A private, temporary configuration, synthetic DNS requests and a local mock upstream keep it independent of the router. Press Return in the terminal to stop it. Do not expose the demo or use its credentials for a real deployment.

### First run

Run `./target/release/adwardo -w work/native` to create and start a fresh native instance. A missing default `Adwardo.yaml` triggers setup. The [built-in defaults](crates/adwardo/src/config/defaults.yaml) bind DNS and the dashboard to loopback. Read `work/native/initial-password` privately, save the password for `admin`, then delete that file. Both files start with mode `0600`. Adwardo never replaces either file on startup. If setup was interrupted, preserve and inspect any existing files before retrying.

Automatic setup reads `/etc/adwardo/defaults.yaml` if present, otherwise it uses the built-in defaults. Docker ships that file outside the data volume. Adwardo generates a unique admin password, applies any `ADWARDO_UPSTREAM` override and saves the result in `Adwardo.yaml`. Once that file exists, changing the defaults or upgrading the image leaves your settings intact.

Both default configurations use Cloudflare. Explicit `-c` paths, invalid files, `--check-config`, imports, reloads and firmware mode never trigger setup. For existing settings, use [import](#import-and-save-settings).

For interactive setup without a plaintext password file, use a private terminal and a fresh directory.

```sh
./target/release/adwardo -w work/native --init-config
./target/release/adwardo -w work/native
```

1. Press Enter for Cloudflare or enter one upstream IP or IP-based endpoint, such as `127.0.0.1:5353` if you have a resolver there. A plain IP uses UDP. An [encrypted endpoint](#encrypted-upstreams) must have a certificate valid for its address. You can configure hostname-based upstreams and bootstrap servers later in **DNS settings**.
2. Save the generated password for `admin` before closing the terminal. Setup shows it once and stores only a bcrypt hash in the private `Adwardo.yaml`. The command exits before opening any listeners. It refuses to overwrite a file or print the password to redirected output.
3. Run the second command and open [the local dashboard](http://127.0.0.1:3000/). DNS listens on `127.0.0.1:1053`. Both history stores and the AGH compatibility API start disabled. Add a list or write rules under **Filters**. A fresh setup contains no filter subscriptions.

Keep the listener private. Use an SSH tunnel to loopback or an HTTPS reverse proxy that preserves the original Host header. Plain HTTP exposes both the password at sign-in and the session cookie in transit.

### Dashboard controls

For manual configuration, set `http.address` to a free socket and configure a user with a bcrypt password hash. The [example](Adwardo.example.yaml) shows the required fields.

On macOS, `htpasswd -nB -C 10 admin` prompts for a password and prints an entry for `admin`. Copy only the hash after the first colon into the quoted `password` field. Keep the file private and restart the service after changing users. A signed-in router panel session does not provide a native account.

Bookmark any page directly. Overview uses `/`, Query log `/queries`, Filters `/filters`, DNS settings `/dns`, Clients `/clients` and History `/history`. Signing in opens the requested page. Back and Forward work between pages. Reloading keeps the page and the active session. Save edits before reloading.

The embedded dashboard sends the password at sign-in and uses an `HttpOnly`, `SameSite=Strict` session cookie for subsequent requests. HTTPS sets `Secure`. Direct HTTP uses a separate cookie without `Secure`. The two addresses require separate sign-ins. Tabs on the same origin share a session. Sign out to end it across those tabs.

Adwardo holds up to 16 sessions in RAM. A new sign-in at capacity replaces the least recently used session. Sessions expire after 30 minutes without a request, after 8 hours total or when Adwardo restarts. Settings changes and filter refreshes preserve them.

- **Overview** reports counters since startup. Use Refresh for an updated snapshot. Pausing protection persists until resumed. Access checks and explicit rewrites remain active. The interface distinguishes a pause from disabling default filtering.
- **Filters** shows active rule counts and skipped entries. For subscriptions, **Last updated** shows when the current local file was written. **Last checked** shows the last successful check since startup, including unchanged replies. Hover for the exact local time. A dash means no time is available. **Check cached subscriptions on startup** is on by default. **Refresh lists** reloads local files and checks subscriptions when protection is active. Test a domain against one client's active filters without forwarding a query. Use custom rules for exceptions or rewrites. Use **Add list** to subscribe to a blocklist or allowlist. **Edit** can rename, disable, re-enable or remove a source. Saved URLs and checksums stay private. Use YAML for local paths and changing an existing URL or checksum.
- **DNS settings** edits upstreams, fallbacks, bootstrap addresses, cache size and filtering options. **Clients** manages [persistent profiles](#clients-and-returned-answers), allowed and denied clients and blocked names. Changes use the [native API](#control-api). Keep an accessible copy of your working configuration.
- **History** controls two independent, opt-in RAM stores. **Query log** pages through recent entries, 50 at a time. Search and result filters apply to the visible page. Clearing the log leaves statistics intact.

### RAM history

```yaml
history:
  queries: 1024
  max_age_seconds: 3600
  statistics: true
```

The default is `queries: 0`, `max_age_seconds: 3600` and `statistics: false`. These settings are native to Adwardo. The log retains up to 4,096 entries with a separate 1 MiB limit on escaped names. Oldest entries leave first. Age must be 1–86,400 seconds. Expiration runs on reads and writes and periodically when idle. Changing either limit resets the log. Disabling statistics clears the 24 hourly buckets, including domain and client rankings. A restart loses both stores. Query names and client addresses are private data.

Each collector has a bounded queue of 128 observations. A full queue drops the new sample and increments `dropped` without stalling DNS. Lifetime counters are independent of these queues. Rankings keep up to 64 candidates per category per hour. Frequent items survive cancellation of rare entries. Returned counts are lower bounds, with `max_undercount` reporting the possible shortfall per item. These are elapsed hourly buckets aligned to UTC, displayed in browser local time.

## Configuration

Adwardo reads a **subset** of AGH YAML up to 2 MiB. Start with the example. Unknown settings are rejected. Use [offline import](#import-and-save-settings) to keep an existing AGH file available for rollback. Relative `-c` paths start at the current directory. With no `-c` it reads `Adwardo.yaml` under `-w` (default current directory). Supported configurations and lists load directly. Use [`--check-config`](#offline-validation) to check the configuration and stream available rules offline before starting the server.

- **DNS** — `dns.bind_hosts` accepts 1–8 non-overlapping IPv4 or IPv6 addresses on one `port`. UDP and TCP share a limit of 128 in-flight requests or connections. `upstream_dns` supports IPs, `udp://`, `tcp://`, [`tls://` and `https://`](#encrypted-upstreams) and scoped routes such as `[/lab.test/]tcp://127.0.0.1:5353`. The longest suffix wins. Use `[/skip.lab.test/]#` to return to the default servers for a subtree. Configure `bootstrap_dns` with IP endpoints to resolve hostname upstreams at startup or reload. If a DNS exchange fails or times out, Adwardo tries the remaining matching servers and then `fallback_dns`. A valid reply ends the search, including `REFUSED`, `SERVFAIL` or `NXDOMAIN`. `upstream_timeout` applies per attempt and accepts integer milliseconds or seconds from `1ms` to `30s`.
- **Cache** — Positive and SOA-backed negative answers age by TTL. Entries are isolated by client IP and question, including flags. `cache_size` budgets bytes with an allowance for overhead (4 MiB default). Zero or `cache_enabled: false` disables the global cache. All enabled DNS caches together can use up to 64 MiB per resolver generation. Requests with DNSSEC OK, checking disabled or EDNS options bypass the cache. `ANY` always bypasses the cache.
- **DNSSEC** — `dns.enable_dnssec` defaults to false. When enabled, Adwardo asks the upstream for DNSSEC data on cache misses and uncached requests, including fallback and per-client routes. A client’s DO bit always passes through. If the client requests checking disabled (CD), Adwardo leaves its DO choice alone. When Adwardo adds DO, it removes extra DNSSEC records before filtering and caching but keeps records explicitly requested by type. The upstream AD flag can reach a client that requested AD or DO. Adwardo does no local signature validation. See [RFC 4035 §3.2.1](https://www.rfc-editor.org/rfc/rfc4035.html#section-3.2.1) and [RFC 6840 §5.8](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.8).
- **Query types** — `dns.refuse_any` defaults to `true` and answers `ANY` with `NOTIMP`. Set it to `false` to apply normal policy and forwarding. `dns.aaaa_disabled` defaults to `false`. Enable it to answer `AAAA` locally with no addresses, even during a protection pause. Access restrictions still apply. The setting removes optional `ipv6hint` parameters from forwarded HTTPS answers before filtering and caching. If the hint is mandatory, Adwardo omits that record and keeps the remaining alternatives. SVCB and explicit local HTTPS rewrites retain their hints. This option leaves IPv6 listeners and upstream transports available.
- **Filtering** — `filtering.protection_enabled` and `filtering.filtering_enabled` default to true. `blocking_mode` accepts `default`, `null_ip`, `nxdomain` or `refused`. `blocked_response_ttl` defaults to 10 seconds. Rules can select [clients and returned answers](#clients-and-returned-answers). An explicit CNAME rewrite looks up its target directly through the matching upstream and includes that answer. It does not recursively apply local rules to the new question.
- **Lists** — Enabled `filters` and `whitelist_filters` entries need unique positive IDs. Relative `url` paths start at `-w`. By default, HTTP(S) URLs select an existing `data/filters/<id>.txt` there. Set `subscribe: true` on an entry to [download the list](#filter-subscriptions). `user_rules` holds inline rules. Use regular files and publish updates by atomic rename. Adwardo rejects a list with no usable rules and reports skipped rules by category. Inline rules use ID 0. Keep IDs stable when [changing precedence](#conflicting-rules).
- **Storage** — `--scratch-dir` defaults to `.adwardo` under `-w`. Local files are copied on startup. Subscriptions reuse their verified files. Unchanged lists reuse their files and indexes during reload. Allow space for the active lists plus every changed list. A suitably sized tmpfs avoids writing these files to flash and consumes RAM. See [list updates](#list-updates) for storage requirements.
- **Control** — Generated configurations enable authenticated HTTP. Omitting `http` disables the dashboard and [native API](#control-api). Set `http.address` to a distinct socket and supply `users` with unique names and bcrypt hashes (cost 4–15). AGH routes are a separate opt-in.

### Encrypted upstreams

Use `tls://dns.example` for DNS over TLS (DoT, port 853) or `https://dns.example/dns-query` for DNS over HTTPS (DoH, port 443). Replace the example hostname and bootstrap IP with your resolver's values. A DoH address without a path defaults to `/dns-query`. An explicit port or path overrides the default.

```yaml
dns:
  upstream_dns:
    - tls://dns.example
    - "[/lab.test/]https://dns.example:8443/dns-query"
  bootstrap_dns: ["192.0.2.53:53"]
  fallback_dns: []
```

- The same addresses work in global, scoped and per-client routes and in `fallback_dns` without selectors. For a hostname, the configured bootstrap resolver sees its A and AAAA lookups at startup and reload. An IP literal needs a matching IP certificate and no bootstrap.
- Adwardo authenticates the configured name or address with bundled WebPKI roots. Make sure the router clock is correct. The [DoT](https://www.rfc-editor.org/rfc/rfc7858.html#section-3.4) and [DoH](https://www.rfc-editor.org/rfc/rfc8484.html#section-5.2) clients reuse TLS connections. DoH uses binary POST over negotiated HTTP/2 or HTTP/1.1 and subtracts the HTTP response age from DNS TTLs. Redirects and credentials in the authority are rejected.
- **For encrypted-only forwarding**, use encrypted addresses for every matching server and fallback. After a failed exchange, Adwardo can send the same question to any explicitly configured next server, including a plain one. It never switches a TLS endpoint to plaintext.
- At most eight encrypted requests run at a time per resolver generation. Waiting for a slot, connecting and retrying a stale connection share the per-attempt timeout. Idle connections are ineligible after 30 seconds. A new resolver drops the old pool as outstanding work finishes. DNS between clients and the router still uses UDP or TCP.

### GL.iNet binary compatibility

**Keep the installed AdGuard Home in place.** This integration is experimental. The Spitz Plus trial on firmware 4.10.0 required a temporary forwarding rule for dnsmasq. Check that client queries on port 53 reach Adwardo before relying on filtering. The stock Settings Page link, real LAN clients, VPN routing and reboot recovery still need verification. [GL.iNet’s network mode guide](https://docs.gl-inet.com/router/en/4/interface_guide/network_mode/) lists AGH as unavailable in AP mode.

Run `adwardo --glinet -c /etc/AdGuardHome/config.yaml -w /etc/AdGuardHome -l syslog` for firmware compatibility. Adwardo reads schema 14 and 35 configurations and cached filters directly. Startup, validation and reload leave these inputs untouched. **Saving settings edits the active `config.yaml`. Back it up before the first switch.** The firmware’s procd service captures stderr. Adwardo keeps private list snapshots in temporary storage by default.

- In this mode, wildcard listener addresses become loopback addresses for dnsmasq and the local web proxy. The router controls DNS redirection. Direct client handling needs separate testing.
- Enabled local address and CNAME rewrites are applied. The service refuses active AGH TLS listeners, DHCP, Safe Browsing, parental controls, Safe Search and blocked-service lists. Run `--glinet --check-config` with the same config and work paths on a copy to review unsupported fields.
- During an Adwardo trial, sign in to the router over HTTPS, then open `https://<router>/control/adwardo/` using the same host and port. Include the trailing slash. Panel links use fragments such as `/control/adwardo/#/filters` and follow the router’s login lifetime. On this firmware the built-in **Settings Page** link targets plain HTTP on port 3000. Adwardo keeps that listener on loopback. Use the existing HTTPS proxy instead.
- The dashboard, its API and the read-only `/control/stats` and `/control/stats_info` routes check [GL.iNet authentication](https://github.com/AdguardTeam/AdGuardHome/issues/8446) on every request. Writes require the dashboard header and a browser reporting `Sec-Fetch-Site: same-origin`. These two panel routes work independently of the optional AdGuard Home API. Sign out in GL.iNet. Further requests then return 401. Detailed [RAM history](#ram-history) is off by default.
- Dashboard edits use the existing YAML layout. For example, a protection change updates `dns.protection_enabled` on schema 14 or `filtering.protection_enabled` on schema 35. A list or client rename keeps unrecognized fields and other records. The original listener addresses and port formatting stay intact for GL.iNet’s Local Access page. On firmware 4.10.0, that page can miss a quoted web address. `--glinet --check-config` warns about quoted `http.address` values and leaves the file untouched.
- Adwardo keeps its own options in the same file under `adwardo`. RAM history uses `adwardo.history`. The [startup check](#filter-subscriptions) uses `adwardo.refresh_on_startup`. Lists added through the dashboard use the regular filter arrays plus an entry in `adwardo.subscriptions` with the list ID and optional SHA-256 pin. Each subscribed ID must identify exactly one list. The file may contain private URLs. Keep it private.
- Saves require a writable regular file named `config.yaml` owned by the directory owner, with one link and no group or other write access. Adwardo validates the result, checks for external changes and atomically replaces the file with mode `0600`. Unchanged saves skip the write. A manual edit requires a reload or restart before the next save. A failed reload keeps the last working settings in memory.
- Verification requires Linux, procfs and a root-owned tmpfs at `/tmp`. The [verifier](crates/adwardo/src/auth/glinet.rs) accepts a current, root-owned regular file with one link and mode `0400`, `0600` or `0644`. Spitz Plus firmware 4.10.0 uses `0644`, which allows local reads and reserves writes for root. Use this integration only on a router with trusted local accounts and software. Adwardo rejects group or other write access and missing, expired or future timestamps. It never changes firmware permissions.
- With either layout, an enabled remote list uses its existing firmware cache by default. When that file is missing, a normal protected startup may fetch it via HTTPS or literal loopback HTTP. The default private cache is temporary, so an absent firmware cache can require another download on restart. Set `subscribe: false` for cache-only behavior. Explicit subscriptions follow the [normal update rules](#filter-subscriptions). Offline checks stay offline.
- Schema 14 places web settings at the top level and filtering and statistics under `dns`. Adwardo interprets them in memory. Mixed layouts and unknown schema versions are refused. First boot on hardware and automatic refresh of firmware-owned caches remain open. Normal launches keep the [native configuration and opt-in AGH API](#control-api).

#### Back up and restore router settings

The [configuration helper](scripts/glinet-config.sh) handles the YAML step of a switch. It leaves service control, networking and binary installation to the installer. Stop the service and keep the original AGH executable separately. Use the same stock executable for both commands. For a rehearsal, point `CONFIG_DIR` at a disposable directory containing a copy of `config.yaml`.

```sh
# Before the first switch
sh scripts/glinet-config.sh backup "$CONFIG_DIR" "$STOCK_AGH"

# Only when rolling back, before starting the matching stock AGH
sh scripts/glinet-config.sh restore "$CONFIG_DIR" "$STOCK_AGH"
```

The first backup creates a private `.adwardo-backup/` directory beside the YAML. It contains the original settings, AGH version and checksums of the YAML and executable. Repeating the backup verifies the original and never overwrites it. Restore checks both hashes and replaces the active YAML with the installation-time copy. **Later edits are discarded.** The helper does not copy the executable or back up filter caches. Earlier trial builds stored changes in a separate JSON file. Reapply any edits you want to keep before retiring that file.

### Control API

Outside [GL.iNet mode](#glinet-binary-compatibility), scripts and Home Assistant use HTTP Basic authentication. Dashboard cookies apply only to the native dashboard endpoints. For the [example address](Adwardo.example.yaml), `curl -fsS -u admin http://127.0.0.1:3000/api/v1/status` prompts for a password. The native API works whenever HTTP is configured. Counters live in RAM until restart. [History](#ram-history) is optional.

| Operation | Native | Optional AGH |
| --- | --- | --- |
| Status | `GET /api/v1/status` | `GET /control/status` |
| Counters | `GET /api/v1/stats` | `GET /control/stats` |
| Read persistent profiles and available tags | `GET /api/v1/clients` | — |
| Read access lists | `GET /api/v1/access` | `GET /control/access/list` |
| Replace access lists | `PUT /api/v1/access` | `POST /control/access/set` |
| Read or update settings | `GET` or `PATCH /api/v1/settings` | — |
| Active filter counts and subscription times | `GET /api/v1/filters` | — |
| Refresh files and subscriptions | `POST /api/v1/filters/refresh` | — |
| Check a name locally | `POST /api/v1/filters/test` | — |
| Read or clear the query log | `GET` or `DELETE /api/v1/queries` | — |
| Read or clear hourly statistics | `GET` or `DELETE /api/v1/stats/history` | — |

**Native integrations using `/control`** need `agh_api: true` under `http` in `Adwardo.yaml`. The setting defaults to false, including when an imported file omits it. Reload with SIGHUP to change it. Listener and credential changes require a restart. Authenticated requests to disabled AGH routes return 404. These routes share the native counters, access policy and file. See [Home Assistant](#home-assistant) for the other supported requests. AGH time series and rankings are empty. Pi-hole compatibility is deferred.

Native status includes the DNS listen sockets, protection state, compatibility setting, version and Unix start time in milliseconds. Native statistics report queries, blocked, cached, rewritten and failed counts plus cumulative processing time in microseconds.

For native edits use `Content-Type: application/json`. A successful edit returns HTTP 200 with an empty body. A successful clear returns 204. No-op settings changes skip the write.

- Read settings from `Adwardo.yaml` or the [router’s active `config.yaml`](#glinet-binary-compatibility). PATCH sends the returned `revision` and only changed fields, for example `{"revision":"<current revision>","history":{"queries":256}}`. Nested history fields can be omitted. Arrays replace whole lists. The revision is required even for a no-op. A stale revision returns 409. A read-only configuration returns 403. Send this revision in a quoted `If-Match` header on access-list PUT requests. GL.iNet mode requires it. Access-list changes keep cached DNS answers and upstream connections in both native and GL.iNet modes.
- PATCH accepts `protection_enabled`, `filtering_enabled`, `refresh_on_startup`, `blocking_mode`, `blocked_response_ttl`, `user_rules`, `upstream_dns`, `fallback_dns`, `bootstrap_dns`, `enable_dnssec`, `aaaa_disabled`, `refuse_any`, `cache_size`, `source`, `client` and `history`. Credentials and list URLs are omitted. Hidden values such as custom DoH paths return null. Omit those fields when editing. New custom rules with invalid or unsupported syntax reject the change. Settings edits validate the candidate resolver before replacing the YAML and activating it. Replaced arrays can lose inline comments. A settings reload starts a fresh DNS cache.
- Settings GET also reports the read-only `filters_update_interval` in hours. For active subscriptions, `GET /api/v1/filters` returns `last_updated_ms` and `last_checked_ms` in Unix milliseconds or null if unknown. The update time comes from the cache file's modification time and can change when restoring a backup. Check times stay in RAM and reset on restart.
- A `source` edit changes one list. To add a subscription send `{"revision":"<current revision>","source":{"action":"add","name":"Example","url":"https://example.org/list.txt","allowlist":false}}`. An optional `sha256` pins the exact file. [Subscription validation](#filter-subscriptions) applies. The server assigns a free positive ID. While protection or all filtering is disabled, downloads can be deferred.
- To change a source, use `"source":{"action":"update","index":0,"enabled":false}` with the revision. Supply `name`, `enabled` or both. Removal uses `"source":{"action":"remove","index":0}`. Positions start at zero in the returned `filters` array, including disabled entries. Settings and active lists include `id_text` for IDs of 2⁵³ and above. Use that decimal string in a browser to avoid rounding. A display name that repeats a private source URL, local path or checksum can appear blank. Omit the name to preserve it. Refresh settings after each save. The active engine drops removed rules immediately. Cached blobs can remain until a successful refresh or restart with protection enabled. Local source files remain untouched.
- To create a profile, read `GET /api/v1/clients` and send `{"revision":"<current revision>","client":{"action":"save","name":"Study","ids":["192.0.2.15"],"tags":["device_laptop"],"filtering":"inherit"}}` to `PATCH /api/v1/settings`. Use the returned `available_tags` and choose `inherit`, `on` or `off`. For an update include the zero-based `index` from that revision’s `clients` array. Remove a profile with `"client":{"action":"remove","index":0}` and the revision.
- A profile save can include `upstreams`, `upstreams_cache_enabled` and `upstreams_cache_size` in bytes. Omit these fields to retain their values. If `upstreams` is null, only the YAML file can change those private resolver settings. Imported metadata is preserved. Refresh profiles after each change.
- Send `{}` to refresh or `{"name":"example.org","type":"A","client":"127.0.0.1"}` to test. Type and client default to those example values. Both requests are limited to 1 KiB. Rule decisions are `none`, `allow`, `block` or `rewrite`. Check the returned protection flag separately. The test skips access policy, upstreams and response filtering.
- `GET /api/v1/queries?limit=50` returns the newest retained records first. Request 1–100 per page and pass the last `id` as `before` for older entries. Times use Unix milliseconds, durations use microseconds, and record types and response codes are numeric. Both history routes expose `enabled`. Deleting history leaves lifetime counters intact.

### Home Assistant

Enable `http.agh_api` in a native `Adwardo.yaml` with an HTTP listener and a bcrypt user. The [Home Assistant AdGuard Home integration](https://www.home-assistant.io/integrations/adguard/) must be able to reach that listener. A separate machine needs an existing protected connection to it. Firmware mode keeps its separate statistics-only interface. The compatibility API is off by default.

| Feature | Supported paths under `/control` |
| --- | --- |
| Setup and counters | `GET status`, `GET stats` |
| Protection | `POST protection` with an enabled boolean. Timed pauses return 400. |
| Filtering | `GET filtering/status`, `POST filtering/config` with the current interval in hours |
| Lists | `POST filtering/add_url`, `filtering/set_url`, `filtering/remove_url` and `filtering/refresh` |
| RAM query log | `GET querylog/config`, `PUT querylog/config/update` |
| Capability checks | `GET parental/status`, `safebrowsing/status` and `safesearch/status` report disabled. `POST version.json` reports the AGH updater disabled. |

Use the returned `https://filters.invalid/…` identifier for a list action. It is a stable alias for the configured source, never a download target. This keeps private paths, subscription URLs and checksums out of responses. To enable or disable a list from Home Assistant, use this identifier in the automation. An existing automation with the original subscription URL may need updating. Adds take a real [subscription URL](#filter-subscriptions). Renames and toggles keep the original URL and pin. Replacing a URL is rejected. Refreshes update only the requested list type and return the number of changed active lists.

The account can change protection, filtering and RAM query logging. Disabling the log clears it. Enabling a previously disabled log selects 1,024 entries. Existing enabled limits and retention times stay unchanged. Set custom limits in the native dashboard. Unsupported retention, anonymization, filter interval and ignored-name changes return 400. Unsupported services and the AGH installer cannot be enabled. Only one password check runs at a time, with concurrent polls bounded by the eight HTTP connection slots.

### Import and save settings

Strict import checks a supported configuration offline, writes a new `Adwardo.yaml` with mode 0600 and exits. It refuses to overwrite an existing destination. The input file stays unchanged. To try the workflow with the example, run these commands from the repository root.

```sh
umask 077
mkdir -p work/import
./target/release/adwardo -w work/import --import-config Adwardo.example.yaml
./target/release/adwardo -w work/import
```

For a supported AGH file, substitute its path for `Adwardo.example.yaml`. The importer checks relative list paths and existing filter caches **against the destination working directory**. It copies only the YAML. It leaves local lists, certificates, logs and other data in place and never downloads subscriptions. The ordinary startup behavior for [subscribed lists](#filter-subscriptions) still applies.

A full AGH export can include unsupported settings even when services appear disabled. **Strict import is the default.** If a setting or list fails validation, it stops before creating `Adwardo.yaml`.

To review a partial import, use a separate working directory prepared with the local lists. The first command below previews the changes. Check every skipped path before running the second command to save the result.

```sh
./target/release/adwardo -w work/import --import-config AdGuardHome.yaml --allow-partial --check-config
./target/release/adwardo -w work/import --import-config AdGuardHome.yaml --allow-partial
```

- `--check-config` with `--import-config` checks the same input without saving. It works even when the destination already exists. An actual import always refuses to overwrite a file.
- `--allow-partial` applies only to import. It reports skipped settings on stderr by path, including list indices and empty sections. The report omits values. Check the original file to see which skipped features are enabled. For example, skipping `dns.hostsfile_enabled` can change local DNS answers.
- Unknown fields can be skipped. Unsupported **values** in known fields still fail validation. This includes unsupported upstream protocols, invalid listeners, missing credentials and unavailable list caches. Adwardo applies the same checks to imported and native settings.
- Partial import accepts one YAML document with simple field names. It rejects duplicate keys, aliases, anchors and explicit tags. If any fields are skipped it writes fresh YAML without comments. Otherwise it keeps the original bytes. Startup, reload and API edits always use strict validation.

You can still use `-c` to run a supported file directly. Native API saves require a regular, writable file named `Adwardo.yaml` with no symbolic or hard links. Other filenames, including `AdGuardHome.yaml`, are read-only. Avoid editing the file during a save. Adwardo checks for pending changes before writing and again before replacement. If you have edited the file manually, reload with SIGHUP or restart for listener or user changes.

### DNS access and rate limits

Native and Docker installations accept the same listener addresses. Use `0.0.0.0` for all IPv4 interfaces and `::` for all IPv6 interfaces. DNS supports both together. Listener changes require a restart.

**Check which interfaces are reachable before starting an imported configuration.** Copying Docker settings to a native host can expose both DNS and the HTTP dashboard. For a LAN trial, bind DNS to a private address and set `dns.allowed_clients` to your clients. Without client rules, Adwardo accepts requests from anyone who can reach the DNS port. DNS access rules do not protect the dashboard. Keep HTTP on loopback or use a trusted network with a TLS proxy.

Listening on `0.0.0.0:53` and forwarding to `1.1.1.1:53` works. Adwardo rejects a direct return to its own DNS socket, including local interface addresses covered by a wildcard. It checks literal addresses during validation and resolved upstreams after bootstrap. If interface enumeration fails, Adwardo warns and still checks exact matches and loopback. Avoid indirect loops through other resolvers or port forwarding.

```yaml
dns:
  bind_hosts: ["127.0.0.1", "192.168.10.1"]
  port: 1053
  upstream_dns: ["1.1.1.1:53"]
  allowed_clients: ["127.0.0.1", "192.168.10.23"]
  blocked_hosts: ["exact.example", "||subtree.example^"]
  ratelimit: 20
  ratelimit_subnet_len_ipv4: 24
  ratelimit_subnet_len_ipv6: 56
  ratelimit_whitelist: ["127.0.0.1"]
```

- A nonempty `allowed_clients` takes precedence over `disallowed_clients`. Both accept IPs and CIDRs. Plain DNS has no encrypted ClientID. Denied queries get no UDP reply and a TCP `REFUSED`. They bypass filtering, forwarding, caching and query statistics.
- `blocked_hosts` applies even with protection disabled. A bare name is exact. Use `||example.org^` for a subtree, `*.example.org` for descendants or a DNS pattern such as `||example.org^$dnstype=AAAA`. This is a [block-only list](https://github.com/AdguardTeam/AdGuardHome/issues/7764#issuecomment-5476782279). An `@@` entry here can itself deny a name. Use normal filters for exceptions, rewrites and client-specific rules. Invalid host rules reject the configuration. Keep bulk lists in `filters` so they use the file-backed index.
- `ratelimit` counts UDP requests per subnet for one second from the first request. The default is 20 with any non-loopback listener and 0 (unlimited) on a loopback-only server. IPv4 defaults to /24 and IPv6 to /56. Use /32 and /128 to count individual IPs. Exact IPs in `ratelimit_whitelist` skip only the limit. Rate-limited datagrams get no reply. A blocked name spends a request. At 4,096 live subnets, new subnets wait for an expired slot. The counters and host rules stay in RAM.
- A successful manual reload replaces the policy and starts fresh rate windows. An invalid reload keeps the old settings. `GET /api/v1/access` reports the three active lists.

**Saving access lists.** `PUT /api/v1/access` accepts a JSON object up to 2 MiB. It replaces **all three lists**. Omitted or null lists become empty arrays. Send all three to retain the entries you want. Duplicate entries and clients listed in both sets are rejected. Clearing both client lists allows all clients. To save an edited version of the active lists with a loopback control listener on port 3000, use the following workflow.

```sh
umask 077
curl -fsS -u admin http://127.0.0.1:3000/api/v1/access > access.json
# Review and edit access.json before saving.
curl -fsS -u admin -X PUT -H 'Content-Type: application/json' --data-binary @access.json \
  http://127.0.0.1:3000/api/v1/access
```

A successful save returns HTTP 200 with an empty body. Identical lists skip the write. For changed lists Adwardo rewrites the affected YAML sequences as inline arrays, checks the complete result and atomically replaces the file. Comments inside a replaced list may be lost. Other settings keep their original spelling. The DNS cache and loaded filters stay in memory, and rate windows restart. A failed write keeps the previous configuration. HTTP 403 indicates a read-only input. HTTP 409 indicates an external change, a busy writer, an edit that cannot be represented safely or a compatibility route disabled during the request.

### Clients and returned answers

**Behind dnsmasq.** Adwardo applies client rules, access lists and rate limits to the DNS peer it sees. In a two-client test, both clients shared the forwarder’s address. Keep local names and private reverse lookups in dnsmasq. Point Adwardo at independent upstreams to avoid sending queries back to the same forwarder.

[GL.iNet’s AdGuard Home Handle Client Requests switch](https://docs.gl-inet.com/router/en/4/interface_guide/adguardhome/) controls redirection on supported firmware. Enabling it bypasses dnsmasq, including its domain-based VPN and parental control rules. The service trial used dnsmasq first. Direct handling and VPN behavior still need device tests.

The [example](Adwardo.example.yaml) shows how to configure a [persistent client](https://github.com/AdguardTeam/AdGuardHome/wiki/Clients). Each `clients.persistent` entry needs a unique `name` and one or more IP addresses or CIDR networks in `ids`. An exact IP wins, followed by the longest matching prefix. Only the winning entry supplies its name, `tags`, filtering settings and DNS upstreams. Duplicate normalized networks, unknown tags and unsupported IDs reject the configuration. MAC addresses, encrypted client IDs and discovery remain open. `uid` and `use_global_blocked_services` are accepted as metadata only.

**Set `use_global_settings: true` to inherit `filtering.filtering_enabled`.** Otherwise the client's own `filtering_enabled` applies and defaults to false. Disabling filtering for a client also disables its explicit rewrites. Unmatched IPs use global filtering. With `filtering.protection_enabled: false`, blocks and response checks pause. Explicit `$dnsrewrite` rules still apply to clients with filtering enabled, so enabled local lists must remain readable.

**Client upstreams.** The optional `upstreams` list on a persistent client uses the same plain and encrypted DNS syntax as `dns.upstream_dns`. Routing is independent of filtering and `use_global_settings`. For example, this client uses a local resolver for `lab.test` and its subdomains, and the global routes elsewhere.

```yaml
clients:
  persistent:
    - name: Desk
      ids: ["192.0.2.10", "2001:db8::10"]
      use_global_settings: true
      upstreams: ["[/lab.test/]tcp://127.0.0.1:5353"]
      upstreams_cache_enabled: true
      upstreams_cache_size: 64KB
```

- A client default server takes precedence over every global route. Without a matching client route, Adwardo looks up the original name in the global routes. A CNAME rewrite selects a route for the target name.
- A failed client route can use `dns.fallback_dns`. With no working selected server or fallback the result is `SERVFAIL`. Each list allows up to 64 servers including shared fallbacks. Configure at most eight bootstrap resolvers.
- Omitting `upstreams` or leaving it empty inherits the global cache. A configured client list has its own cache, disabled by default, even for names that use global routes. Enable it with `upstreams_cache_enabled: true`. `upstreams_cache_size` accepts bytes or whole amounts in `B`, `KB`, `MB` and `GB` (powers of 1024). An enabled client cache with zero or omitted size defaults to 64 KiB.
- IDs on one profile share its budget. Entries remain isolated by source IP. Identical route lists share their resolved endpoints. Storage for a cache is allocated on its first eligible reply. A failed reload keeps the last working routes and cached replies.

These rules select a named client, a device tag with an exclusion, and an address returned in an A record. Client names are case-sensitive.

```text
||ads.test^$client='Living Room'
||games.test^$ctag=device_pc|~user_admin
||203.0.113.91^$client=127.0.0.0/8,dnstype=A
```

An exception on the original question skips response checks. Otherwise Adwardo checks CNAME targets, A and AAAA addresses, and IPv4 and IPv6 hints in HTTPS answers before caching. `$dnstype` sees the returned record's type, including `HTTPS` for its hints. Addresses use canonical text, with IPv4-mapped IPv6 represented as IPv4. Use address literals, masks or regexes for returned addresses. CIDR matching is for clients. A block replaces the response. A rewrite or exception on a returned value leaves other records eligible for checking.

## List updates

For local lists and inline rules, the server compares the input bytes against the active files. It checks free scratch space for **all changed local inputs together** before staging the first local copy. Identical lists need no extra storage. After these checks, Adwardo builds each changed index while writing its private file. A failed reload keeps every active list and the old cache. Use an atomic rename for local updates so an open file remains stable. The server also checks byte counts and modification times while reading.

On Linux, a streaming pass estimates index and pattern memory, adds space for new tmpfs files and leaves 2 MiB of headroom. It checks `MemAvailable` and visible cgroup v2 limits, allowing for reclaimable file cache. On macOS only scratch space is checked. These checks are estimates. Other processes can consume resources during a reload, and compiled patterns and active requests vary in cost. The checks apply to the server. Library callers can use `Engine::matches_bytes` and `adwardo_filter::estimated_memory` to plan their own updates.

### Offline validation

Run `adwardo -w work/trial -c Adwardo.example.yaml --check-config` with the same user and scratch directory as the server. It reads local lists, inline rules and verified subscription files. It reports pending first downloads, skips network and listener checks, and leaves input files unchanged. It can create the scratch directory and checks permissions, free space and the Linux memory estimate for startup. It skips copying lists and building lookup indexes. A successful check cannot guarantee that startup will have enough resources. Normal startup and reloads still use private files for changed local inputs.

Diagnostics give a filter ID and a one-based line number. Inline rules use ID 0. Each list gets up to 16 rejected lines and 16 notices about accepted rules, plus a separate [final-line notice](#filter-scope). Notices omit rule text and leave rejection counts and DNS behavior unchanged.

- **Nonstandard bare names** such as `one.z` may match longer names in AGH. Use lowercase for exact names, `||one.z^` for a subtree, or `one.z*` to require substring matching. The offline notice covers eligible bare entries of at least three bytes.
- **Competing CNAMEs** point to both rules. Check which target should apply and narrow the masks if needed. See [conflicting rules](#conflicting-rules).
- **UTF-8 CNAME targets** can cause `SERVFAIL`. Use the punycode form of an internationalized target.
- **Numeric regex escapes** such as `\x61` and `\141` can miss matches in AdGuard Home. For this example, use `a` or `\x{61}`.

Overlap detection compares the same anchored literal name or a literal name matching a wildcard across lists. It considers end-anchored masks up to 253 bytes with ASCII targets and no client, tag, type or domain restrictions. It skips regexes, wildcard pairs and rewrite exceptions. It keeps up to 2,048 distinct literal names and 128 wildcard masks per configuration and warns if a limit is reached. The check flags possible conflicts without evaluating every exception or predicting the winning rule.

Library callers can use one `adwardo_filter::ListChecker` per configuration and call `check` once per enabled list.

### Filter subscriptions

Use `subscribe: true` on an enabled entry in `filters` or `whitelist_filters`. The [example](Adwardo.example.yaml) keeps both lists disabled. Choose a trusted source that serves the text directly. Adwardo uses the system resolver, direct HTTPS and bundled WebPKI roots. HTTP is limited to literal loopback IPs for local mirrors. Redirects, proxies, compressed bodies, partial responses and lists larger than 64 MiB are unsupported. Each request has a 90-second deadline. Provide `sha256` as 64 hex digits to pin an exact file. Change the pin when approving a new revision. Unpinned responses require a content length or chunked transfer encoding.

- `--check-config` stays offline. It verifies existing files and reports pending downloads whose content it cannot check.
- While protection is paused, startup and reload also stay offline. Verified subscriptions can supply rewrites. Missing subscriptions remain pending until protection resumes.
- Startup with protection enabled uses verified files for the same ID, URL and optional pin. Missing subscriptions must install successfully before DNS starts. A corrupt cached file fails verification. Use a fresh private scratch directory to rebuild the cache.
- By default Adwardo starts serving DNS from verified files, then checks cached subscriptions once in the background. Lists downloaded during startup skip this check. Set `filtering.refresh_on_startup: false` to skip the background check and keep scheduled updates. This setting leaves required first downloads and local files alone.
- `filtering.filters_update_interval` sets the delay in hours between automatic checks. The default is 24. Zero keeps updates manual and disables the startup check. The timer starts after the startup attempt succeeds or fails, or at launch if no check runs. Automatic refreshes use only the last accepted configuration. Send `SIGHUP` to reread YAML, reload local inputs and refresh subscriptions immediately.
- Adwardo requests one list at a time and sends saved ETags and modification dates when available. An unchanged automatic refresh retains the DNS cache. An HTTP 304 or identical 200 needs no new file. A changed response consumes scratch space while streaming. An interrupted or rejected transfer can therefore cause writes.
- All changed lists must download, pass integrity and resource checks, and build successfully before publication. A failed refresh keeps the previous resolver, DNS cache and subscription manifest. A successful update switches the whole group with one manifest rename.

The private `subscriptions/` directory under `--scratch-dir` holds the manifest and one file per installed subscription. Use one scratch directory per server. Keep these files private and immutable. Disabling all subscriptions leaves their cache available for reuse. Using tmpfs keeps this data off flash but requires space for both generations during a change and a new download after reboot.

## Linux ARM64 trial

Install the [dashboard dependencies](#local-trial) first. Build the local test archive on the development machine. On macOS, install the Xcode command line tools and run `rustup component add llvm-tools-preview` to supply `llvm-ar` for the TLS dependency. On other cross-build hosts, supply a C compiler and archiver for the target.

```sh
rustup target add aarch64-unknown-linux-musl
python3 -B validation/package.py
```

The archive at `work/adwardo-linux-arm64.tar.gz` includes a stripped static binary, three trial scripts, the configuration helper, the MIT license and dependency notices for Rust and the dashboard. Check the target architecture, executable permissions and free space in `/tmp` before extracting. Keep the archive and extracted files in RAM for the trial.

For a compatible device, place the archive in `/tmp`. Extract it into a fresh directory to keep the existing installation untouched.

```sh
trial=$(mktemp -d /tmp/rg-trial.XXXXXX) &&
  tar -xzf /tmp/adwardo-linux-arm64.tar.gz -C "$trial" &&
  cd "$trial/adwardo-linux-arm64" &&
  sh trial.sh
```

The test prints architecture and space information, starts a temporary resolver on `127.0.0.1:1053`, checks a rewrite, reload and rollback, then stops the process and cleans its working files. The archive and extracted directory remain for reuse. Use `sh trial.sh 11053` for another unused high port. It needs BusyBox `nslookup` with custom port support. No internet upstream, installation or router configuration changes are required.

For a larger test, `sh trial-lists.sh` runs two local resolvers on ports 1053 and 11053 using an existing tmpfs at `/tmp`. It requires `dig`. The [test](validation/trial-lists.sh) generates and replaces 100,000 rules, verifies forwarding and CNAME resolution, then stops the upstream and checks that the cache still answers. The test scripts work as an unprivileged user. The optional [coexistence test](validation/trial-agh.sh) is kept outside the archive. It runs from the extracted directory as `nobody` on the tested firmware with ports 1053, 11053 and 12053 free. Check free memory for both servers and verify that `/tmp` is RAM-backed before starting it.

**Rehearse restoration in RAM.** With the archive extracted, run `sh trial-rollback.sh /usr/bin/AdGuardHome` from its directory as `nobody` on a compatible device with a RAM-backed `/tmp`. Reserve ports 32153 and 32180 and enough RAM for both executables and the running service. The [test](validation/trial-rollback.sh) operates on a private copy and synthetic configuration. It swaps in the candidate, edits the temporary YAML, repeats the backup and checks DNS after restart. It tests a rejected startup and refuses a mismatched rollback executable. Finally it restores the original YAML and executable, verifies both hashes and checks DNS again. It leaves the installed executable, service manager and live network alone. The [separate forwarding test](validation/trial-router.sh) exercises two loopback identities, local names and reverse DNS. It requires dnsmasq, dig, curl, gzip and ports 32253, 32254 and 32280.

## Use the library

The `adwardo-filter` package provides standalone rule matching. The `adwardo-dns` package adds DNS forwarding. Rust imports use underscores, as in `adwardo_filter` and `adwardo_dns`.

```rust
use adwardo_filter::{Decision, Engine, ListKind, Query, RecordType};

fn example(scratch: &std::path::Path) -> Result<(), adwardo_filter::Error> {
    let engine = Engine::open(scratch)?;
    let rules = b"||ads.example^\n@@||static.ads.example^\n";
    let update = engine.replace(1, ListKind::Block, rules.as_slice())?;
    assert_eq!(update.stats.counts.accepted, 2);

    let query = Query::new("img.ads.example.", RecordType::A);
    let Decision::Block(source) = engine.lookup(&query)? else {
        panic!("expected a block");
    };
    assert_eq!(source.id, 1);
    assert_eq!(&*source.text, "||ads.example^");
    engine.remove(1)?;
    assert_eq!(engine.lookup(&query)?, Decision::None);
    Ok(())
}
```

Pass a file or any `Read` to `replace`. Use stable numeric IDs and `Block`, `Allow` or `Custom` list kinds. Call `set_filter_order` on a mutable engine or fork to set blocklist precedence for competing rewrites. Unlisted IDs follow in ascending order. Share the engine through `Arc`. Each lookup sees one snapshot. `lookup` gives canonical answers with rule references. `lookup_dns` preserves hosts-file blocking behavior and repeated explicit answers for transport. On an immutable snapshot, `may_match` can rule out a name in memory. A positive result still requires a full lookup. The server uses this shortcut for single questions on Linux and single returned names or addresses. `may_match_addresses` can exclude all address checks for a snapshot of ordinary domain rules. Use `Engine::fork` to stage several list changes while sharing immutable files and indexes. Returned rule references include the list, generation, byte offset and original trimmed text. They remain valid after replacement.

**Address answers.** `Answer::Addresses` now holds `Vec<RuleAddress>`. Call `addr.ip()` to get a standard `IpAddr`, or use `addr.to_string()` to keep an IPv6 zone. This changes the Rust API for callers that previously used a `Vec<IpAddr>`. The DNS server includes only the 16 address bytes in AAAA records.

- The writer streams and compares bytes. An identical update keeps the existing index. A change builds only that list, then publishes it under a short write lock. Readers can continue during the build. Temporary files close when their lists retire.
- Each simple name needs one 8-byte index entry plus capacity and a shared prefix table. A 32-bit hash selects candidates. Every candidate is checked against the private file, including suffix boundaries. Masks and regexes with required literals use an Aho–Corasick index followed by complete matching. Patterns without a guaranteed literal always get the full check.
- Use disk-backed storage with space for the active lists and one replacement. File cache still counts toward a Linux cgroup limit. Scratch data is disposable. Supply the original lists again after restart.
- `counts.invalid` includes all rejected lines. `counts.unsupported` counts the subset with unknown modifiers or unsupported rewrite types. `stats()` includes the first 16 rejected line numbers and reasons per list. Empty or wholly unusable input, read failures and resource limits leave the previous list in service. A clean EOF can end a valid rule. Callers handling downloads should verify transfer length or checksum before publishing a partial file.

## Filter scope

The [DNS filtering syntax](https://adguard-dns.io/kb/general/dns-filtering-syntax/) is the target. See [verification](#verify) for the comparison tests and known differences.

| Rule family | Coverage and limits |
| --- | --- |
| Domains and hosts | Exact names, suffixes and hosts aliases. Use ASCII or punycode. A malformed alias leaves valid names on the same hosts line active. |
| Masks and regexes | Anchors, wildcards across labels, trailing `/*` and `^*`, quoted regex literals (`\Q…\E`), octal escapes and Unicode categories and scripts. |
| Exceptions and priority | `@@`, `important` and `badfilter`. Checked across multiple blocklists, allowlists and custom rules. See [conflicting rules](#conflicting-rules). |
| Conditions | `dnstype` uses the returned record type during response checks. `denyallow` exempts a domain and its subdomains. A final `.*` covers ICANN suffixes. Use lowercase names. Separate IP rules still apply. |
| Clients | `client` by IP, network or name and `ctag` by tag. Supports exclusions and escaped names. |
| Response checks | CNAME, A, AAAA and HTTPS hints. Checks skip SVCB hints, service targets, MX, NS, SRV and PTR values. |
| `dnsrewrite` | A, AAAA, CNAME, PTR, MX, TXT, SRV, HTTPS, SVCB and response codes. |

**Bare IP addresses.** As in AGH, a bare IPv4 or IPv6 rule is an unanchored text match. For example, `198.51.100.7` blocks both `198.51.100.7` and `198.51.100.71`. It can also match part of a DNS name. To block just one address, use `|198.51.100.7|` or `|2001:db8:20::7|`. Use the canonical spelling of the address in a reply. This change leaves hosts entries, client addresses and CIDR selectors unchanged. A bare `::` is too short for an unscoped mask. Use `|::|` for an exact match.

**Nonstandard names.** Adwardo deliberately matches lowercase bare service names and names with one-letter suffixes exactly. Queries are lowercased. Mixed-case bare rules may miss the intended name. The pinned server also matches longer strings in some comparison cases. For example, the pin also blocks `stone.zone` with `one.z`. In both servers, use `|one.z|` for an exact match, `||one.z^` to include subdomains or `one.z*` for a substring.

**Hosts and aliases.** Separate the address and names with spaces or tabs. Each alias matches an exact name. For example, `fe80::7%lan printer.test scanner.test` supplies both names in the default blocking mode. An exception like `@@||printer.test^$dnstype=A` allows upstream A lookups for the printer and leaves AAAA and the other alias unchanged. Other blocking modes can replace hosts answers with null addresses or errors.

**IPv6 zones.** A nonempty suffix such as `%lan` works on an IPv6 hosts address, a short `dnsrewrite` address or an explicit AAAA rewrite. An exception for `fe80::7%wan` leaves `fe80::7%lan` active. The resolver never looks up an interface. Repeated entries for the same address and zone collapse to one hosts answer. Distinct zones can yield identical AAAA records on the wire.

**Attached comments.** Use a space or tab before `#`, or use `\#`. With `0.0.0.0 left.test printer.testx#note`, Adwardo keeps `left.test` and skips the malformed alias. The pinned server can block `printer.test` instead. Check the original list before fixing a malformed name.

**Trailing dots.** Adwardo rejects `||shop.^` and reports the line in `--check-config`. Choose the intended scope before editing a list. The mask `||shop^` matches `shop` and `sub.shop`. The mask `||shop.` matches `shop.example` and `sub.shop.example`.

**Public suffixes in exceptions.** To block names with an `ads` label except on selected domains, use a rule such as `||ads.$denyallow=ads.example.*|ads.internal.test`. It exempts `ads.example.com`, `img.ads.example.co.uk` and `ads.internal.test`. It still blocks `ads.other.com`, `ads.example.test` and `ads.example.github.io`. The final `.*` matches the entire ICANN suffix, including multi-label suffixes. Private suffixes and unknown endings require an explicit entry. Other characters in the prefix are literal. The [embedded Public Suffix List](https://docs.rs/psl2/) is part of the build. Matching needs no downloads or per-query allocation for the suffix lookup.

**Final lines.** Adwardo applies a complete rule at EOF even when a file has no final newline. This can add a block or preserve an exception that the pinned AGH build misses. `--check-config` reports the list ID and line number for an accepted final rule beginning with `|` or `@@` in that situation. The notice omits rule text and leaves invalid counts unchanged. Inline rules, comments, hosts entries and bare names do not trigger it. Add a final newline to files you manage for consistent behavior across readers.

**Modifier scope.** Repeating `client`, `ctag`, `dnstype`, `denyallow` or `dnsrewrite` replaces the earlier value. Every occurrence must be valid. A vertical bar joins selectors within a single modifier. For example, `dnstype=A|AAAA` selects both address families and `dnstype=A,dnstype=AAAA` selects only AAAA. Exclusions take precedence within a group. The presence of `important` or `badfilter` sets the flag even if a value like `=false` follows it. Remove the flag to turn it off.

**Clients and tags.** Names are case sensitive. Use `client=Desk PC` or `client='Desk PC'`. Escape a comma with `\,` and a vertical bar with `\|`. For a network, use a decimal prefix length with no sign or leading zeros. A string such as `127.0.0.1/08` is treated as a literal client name. Empty client fields are ignored. Use lowercase letters, digits and underscores for tags. Avoid a trailing `|` in a tag selector. For example, `ctag=~user_admin|` also introduces an empty positive tag and no longer matches an untagged client.

**DNS types.** The server compares numeric query types directly. A query with an unrecognized type cannot trigger a `dnstype=ANY` rule. `NSAP-PTR`, `NXNAME` and `RESINFO` work even when the DNS transport has no mnemonic for them. The pinned AGH version rejects `WKS`, `NSAP`, `A6`, `SINK`, `DSYNC`, `DOA` and numeric `TYPE…` selectors. Adwardo likewise skips a rule containing one of these selectors, including a negated selector.

**Internationalized names.** Write `||xn--bcher-kva.test^` to cover `bücher.test` and its subdomains when clients use IDNA. The filter engine performs no IDNA conversion. A Unicode domain mask triggers a `--check-config` diagnostic. The standalone `lookup` API takes ASCII keys. On the DNS path, raw UTF-8 bytes use decimal escapes for wildcard and regex matching. A client sending those bytes can get a different answer from one sending punycode. Returned addresses still undergo filtering.

Use punycode for CNAME targets. A literal UTF-8 CNAME target produces `SERVFAIL`. PTR, MX, SRV, HTTPS and SVCB records preserve valid UTF-8 target bytes. Empty comma-separated modifier fields are ignored. A network mask shorter than three bytes needs a selector such as `dnstype`. For example, `*$dnstype=A` is valid and `*$important` is rejected.

**Regex compatibility.** The filter translates a subset of [Go regexp syntax](https://pkg.go.dev/regexp/syntax) into bounded byte regexes. It handles literal hyphens and ranges in character classes and treats malformed counts such as `{01,3}` as literal text. It rejects backreferences, lookaround, stacked quantifiers, Rust-only flags and abbreviated script names such as `\p{Latn}`. An explicit repetition count or the product of nested counts cannot exceed 1,000. Use `\p{Latin}` and plain literals or braced hex escapes such as `\x{61}` for consistent results with the pinned server. Browser rules, persisted indexes and some AdGuard syntax remain unsupported.

**Limits per list.** The filter engine accepts up to 4,194,304 indexed names and 8,192 complex rules within 1 MiB of complex rule text. Files use 32-bit byte offsets. Each line can occupy 8,192 bytes including delimiters. Pattern text is capped at 2,048 bytes. A lookup can collect up to 4,096 hosts and rewrite contributions.

The estimated regex budget is **32 MiB per list**. The number of regexes that fit depends on their compiled programs, index keys, rule text and search caches. An over-budget update leaves the previous list active. Process memory can exceed that amount during reload or with multiple lists.

Each regex has an 8 KiB limit after translation, a 128 KiB limit per compiled NFA and one shared search cache. Only regexes with no index key or a key shorter than three bytes use the lazy DFA with a 16 KiB cache allowance.

### Conflicting rules

Reorder `filters` in the YAML and send `SIGHUP` to change the order of competing rewrites. Unchanged list files and indexes are reused. The previous order stays active if the reload fails.

- `badfilter` matches the original mask including `@@`, the same `important` setting and the same client and tag sets. Modifier order and selector order can differ. The original and disabling rules must both match the query's `dnstype` and `denyallow` conditions.
- Blocklists and `user_rules` can disable each other's rules. Allowlist cancellations stay within allowlists. A rewrite in an allowlist grants no exception. Adwardo treats `dnsrewrite` combined with `badfilter` as a rewrite. Use `@@` with `dnsrewrite` to cancel rewrites.
- After cancellation, the first matching CNAME or error code wins. Adwardo prefers the longest fixed part of a mask, with regexes ranked last. Ties favor custom rules, then the configured blocklist order, then file position. With no CNAME or error, matching records combine. A bare `NOERROR` supplies an empty answer only if no matching data remains.
- An overlap probe found that unrelated entries can change the pinned server's choice between a wildcard and an exact name. Adwardo keeps the same result. Run the [offline check](#offline-validation) to locate common conflicts before migrating.

For example, these rules block AAAA while allowing A to continue upstream when no other rule applies. They can live in separate blocklists.

```text
||ads.test^
||ads.test^$badfilter,dnstype=A
```

### DNS rewrite rules

Use the [DNS filtering syntax](https://adguard-dns.io/kb/general/dns-filtering-syntax/) in local files or as single-quoted YAML strings under `user_rules`. These examples use reserved test names and addresses.

```text
||42.2.0.192.in-addr.arpa^$dnsrewrite=NOERROR;PTR;device.example.
||example.test^$dnsrewrite=NOERROR;MX;10 mail.example
||example.test^$dnsrewrite=NOERROR;TXT;Case Sensitive\, v=1
||_chat._tcp.example.test^$dnsrewrite=NOERROR;SRV;10 20 8443 chat.example
||www.example.test^$dnsrewrite=NOERROR;HTTPS;1 . alpn=h3 port=443
||svc.example.test^$dnsrewrite=NOERROR;SVCB;1 edge.example ipv4hint=192.0.2.42
```

- A matching rewrite returns the requested record type. Bare `dnsrewrite` and `dnsrewrite=` return an empty `NOERROR` answer. In the full form, the response code and record type are case insensitive. An error response code takes precedence over the data fields. When only other types match, the answer is empty with `NOERROR`. Use `dnstype=MX` or another type selector if other types should continue upstream.
- PTR accepts an optional final dot. MX, SRV, HTTPS and SVCB targets use hostnames without a final dot. A single `.` is also valid for SRV, HTTPS and SVCB. SRV ignores extra fields after the target. Backslashes in these hostnames invalidate the rule.
- TXT preserves case and quotes. Escape a literal comma with `\,` and a dollar sign with `\$`. A three-digit decimal escape such as `\032` represents one octet. Each TXT rule supplies one string of at most 255 decoded bytes. The `RewriteRecord::Txt` payload changed from `Box<str>` to `Txt`. Library callers can use `Txt::as_bytes()` for the wire value, including non-UTF-8 data.
- `@@||example.test^$dnsrewrite` and `@@||example.test^$dnsrewrite=NOERROR` cancel all ordinary rewrites for that name. Cancelling an `important` rewrite also requires `important` on the exception. Of PTR, MX, TXT, SRV, HTTPS and SVCB, the pin honors value-specific exceptions only for PTR and TXT. TXT exceptions compare spelling before DNS escape decoding, so `a\032b` and `a b` produce the same answer but require separate exceptions.

#### HTTPS and SVCB parameters

Write one `key=value` per field, separated by spaces. The [DNS rule syntax](https://adguard-dns.io/kb/general/dns-filtering-syntax/) supports one contiguous value per key. A missing or extra equals sign invalidates the entire rule. Repeating a key replaces its earlier value. Adwardo decodes the final values once during list loading and emits each key at most once in [DNS wire order](https://www.rfc-editor.org/rfc/rfc9460.html#section-2.2).

| Key | Behavior |
| --- | --- |
| `mandatory` | Accepts a single key name from `mandatory` through `ipv6hint`. The pinned server ignores `mandatory=dohpath`. |
| `alpn` | One protocol ID of 1–255 bytes. `alpn=h2\,h3` encodes one ID containing a comma. |
| `no-default-alpn` | Use `no-default-alpn=`. The presence of the key sets the flag. |
| `port` | A decimal integer from 0 to 65535. |
| `ipv4hint` and `ipv6hint` | One address. `ipv4hint=::ffff:192.0.2.9` emits the four bytes of `192.0.2.9`. |
| `ech` | Standard Base64 without padding, such as `ech=AQI`. Padding adds another equals sign and rejects the rule. |
| `dohpath` | A contiguous path such as `/dns-query{?dns}`. |

Unknown keys and undecodable values are omitted. An invalid final `port` therefore clears an earlier valid port. ALPN and DoH paths unescape `\,` and `\$` and keep other backslashes. For inputs where the pinned server times out, Adwardo answers with the usable parameters. It omits empty or oversized ALPN IDs and plain IPv4 addresses in `ipv6hint`. An IPv4-mapped IPv6 address in `ipv6hint` retains its 16-byte form.

## Verify

After building the Compose image, `python3 -B validation/container.py` tests login, settings, UDP and TCP on temporary host ports. It recreates the container and removes its own disposable project and volume.

To prepare portable trial archives on a development machine with both build platforms available, use the commands below. They require the locked UI dependencies, Rust's documentation and a recent Docker image store with multi-platform support. Each archive contains one image, the Compose file, the project license and dependency notices. No registry push is needed.

```sh
docker buildx build --platform linux/arm64,linux/amd64 --load -t adwardo:local .
cargo fetch --locked --target aarch64-unknown-linux-musl --target x86_64-unknown-linux-musl
DOCKER_DEFAULT_PLATFORM=linux/arm64 python3 -B validation/container.py
DOCKER_DEFAULT_PLATFORM=linux/amd64 python3 -B validation/container.py
python3 -B validation/package.py --docker arm64
python3 -B validation/package.py --docker amd64
```

Rustup selects Rust 1.101.0 from [rust-toolchain.toml](rust-toolchain.toml). Cargo tests use local fixtures and loopback sockets. The wire tests and UDP benchmarks use Python 3.9+ with a controlled loopback upstream.

```sh
pnpm --dir crates/adwardo/ui test
cargo fmt --all -- --check
cargo test --workspace --locked --all-targets
cargo clippy --workspace --all-targets --locked -- -D warnings
python3 -B validation/server.py
python3 -B validation/history.py
python3 -B validation/manage.py --slow
python3 -B validation/glinet.py
python3 -B validation/server.py --bench
python3 -B validation/server.py --bench --miss-clients 8
```

For [Home Assistant compatibility checks](validation/home_assistant.py), first build the release server. Use an isolated Python environment with [adguardhome 1.0.0](https://pypi.org/project/adguardhome/1.0.0/). The optional Core test also needs [Home Assistant 2026.12.4](https://github.com/home-assistant/core/tree/2026.12.4/homeassistant/components/adguard) and a compatible Python 3.14 environment. Neither test contacts an existing installation.

```sh
python3 -B validation/home_assistant.py
python3 -B validation/home_assistant.py --core
```

For differential checks, use Python 3.9+, Go 1.27.5 and a clean [AdGuard Home checkout](https://github.com/AdguardTeam/AdGuardHome/tree/36a052686c3f75b4f122d61d190e04d007413aa0) at `work/AdGuardHome`. The harness uses a Go build overlay and checks the module's `urlfilter` pin at `v0.23.4`. No separate urlfilter checkout is required.

```sh
python3 -B validation/run.py
python3 -B validation/server.py --compare
python3 -B validation/server.py --compare --full
python3 -B validation/filter_formats.py --full
python3 -B validation/run.py --full
python3 -B validation/server.py --bench --reference
```

The first command compares the hand-written cases and small generated lists. The second runs access and rate-limit checks on both servers, then uses `dig` on loopback to compare response codes and answer records. Access checks are counted separately because some require UDP silence. Adding `--full` to the DNS comparison adds seven regex probes, a raw Unicode CNAME packet, four overlapping rewrite probes, twelve attached-comment probes and 41,188 questions across eight real lists. The separate `filter_formats.py` test uses the built server and pinned reference to compare mixed bare names, hosts, Adblock rules and IP masks. Its `--full` option checks each hostname result against the intended behavior of that engine. Expected differences stay visible and unexpected answers fail the check. The standalone `run.py --full` also includes generated inputs up to two million rules. Both full comparisons use checksum-pinned [HaGeZi TIF](https://github.com/hagezi/dns-blocklists/blob/8c91a7b252da73bbb8ab1449f8e6e377c1de55bd/adblock/tif.txt) and [AdGuard DNS](https://github.com/AdguardTeam/HostlistsRegistry/blob/29803c6d4a7cc3258efeda6b5797bad3121a444b/assets/filter_1.txt) snapshots. The DNS suite also tests HaGeZi Light in two formats, ABPVN hosts and three Adblock lists from the [same registry revision](https://github.com/AdguardTeam/HostlistsRegistry/tree/29803c6d4a7cc3258efeda6b5797bad3121a444b/assets). The runner stores missing snapshots under the ignored directory `work/bench/data/`. It never resolves query names. The last command builds the pinned AGH executable for the matching server benchmark. Add `--miss-clients 8` to benchmark unique names from one and then eight concurrent UDP ports.

For the full five-trial benchmark use an ARM64 Docker host with two CPUs, cgroup v2 and memory and swap limits. The runner builds static Linux probes and runs them in a pinned Alpine image with networking disabled.

```sh
rustup target add aarch64-unknown-linux-musl
python3 -B validation/server.py --memory
python3 -B validation/run.py --linux
```

The [matched subscription benchmark](validation/updates.md) compares Adwardo and AdGuard Home while serving DNS. It installs two million generated rules, checks an identical update, replaces the list and interrupts the next download. The report separates process RSS, container memory, storage writes and the time until DNS answers change. Run `python3 -B validation/test_updates.py` for the fast checks without Docker.

The [configuration storage test](validation/config-storage.sh) measures writes during access-list and native settings changes and checks rollback when storage fills up. It requires a disposable ARM64 Alpine container with a private filesystem.

The [history stress test](validation/history-load.sh) has build and Docker instructions for a million synthetic DNS requests with each retention mode and repeated restarts. Use `dashboard` to repeat authenticated overview reads while the load runs. This mode uses bcrypt cost 10 for the test account and pauses two seconds after each refresh. The actual page refreshes on demand. The server memory test includes a full RAM query log with dashboard reads. It exercises separate low-space and low-RAM refusals and prints five local runs each with disk and tmpfs scratch storage. Two [subscription trials](validation/subscriptions.sh) check unchanged responses, crash recovery, offline restart, replacement and an out-of-space write on tmpfs. It bounds logical read volume for full replacements and an extra last-line edit. The reported dirty bytes show how much data awaited writeback when each reload began. Raw filter trial metrics go to `work/bench/trials.jsonl`. The benchmark still runs when the comparison finds a difference. Both full comparisons and `run.py --linux` return nonzero for raw discrepancies. The full DNS comparison reports two numeric escape differences, one Unicode CNAME question mismatch, one wildcard conflict, four shortened names from attached comments and four differences from two complete rules without a trailing newline. The standalone comparison reports the two final-line differences.
