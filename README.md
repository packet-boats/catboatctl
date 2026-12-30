# catboatctl

Command line client for the Catboat Admin API. Licensed under Apache-2.0
(`LICENSE`, `NOTICE`); contributions need a DCO sign-off (`git commit -s`),
which CI checks on every pull request (see `packet-boats/.github`).
`THIRD_PARTY_NOTICES` lists the open-source modules built into the binary,
with their licenses; CI fails when it is out of date, or when a module is
under the GPL, LGPL or AGPL.

`api/openapi/admin.yaml` is the Admin API contract. The client in
`internal/client` is generated from it (`go generate ./internal/client`).

## Build

```sh
go build ./cmd/catboatctl
release/build.sh -v 1.0.0-alpha.1 -o dist     # release archives
```

`release/build.sh` writes `catboatctl-<version>-<os>-<arch>.tar.gz` for
Linux and macOS on amd64 and arm64, each with the binary, `LICENSE`,
`NOTICE` and `THIRD_PARTY_NOTICES`, and their `SHA256SUMS`. The macOS
builds need macOS 13 Ventura or later, as the Go toolchain does. The same commit and version give the same bytes: the Go
toolchain named in `go.mod`, no cgo, `-trimpath`, no VCS stamp, symbol table
or build ID, and archives packed with GNU tar (sorted names, owner 0, fixed
modes, every time set to `SOURCE_DATE_EPOCH`, by default the commit time) and
`gzip -n`.

## Use

```sh
catboatctl login --server https://cp.example.com:8443 --ca-sha256 <fingerprint> --login admin
catboatctl hosts token --name vps-a            # prints the one-line install command for the Host
catboatctl nodes import --name socks-c --endpoint 203.0.113.9:1080 --dialed-from vps-b --username u --password-file pw --wait
catboatctl nodes import --name http-c --type http --endpoint 203.0.113.9:3128 --dialed-from vps-b --username u --password-file pw --wait
catboatctl routes apply -f west-us.json         # validate, plan, confirm, apply, follow
catboatctl subscribers create --name alice
catboatctl devices create --subscriber alice --name laptop --client singbox
catboatctl assignments add --subscriber alice --device laptop --route west-us
catboatctl config export --subscriber alice --device laptop --format singbox
catboatctl devices url --subscriber alice --device laptop   # the device's subscription URL
```

A route that was already down doesn't hold back another change on its entry
Host. When it's still down at the end, commands that publish or remove
something say so, `side was down before the change and still is: ...`, with the
reason; the change itself succeeded. This needs a 1.1 control plane.

### HTTP proxy Nodes

`--type http` imports an HTTP proxy that takes `CONNECT`, without TLS;
`--type socks`, the default, a SOCKS5 proxy. Each Host in `--dialed-from`
probes an HTTP proxy with a `CONNECT` to the control plane's echo endpoint,
with Basic authentication when `--username` is given, and fetches the echo
through the tunnel. A failure says why: `the proxy rejected the username or
password (407 Proxy Authentication Required)`, `the proxy refused CONNECT to
<host>:<port>: 403 Forbidden` (many proxies allow `CONNECT` to port 443
alone, and the echo endpoint is on the Agent port, 8444 by default, so the
reason then says to allow that port on the proxy or to serve the echo
endpoint on 443), `no answer to CONNECT within 10 s`, `this
doesn't look like an HTTP proxy`, or, from a Host whose Agent predates HTTP
proxies, `the Agent on <host> is too old for HTTP proxy nodes; upgrade it`.
Routes through an external Node carry TCP to IPv4 destinations only, and
the segment to it is not encrypted, so `routes apply` asks for
`--confirm-unencrypted`. The password and traffic between the dialing Host
and the proxy cross the network in plain text; prefer a provider that allows
your Hosts' addresses without a password.

### A Node several Hosts dial

`--dialed-from` takes one Host or several, comma-separated. Each Host probes
the Node itself, because the provider's allowlist, NAT and the exit address
can differ from one Host to another, and a route is checked against the Host
that dials the Node on it. Add or remove a Host later:

```sh
catboatctl nodes add-host socks-c vps-a --wait   # vps-a probes socks-c
catboatctl nodes get socks-c                      # each Host's results and routes
catboatctl nodes probe socks-c --host vps-a       # probe again from one Host
catboatctl nodes remove-host socks-c vps-a        # refused while a route reaches socks-c from vps-a
```

### Changing a proxy's address or password

When the provider gives you a new address or password, change the Node itself:
its routes, name and tags stay, and devices need nothing.

```sh
catboatctl nodes update socks-c --proxy-file line.txt      # socks5://USER:PASSWORD@HOST:PORT or HOST:PORT:USER:PASSWORD
catboatctl nodes update socks-c --username u --password-file pw                  # only the password
catboatctl nodes update socks-c --endpoint 198.51.100.20:1080 --username u --password-file pw --save-only
catboatctl nodes apply socks-c       # publish what was saved, or reach a Host that was offline
catboatctl nodes discard socks-c     # drop what was saved, while no Host uses it
catboatctl nodes restore socks-c     # back to the address and password before, for 7 days
```

Each Host that dials the Node probes the change first, while routes keep the
old settings. Then you see each Host's routes and what changes, and confirm.
Each Host gets one deployment for all of its routes, so its engine restarts
once, which closes the connections open on it. A Host that is offline or can't use
the new proxy keeps the settings it has, and `nodes apply` tries it again;
when one stays behind, the command exits 1. When a route's entry Host is
offline, its whole path can't be checked: the Host that dials the proxy still
has to reach the new exit, and the result lists the route as not checked, with
the reason. Another route that enters at one of these Hosts and was down before
doesn't undo the change; when it is still down at the end, the result lists it
with the reason. A new exit address needs `--confirm-egress-change`. A new
`--endpoint` needs the username and password again, or `--no-auth`. To use
another Node instead, see `routes replace-node`. These commands need a 1.1
control plane.

### Removing a Host, Node or route

```sh
catboatctl routes remove west-us     # plan, show who loses it, confirm, apply, follow
catboatctl nodes remove socks-c      # refused while a route leaves through socks-c
catboatctl hosts remove vps-a        # refused while a route uses vps-a
```

Each asks first; `--yes` skips the question. Remove the routes on a Host or
Node before the Host or Node. `routes remove` makes a plan like `routes
apply` does: each Host on the route is sent its configuration without the
route, entry first, and the route's devices lose it. A Host whose Agent is
offline is skipped and drops the route when it reconnects. Removing a Host
also stops it dialing Nodes, unless it is the only Host that dials one;
remove that Node first, or let another Host dial it. A connected Agent
stops the engine, reports its usage and deletes what Catboat put on the Host;
then run `/usr/local/bin/catboat-agent uninstall` as root on the Host to remove the Agent
itself. Usage, audit and deployment history stay, and the name is free for a
new Host, Node or route. Removed Hosts and routes are left out of lists
unless you ask for them: `hosts list --status decommissioned`, `routes list
--state retired`.

`catboatctl help` lists every command. Add `-o json` to any command for JSON
output. The login is saved in `~/.config/catboat/config.json` (or
`$CATBOAT_CONFIG`); the control plane CA is pinned by fingerprint, with no
trust on first use.

`catboatctl login --web` signs in without typing a password or one-time code
here. It prints a page of Catboat Console and an eight-letter code. Open the
page in a browser where you are signed in to the console, check that it shows
the same code, and approve it. catboatctl then gets a token for whoever
approved. Only approve a code you started yourself.

### Upgrading a Host's Agent

```sh
catboatctl hosts upgrade vps-a --dry-run       # what an upgrade would do, and anything in its way
catboatctl hosts upgrade vps-a                 # Agent, then engine; asks first and follows it
catboatctl hosts upgrade vps-a --agent-only    # leave the engine, so nothing restarts
catboatctl hosts rollback-agent vps-a          # back to the release the Host keeps
catboatctl hosts upgrades vps-a                # past upgrades and rollbacks
```

An upgrade brings the Host to the Agent and engine versions this control
plane ships. The Agent checks the release's signature, revocation and
SHA-256, restarts on it and runs it on trial, five minutes unless
`--probation` says otherwise. The engine keeps serving while it restarts.
The control plane keeps the new Agent once it reports and the Host's routes
pass their path checks; otherwise the Agent switches back to the release
before it on its own. The engine follows when there is a newer one: its new
version runs the Host's current configuration under a new revision, which
restarts it and closes the Host's open connections, and a failed path check
takes it back. Routes that were down before the upgrade don't count. The
preview names the routes and connections that restart.

The Host keeps the release before the current one, and `rollback-agent`
switches back to it; the engine stays as it is. One upgrade or rollback runs
on a Host at a time.

### Through Cloudflare Tunnel or with a public certificate

When the console is reached by a public name, behind Cloudflare Tunnel or with
a certificate from a public CA, log in with `--public-ca`. catboatctl then
checks the certificate with the system's trusted roots for the host of
`--server`, as a browser does, instead of pinning the control plane CA. It is
saved with the login and never used unless asked for; `--ca-sha256` switches
back to pinning.

Behind Cloudflare Access, catboatctl needs to pass Access too, in one of two
ways:

```sh
# a service token, for scripts and CI
CATBOAT_ACCESS_CLIENT_SECRET=... catboatctl login --server https://console.example.com --public-ca \
  --access-service-token-id 0123abcd.access --web
# or the token cloudflared keeps for you after a browser sign-in
cloudflared access login https://console.example.com
catboatctl login --server https://console.example.com --public-ca --access-cloudflared --web
```

A service token is sent as `CF-Access-Client-Id` and `CF-Access-Client-Secret`
with every request. Its secret comes from `$CATBOAT_ACCESS_CLIENT_SECRET`,
`--access-service-token-secret-file` or a prompt, is saved in the 0600 config
file, and is never printed; `$CATBOAT_ACCESS_CLIENT_ID` and
`$CATBOAT_ACCESS_CLIENT_SECRET` override the saved token. With
`--access-cloudflared`, each command asks `cloudflared access token` for the
current token. `--no-access` forgets either. Cloudflare decrypts what passes
through it, catboatctl's token included.

### A certificate browsers trust for the console

Catboat Console serves the installation certificate, which only catboatctl and
Agents trust. A platform admin can have the control plane get one from an ACME
CA (Let's Encrypt by default) and renew it. It answers the DNS-01 challenge
itself through a DNS credential, so the console can stay on 127.0.0.1:

```sh
catboatctl dns-credentials add --name lab --provider cloudflare --zone example.com \
  --credentials-file cloudflare.json            # {"api_token": "..."}
catboatctl console-cert acme --name console.example.com --dns-credential lab
catboatctl console-cert get
```

The providers are `cloudflare`, `alidns`, `tencentcloud`, `acme-dns` and
`rfc2136`; `catboatctl dns-credentials add` without a file asks for each value.
`alidns` (Alibaba Cloud DNS) and `tencentcloud` (Tencent Cloud DNSPod) are
Preview in 1.0: they work, but may change in a minor release.
The values are sealed on the control plane and never shown again, and only
`_acme-challenge` TXT records are written with them.

Before anything is sent to the CA, `console-cert acme` shows that the names
will be public: a certificate from a public CA goes into the Certificate
Transparency logs, which anyone can search, and the records can't be removed.
It also asks you to agree to the CA's subscriber agreement.
`--acknowledge-public-hostname` and `--agree-to-terms` answer both in scripts.
`console-cert renew` renews now; `console-cert off` goes back to the
installation certificate. The installation's own name always keeps the
installation certificate, so catboatctl logins that pin the CA go on working.

### Certificates for Hysteria2 and Trojan entries

A Hysteria2 or Trojan entry serves a certificate its Host makes, which
clients pin. It can serve one from an ACME CA instead, or one you upload, so
that clients check it the way browsers do, and Trojan routes get `trojan://`
share links:

```sh
catboatctl certificates request --name edge.example.com --dns-credential lab --host edge-1
#   or one certificate for several Hosts: --shared, which a wildcard needs
#   or your own:  catboatctl certificates upload --cert edge.crt --key edge.key
catboatctl certificates get edge.example.com
```

A Trojan + TLS entry (`"kind": "trojan"`) is Preview in 1.0: it works, but
may change in a minor release, and `devices paths` marks it so. Trojan + TLS
links between Hosts are generally available.

With `--host`, the Host's Agent makes the key and never sends it anywhere,
and only that Host's entries can use the certificate. Renewals reuse its
request, so the Host may be offline then; it gets the new chain when it
connects, and its engine loads it without dropping connections. With
`--shared`, the control plane keeps the key, sealed, and sends it to each Host
whose entries use the certificate. A route uses one by its ID, with the server
name clients send on it:

```json
"access": {"kind": "trojan", "nodeRef": "edge-1",
           "tls": {"serverName": "edge.example.com", "certificate": "<certificate ID>"}}
```

The names of a certificate from a public CA go into the Certificate
Transparency logs, as for the console's, so anyone can find the entry's Host
by them; `certificates request` asks first, and the route shows a warning.
`certificates get` shows what each Host serves; a Host that failed to install
the current one raises a `certificate.serial_mismatch` alert. `certificates
renew` renews now, `certificates replace` puts a new upload in place, and
`certificates revoke` revokes one at its CA, as for a key that leaked, and gets
a new one for a new key. `certificates delete` removes one no published route
uses.

### Subscription URLs

Each device can have its own signed subscription URL, which its client app
imports once and updates from. The control plane serves them on a public
portal listener, off until a platform admin turns it on, for the portal
domains a tenant owner adds:

```sh
catboatctl portal-domains add links.example.com
catboatctl portal-domains cert-upload links.example.com --cert links.crt --key links.key
#   or: catboatctl portal-domains cert-acme links.example.com --dns-credential lab
catboatctl portal enable --listen :443
catboatctl portal show
catboatctl devices url --subscriber alice --device laptop [--format singbox|mihomo|uri|auto]
```

Behind Cloudflare Tunnel, whose connector runs on the control plane, no port
opens: `public-access setup` takes an API token once, from a file or
`$CLOUDFLARE_API_TOKEN`, and never prints it. It moves the portal listener to
127.0.0.1:9444, makes the links name a subscription domain with a certificate
from the installation CA, creates the tunnel, its proxied DNS records and an
Access application on the console name only, and prints the connector command
once:

```sh
CLOUDFLARE_API_TOKEN=... catboatctl public-access setup --console console.example.com \
  --links links.example.com --access-email ops@example.com
catboatctl public-access check
#   by hand: catboatctl public-access setup --mode cloudflare_manual --console ... --links ...
```

A device added with `--client singbox|mihomo|uri` (or changed later with
`devices set-client`) gets its URL shown for that app. Without a client app
set, or with `--format auto`, the client app picks at each pull: sing-box apps
get a sing-box profile, Clash-family apps get mihomo, and the rest get share
links. Showing a URL is recorded in the audit log, since it holds the
device's key.

A subscriber's devices form one device group. `device-group rotate` gives
every device a new URL and keeps their keys and connections; `devices
reissue-url` does it for one device. `devices report-leak` and `device-group
report-leak` also replace the keys and close the old keys' connections.
`devices rotate-key` replaces one device's key in a routine rotation: the URL
stays, so the device gets the new key at its next update, and the old key
keeps working until 10 minutes after that update, 24 hours at most.
`tenant set --url-expiry` and `subscribers set-url-expiry` set how long URLs
last (`never`, `service` or a number of days); `device-group renew` sets the
end again from now. URLs that last until the service ends (`service`) move
with it when `quotas set --expires-at` changes it, from `catboat-server` 1.1.
A changed setting reaches a group at its next renewal or
rotation; `device-group apply-expiry` applies it to every group made under
another setting at once, as a renewal would, after showing how many end sooner
or later (`--all` takes subscribers with a setting of their own too,
`--dry-run` only shows). With a mail server set, subscribers whose portal
sign-in is an email address get one email 7 days before their URLs end.
`subscription-keys rotate` makes a new signing key, and URLs signed with the
old one keep working until `subscription-keys retire`.
`config export --format mihomo` writes a whole mihomo profile for a device
that can't pull a URL.

`devices paths` shows where a device's traffic goes on each of its routes:
the entry its configuration connects to, each hop with its Host's or Node's
state, and whether the entry Host has the device's current key (`on_host`,
`waiting`, `host_offline`, `not_deployed` or `inactive`).

### Moving from an existing sing-box server

Shared entry listeners let several routes use one port: each device's
credential picks its route. Devices can keep the credentials they used
before, so clients don't need new configurations.

```sh
# On your own machine, with a copy of each server's configuration
catboatctl migrate plan --from-singbox vps-a=old-a.json --from-singbox vps-b=old-b.json --out migration.json
# Read the notes it prints, then check and edit migration.json (it holds keys: mode 0600);
# max_ips says how many source addresses each device may use at once
catboatctl migrate apply migration.json --confirm-unencrypted   # listeners stay disabled; routes, devices and credentials are set up
# A Host at a time, when you are ready to move its clients
catboatctl listeners update vps-a-vless-443 --enable
catboatctl listeners update vps-a-hy2-443 --enable
catboatctl listeners apply vps-a-vless-443 --take-over-unit sing-box
rm migration.json
```

`migrate plan` reads VLESS + REALITY, Hysteria2, Trojan and Shadowsocks 2022
inbounds, their users, the `auth_user` route rules and the outbounds they
lead to. Each inbound becomes a listener on the Host you name for that file.
Each outbound becomes a route on that listener: `direct` leaves from the Host
and a SOCKS5 or HTTP outbound becomes a Node. Each user becomes a device, one
subscriber each. The same user name within a file, or the same credential
value in several files, is one device. The file is not uploaded: `migrate
apply` only sends what it lists through the Admin API, and running it again
skips what already exists. Inbounds Catboat doesn't serve (other protocols,
older Shadowsocks ciphers, WebSocket or gRPC transports) are left out with a
note, and so are rules on anything other than `inbound` and `auth_user`.

`migrate apply` checks each Host before it copies what the old server did,
and lists what clients will notice at the end:

- A listener that took IPv6 clients is made for IPv4 only where the Host has
  no working IPv6. Where it has, but IPv6 is off in Catboat, `migrate apply`
  stops before making anything: turn it on with `hosts ipv6 HOST on`, or set
  the listener's `ip_family` to `ipv4` in the file.
- A route carries UDP when the old one did and Catboat confirmed UDP on the
  way: from the Host for a direct route, and through the proxy for a SOCKS5
  exit, which the Host checks when the proxy is added. HTTP proxies carry TCP
  only. On a TCP-only route, UDP that worked before stops when its clients
  move over.
- An old server that answered DNS queries itself (a `hijack-dns` rule) did so
  over UDP even where the proxy behind it carries none. Catboat sends DNS on
  like other traffic, so on a TCP-only route DNS over UDP (port 53) stops, and
  clients there need DNS over HTTPS, TLS or TCP. Both commands say so.
- The way to a SOCKS5 or HTTP proxy is plain text, as it was from the old
  server. `--confirm-unencrypted` accepts that; without such routes it isn't
  needed.
- The Host checks the site of each VLESS + REALITY listener before anything
  is made, which can take a minute per site. A site that isn't fit stops
  `migrate apply`: name another one in the file, which every client of that
  listener then needs. When the only fault is that the site's addresses also
  serve other sites, as on most CDNs, `--confirm-shared-address` keeps the
  site, and clients don't change. Anyone who finds the entry can then reach
  those sites through the Host.
- A device may use 2 source addresses at once on a Host unless you set another
  number, whether or not it has a quota. The old server had no such limit, and
  a login that several people or devices share is one device, so the
  connections from the addresses that came last are closed, and their apps
  don't say why. Set `max_ips` on the device in the file, or pass `--max-ips
  DEVICE=N`, or `--max-ips N` for every device (0: no limit). Without
  `--max-ips` or `--yes`, `migrate apply` shows the limits and asks before it
  makes anything. A limit other than 2 becomes the subscriber's quota, or the
  device's own where the subscriber has other devices or a quota already.
  Devices that an earlier run imported keep theirs: change it with `quotas set`.
- A Host has 40 places: each route takes one there, and each VLESS + REALITY
  listener one more. When the file needs more than a Host has left,
  `migrate apply` stops before making anything.

`migrate apply` asks whether to keep the limits on source addresses, and
before it applies each route's plan. `--yes` goes on without asking, which a
run without a terminal needs, such as in a script or over `ssh` without `-t`;
without it such a run stops before making anything.

`listeners apply` plans every pending listener change on the Host. When
another process holds a port, the plan names it and its systemd unit.
`--take-over-unit` has the Agent stop and disable that unit, start Catboat's
listeners and verify them. If verification doesn't pass within 60 seconds,
the Agent stops the new listeners and starts the unit again. Clients
reconnect, and connections open at the switch are dropped. Services in
containers can't be taken over: stop them first.

A device with an imported credential shows it as imported. Several clients
that shared one credential are one device to Catboat, with one device slot,
one usage and one limit on source addresses. Rotating a device's key, or
`devices revert-credential`, moves it to a key Catboat derives, and the old
one keeps working for the usual grace. `devices import-credential` imports one
value by hand. A Shadowsocks 2022 inbound with a single key (no users) becomes
a single-key listener (Preview), which serves one device on one route.

### Routes for many subscribers

`assignments bulk` adds routes to, or takes them from, every device of many
subscribers at once. It takes the subscribers by name or ID, by the same
search and filters as `subscribers list`, or all of them, shows who changes
with their quota and service end, and asks before applying:

```sh
catboatctl assignments bulk --add east --tag vip --dry-run
catboatctl assignments bulk --add east --remove west-us --status active
catboatctl assignments bulk --remove west-us --subscribers alice,bob --yes
```

### Subscriber portal

Subscribers can sign in to a portal on a domain of the portal kind
(`portal-domains add NAME --kind portal`) to see their service, quota, usage
and routes, show their devices' URLs and QR codes, report a leaked URL, and,
when allowed, add and delete their own devices. An operator invites each one
with a link that works once:

```sh
catboatctl portal-accounts invite alice --login alice@example.com
catboatctl portal-accounts show alice
catboatctl portal-accounts reset-link alice [--email]
catboatctl portal-accounts reset-mfa alice
catboatctl portal-accounts disable alice      # or enable, delete
catboatctl subscribers set-self-service alice on   # or off, tenant
catboatctl tenant set --portal-mfa-required true --device-self-service true --device-add-allowance 2
```

The link goes to stdout and is not shown again. When the login is an email
address and a mail server is set, `invite` also emails it (`--no-email` to
skip). Disabling or deleting an account ends its sessions; its devices keep
working.

### Leak and sharing detection

Catboat looks for subscription URLs and device keys that seem shared. Every
five minutes it checks five rules: a device's current URL pulled from more
than 4 places or 3 networks in 24 hours (`url_sources`), a device key that
went over its address limit 3 times in 24 hours (`key_shared`), a device key
that carried traffic from two countries or regions at once for 30 minutes in
24 hours (`key_regions`, only while IP info is on), a URL refused 3 times for
pulling too often (`pull_rate`), and a subscriber who adds and deletes
devices in the portal again and again over 7 days (`device_churn`).
A rule that fires opens an alert, writes the audit log and tells the
subscriber in the portal; `devices list` shows the device in its FLAGGED
column. The alert closes by itself once the device no longer meets the rule,
for example after `devices report-leak`.

```sh
catboatctl leak-rules list
catboatctl leak-rules set url_sources --threshold 6 --networks 4
catboatctl leak-rules set pull_rate --disable
catboatctl leak-rules set url_sources --auto-action     # Pro and Business: a new URL and key by itself
catboatctl leak-rules reset url_sources
```

Nothing is blocked unless a rule's automatic action is on. Then a newly
flagged device gets a new URL and key, as with `devices report-leak`, and the
subscriber is emailed when their login is an email address and a mail server
is set. Only the tenant owner changes the rules.

### Client rules

A device's client configuration decides what goes through Catboat, what goes
directly and what is refused, and which routes the client offers in which
route groups. A preset holds the rules and groups; every device uses the
tenant's default preset unless it chose another, and can add rules and groups
of its own that go first. The built-in preset, All through Catboat, sends
everything through Catboat and LAN and local addresses directly. Presets are
YAML files: `show` writes one with the routes it may name, `apply` creates or
changes the preset the file names, and `test` says where destinations go
before anything is saved.

```sh
catboatctl client-rules list
catboatctl client-rules show Streaming > streaming.yaml   # --as-template: as a configuration template
catboatctl client-rules test -f streaming.yaml www.example.com 192.168.1.1
catboatctl client-rules apply -f streaming.yaml [--default] [--subscriber-selectable=false]
catboatctl client-rules render Streaming [--subscriber alice --device phone]   # the mihomo configuration it gives
catboatctl client-rules set-default builtin        # or a preset's name
catboatctl client-rules delete Streaming
catboatctl client-rules settings --lan-bypass=false --subscriber-override=true --urltest-url https://cp.example/204

catboatctl devices rules --subscriber alice --device phone > phone.yaml
catboatctl devices set-rules --subscriber alice --device phone -f phone.yaml [--preset Streaming|default]
catboatctl devices test-rules --subscriber alice --device phone www.example.com
catboatctl devices reset-rules --subscriber alice --device phone
catboatctl subscribers set-rule-override alice off  # or on, tenant
```

A rule matches domains, domains and the names under them, domains that
contain a word, or IP ranges, and sends them through Catboat, through a route
or group, directly, or nowhere. Groups nest at most three deep below the top
group, Catboat, and pick their member in the client or by latency. A device
gets only the groups and rules its routes can serve; a rule whose route it
doesn't have goes through Catboat. Devices take a change at their next
update, within 12 hours, and their subscription URLs stay the same.
Subscribers change their own devices' rules in the portal unless the tenant
or `set-rule-override` says otherwise.

### Configuration templates

A preset can also be a configuration template: a Clash (mihomo) configuration
of your own, from which every device that uses it gets a configuration with
its own routes only. Import a file, or write a preset's YAML with
`client-rules show PRESET --as-template` and add to it.

```sh
catboatctl client-rules import clash.yaml --name "My Clash" \
  --map "HK 01=hong-kong" --map "JP 02=group/Asia" --map "old=direct" [--every-route]
catboatctl client-rules import clash.yaml --print > template.yaml
catboatctl client-rules render -f template.yaml > check.yaml && mihomo -t -f check.yaml
catboatctl client-rules apply -f template.yaml [--accept-warnings dns_not_proxied]
```

The import leaves out the file's proxies and proxy providers, and the
settings a device keeps to itself, such as the controller and its secret, and
says which ones. A proxy that has a route's name becomes that route; `--map`
gives the others a route, a group, `direct`, `reject`, or nothing, and
`--every-route` lets the groups that named them take every route of the
device. Rule providers become rule sets, which are added with the template; a
rule starts to work once its list is fetched. Nothing is saved while a name
has no target. Everyone whose device uses the template can read its settings
and rules, so keep secrets out of it.

Some settings can weaken the devices that get them: a controller open to the
network, an open proxy port, DNS outside the tunnel, IPv6 around it, a rule
set URL with a secret, or a condition Catboat doesn't know. Saving stops and
names each one until `--accept-warnings` lists it.

A template takes up to 1,000 rules and 100 groups nested 6 deep, conditions
on programs, ports, networks, GeoIP, GeoSite and source addresses, and
`fallback` and `load-balance` groups. sing-box has no equal for some of that:
`client-rules list` then says "mihomo only", and a device with a sing-box app
can't take the template. A group whose routes a device doesn't have is left
out of its configuration, and rules that name it go to the top group.

### Rule sets

A rule can also name rule sets: lists of domains or IP ranges that someone
else keeps, such as a country's sites. Register each with a sing-box source
(`.srs`) and a mihomo source (`.mrs`, `.yaml` or `.txt`): a device may use
either client, so a rule that names a rule set needs both. By default the
control plane mirrors the files: it fetches them on a schedule, checks them,
keeps the last 5 and serves the one it adopted from the portal's domain. The
update policy says what a new file does: `auto` adopts it unless its entries
changed by more than 30%, `approve` waits for every one, and `pinned` keeps
the current file until you fetch and approve another. `--upstream` has
clients download the files from the sources through Catboat instead, which
stores nothing but takes every change upstream at once. Rule sets decide
which traffic skips Catboat, so prefer sources that point to a tag or a
commit, and check each one's license before you mirror it; Catboat has none
of its own. A `classical` rule set lists mihomo's own conditions and has no
sing-box source: Catboat makes the sing-box file when every line has an equal
there, and otherwise only templates may name it.

```sh
catboatctl rule-sets add geosite-de --behavior domain --region DE \
  --singbox https://example.org/rules/v1.2/geosite-de.srs \
  --mihomo https://example.org/rules/v1.2/geosite-de.mrs --license "CC BY-SA 4.0"
catboatctl rule-sets add apps --behavior classical --mihomo https://example.org/rules/v1.2/apps.yaml
catboatctl rule-sets list
catboatctl rule-sets show geosite-de           # every file it keeps, by SHA-256
catboatctl rule-sets refresh geosite-de
catboatctl rule-sets approve geosite-de 3fa1c2d4   # a waiting file, or an earlier one
catboatctl rule-sets reject geosite-de 3fa1c2d4
catboatctl rule-sets update geosite-de --policy approve --refresh-hours 12
catboatctl rule-sets delete geosite-de

# The region's rule sets directly, everything else through Catboat
catboatctl client-rules template local-direct --region DE [--default] [--print]

# Let devices add rule sets of their own by URL (off by default)
catboatctl client-rules settings --subscriber-rule-set-urls=true
```

In a preset's or a device's YAML, a rule names rule sets with
`match: {rule_set: [geosite-de]}`; a device's own rule sets by URL go under
`rule_sets`. The editor's test reads the mirrored files; it can't say what an
upstream rule set or a device's own matches.

### Backups

A backup of the control plane holds its master key and the CA key, so whoever
can read one has the installation. Give it a public key, and every backup is
encrypted for it before it is written or sent anywhere, as an
[age](https://age-encryption.org) file that only the private key opens:

```sh
catboatctl backup keygen --out catboat-backup-key.txt      # on your own computer, not on the server
catboatctl backup recipients add --name laptop age1...     # the public key it printed
```

**Without the private key file nobody can open the backups.** Keep two copies
away from the server, such as in a password manager and on a drive you store
offline. `catboatctl` never sends it, and refuses to add a private key in
place of a public one.

With a key set, `catboat-server backup` on the server encrypts its files, and
the control plane can send backups to a bucket of an S3-compatible storage on
a schedule:

```sh
catboatctl backup targets test --endpoint https://s3.eu-central-1.amazonaws.com --region eu-central-1 \
  --bucket my-backups --access-key-id AKIA... --secret-file secret.txt
catboatctl backup targets add --name nightly --endpoint https://s3.eu-central-1.amazonaws.com --region eu-central-1 \
  --bucket my-backups --access-key-id AKIA... --secret-file secret.txt --every 24h --keep 14
catboatctl backup targets list      # the schedule and the last result
catboatctl backup list              # the backups, and which key opens each
catboatctl backup run --wait        # one now, to every target that is on
```

The secret access key comes from `--secret-file`,
`$CATBOAT_BACKUP_SECRET_ACCESS_KEY` or a prompt, never from an argument.
`backup targets test` writes, checks, lists and deletes a small object, says
which of these the access key may do and which the settings need, and exits 1
when a needed one fails. `--keep all` deletes nothing, so the access key only
needs to upload and the bucket's own rules can remove old backups. Turn on the
bucket's versioning too: a key that may upload can also overwrite what is
there, so only the kept versions are out of reach of someone who takes over
the server. `backup targets set` changes what you give and leaves the rest.

These commands are for platform admins. Adding a key, adding a target,
changing where one sends backups and keeping them for a shorter time need a
fresh code from your authenticator app: `catboatctl` asks for it, or takes it
from `--totp` or `$CATBOAT_TOTP`. Restore with
`catboat-server restore --identity catboat-backup-key.txt FILE`.

### Display names

A Host, Node or route keeps its name, which commands, route files and logs
use. It can also have a display name: up to 64 characters, with spaces, any
script and emoji. Catboat Console shows the display name first, and the list
commands show it in a DISPLAY NAME column. A subscriber needs no display name:
its name is already free text, up to 128 characters, and can be changed.

```sh
catboatctl hosts token --name vps-a --display-name "东京 A"
catboatctl nodes set-display-name socks-c "日本 SOCKS"
catboatctl routes set-display-name west-us "美西 · 洛杉矶"
catboatctl hosts set-display-name vps-a ""      # clears it
catboatctl subscribers rename alice "王小明"
```

A route's display name is the name its subscribers see in their client apps.
Setting it makes no new revision and deploys nothing. Devices show the new
name after they update the subscription or import the configuration again.
Commands still take names and IDs, not display names.

### Tags and IP info

Hosts, Nodes, routes and subscribers carry tags. You add and remove your own;
the control plane adds the rest, such as `country:jp`, `asn:13335`,
`net:hosting`, `cap:udp` and `exit-country:us`, from IP info, probe results and
each route's spec. A published route also has the protocols it uses: `proto:`
with the one devices connect with, such as `proto:hysteria2`, and `link:` with
each one after the entry, such as `link:ss2022` between Hosts and `link:socks5`
to an external Node. These need `catboat-server` 1.1. The list commands take
`--tag`, and every tag given must match:

```sh
catboatctl tags add host vps-a vps-b --tag team:ops,tier:edge
catboatctl hosts list --tag tier:edge,country:jp
catboatctl routes list --tag proto:hysteria2    # the routes with a Hysteria2 entry
catboatctl tags list node                       # the tags in use, with counts
```

IP info (country, AS and network type) comes from IP databases the control
plane keeps on its own disk. It is off until a platform admin turns it on:

```sh
catboatctl ip-data set --mode download          # DB-IP Lite, no account needed
catboatctl ip-data set --mode download --provider maxmind_geolite2 --credentials-file maxmind.txt
catboatctl ip-data set --mode files             # geo.mmdb and asn.mmdb you put in its data directory
catboatctl ip-data get
```

Credentials are write-only: the control plane seals them and never shows them
again. Tags and IP info only help you find things; they never change how a
route is checked or deployed.

### Latency

Each Host's Agent times TCP handshakes to the tenant's other Hosts every five
minutes, and to external Nodes every thirty (to a SOCKS5 Node with its
greeting, to an HTTP proxy the handshake alone), and counts UDP checks that
don't come back. Hosts answer these checks on one port, 19100 by default, TCP and
UDP, so let the tenant's Hosts reach each other there.

```sh
catboatctl latency list                         # every pair, last 24 hours
catboatctl latency list --from vps-a
catboatctl latency measure vps-a vps-b          # measure one pair now
catboatctl latency samples socks-jp-02          # every measurement to it, for a chart
```

A round trip here is a TCP handshake, not a ping, and a route's time through
an engine adds the protocols' own handshakes.

### Route health and alerts

The entry Host's Agent checks each published route about once a minute: each
segment on its own (a TLS, QUIC, TCP or SOCKS5 handshake from the Host before
it, or one `CONNECT` to an HTTP proxy, closed unused), and the whole route end to end, by sending a small request through it
to the control plane's echo endpoint and checking the address it leaves from.
A route is healthy, degraded, down or unknown; unknown means it could not be
judged (the entry Host is not reporting, or the echo endpoint is unreachable),
not that it is down.

```sh
catboatctl routes health west-us                # state, the segment that fails, every check
catboatctl routes list --health down,degraded
catboatctl alerts list --state open             # and when each went to the channels
```

Alerts go to alert channels, an email address or an HTTPS webhook. A down
route is sent at once and a degraded one after ten minutes, so short faults
stay quiet; recoveries are sent to the same channels. Webhook requests carry
an `X-Catboat-Signature` header, an HMAC-SHA256 over the timestamp and body
with the channel's signing key, and failed deliveries are retried for 24
hours.

```sh
catboatctl alert-channels add --name ops --webhook https://hooks.example.com/catboat   # prints the signing key once
catboatctl alert-channels add --name oncall --email oncall@example.com --events route.down,host.unreachable
catboatctl alert-channels test ops
catboatctl alert-channels deliveries ops
catboatctl alert-channels rotate-secret ops    # the old key also signs for 24 hours
catboatctl notification-settings set --smtp-host smtp.example.com --smtp-security starttls \
  --smtp-from "Catboat <alerts@example.com>" --smtp-username alerts --smtp-password-file smtp.txt \
  --console-url https://console.example.com   # platform_admin
```

Webhooks may only reach public addresses unless a platform admin allows a
private one. The mail server is reached over TLS or STARTTLS only.

### Host load and traffic caps

Ten rules watch each Host's own figures and open an alert when one stays too
high. A full disk, a nearly full connection table and an engine running out
of files are watched by default; CPU, load, memory, CPU steal, network,
pressure (time tasks wait for the CPU, memory or I/O) and the monthly traffic
cap are off until you turn them on. The average over the window has to reach
the threshold, so a short peak stays quiet, and the alert resolves after one
whole window under a lower line. The rules only alert: they never pause, move
or slow a route.

```sh
catboatctl host-alert-rules list                                  # thresholds, windows, what is on
catboatctl host-alert-rules set memory --enable --threshold 85 --window 10m
catboatctl host-alert-rules set network --threshold 800 --enable  # Mbit/s; it has no default
catboatctl host-alert-rules reset memory
catboatctl hosts alert-rules vps-a                                # what applies to one Host, and what it reads now
catboatctl hosts set-alert-rule vps-a cpu --threshold 98 --enable --reason "busy by design"
catboatctl hosts reset-alert-rule vps-a cpu
```

A Host whose provider includes a fixed amount of traffic a month can have it
registered:

```sh
catboatctl hosts set-traffic-cap vps-a 2TB --counting tx --reset-day 5 --used 412GB   # what the provider shows now
catboatctl hosts traffic-cap vps-a                                # used, percent, and when it runs out
catboatctl host-alert-rules set traffic_cap --enable --levels 80,95
```

Nothing stops at the cap. The provider's own count decides: Catboat counts all
the Host's traffic, SSH and updates included, but misses what passes between
the Agent's last report and a reboot while it is disconnected, so its figure
can only be low. Bridges and tunnels such as `docker0` and `wg0` don't count,
as their traffic crosses another interface too; `--interfaces` names the ones
that do.

To move every route through a Host or Node onto another, for example when a
VPS is blocked or retired:

```sh
catboatctl routes replace-node --node vps-b --with vps-d    # plans each route, asks, publishes one after another
catboatctl routes replace-node --node socks-c --with socks-e --route west-us
```

Each route gets a new revision with only that hop replaced; the first route
that fails stops the rest. Replacing a route's entry changes its address and
keys, so its devices must import their configuration again. A Host holds up to
40 routes that enter there, or 20 that each have a VLESS + REALITY entry of
their own, so nothing is planned when the new Host has no room for all of
them: move some with `--route`.

### Route history

Every publish that succeeds is a new revision, kept like a commit: who
applied it, when, its note, and what it changed. Publishes that failed are
listed between them, with no number of their own.

```sh
catboatctl routes history west-us               # newest first, with failed attempts
catboatctl routes revision west-us 41           # its route file and each Host's configuration, secrets hidden
catboatctl routes compare west-us 41 43         # Pro and Business
catboatctl routes revert west-us 41 --note "back to the Tokyo exit"
catboatctl tenant set --publish-note-required true   # tenant owner: every publish needs a note
```

Reverting makes a draft from the old revision, based on the live one, shows
the plan with what changes, and applies it as the next revision; history is
never rewritten. Display names, keys and credentials stay as they are now.
Community keeps the content of each route's last 5 revisions, and older
ones keep only their record; `license show` says what your License keeps,
and until when more is held after a downgrade or expiry.

### Usage and host stats

Usage is metered once, at each route's entry, per device. Relays and exits
add nothing to it, so totals add up across routes and hosts without counting
anything twice. The last 24 hours and 7 days come by hour, and 30 days and
the billing period by day:

```sh
catboatctl usage summary --top 5                # the tenant's last 24 hours, top routes and subscribers
catboatctl usage summary --route vps-a--vps-b--socks-jp-02 --window 7d
catboatctl usage summary --subscriber alice --window period
catboatctl hosts stats vps-a                    # CPU, memory, disk and interface speed now
```

A host's stats are measured on the host itself: its CPU, memory and disk from
each heartbeat, and every packet on its interfaces, SSH and updates included.
They are for capacity and are never billed. Recent hours can still grow after
an entry host was offline: its Agent reports what it carried when it
reconnects, into the hours it happened, and the summary says it is incomplete
until then.
