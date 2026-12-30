# Changelog

What changed in `catboatctl`, newest first. Pre-releases before 1.0.0 (`-alpha.N`, `-beta.N`, `-rc.N`) were for Packet Boats' own testing and were not published. From 1.1 on, test versions such as 1.1.0-alpha.1 are published as pre-releases.

## 1.1.0-beta.3

The third test version of 1.1, published as a pre-release, for `catboat-server` 1.1.0-beta.3, which ships it. It replaces 1.1.0-beta.1 and 1.1.0-beta.2, which were tagged but never published.

### Added

- **Configuration templates: your own Clash (mihomo) configuration, with each device's routes in it.** `catboatctl client-rules import FILE` reads a Clash configuration and saves it as a preset whose devices get a mihomo configuration made from it, with their own routes only. The import leaves out the proxies, the proxy providers and the settings a device keeps to itself, such as the controller and its secret, and says which. A proxy with a route's name becomes that route; `--map "NAME=ROUTE"` gives the others a route, a group, `direct`, `reject` or nothing, and `--every-route` lets the groups that named them take every route of the device. `--print` writes the template as YAML instead of saving it. Settings that can weaken a device, such as an open controller or DNS outside the tunnel, are refused until `--accept-warnings` names them; `client-rules apply` has the flag too.
- `catboatctl client-rules render PRESET|-f FILE [--subscriber S --device D]` prints the mihomo configuration a preset gives a device, or one with every active route, with placeholders for passwords and keys. `mihomo -t` can check it.
- `catboatctl client-rules show PRESET --as-template` writes a preset as a template, to add what only mihomo has: conditions on programs, ports, networks, GeoIP, GeoSite and source addresses, `fallback` and `load-balance` groups, groups with every route a filter names, up to 1,000 rules and 100 groups nested 6 deep, and mihomo's other settings. `client-rules list` shows each preset's kind. A device with a sing-box app can use a template only while nothing in it needs mihomo.
- `catboatctl rule-sets add --behavior classical` registers a list of mihomo's own conditions (`yaml` or `text`), for templates. Catboat makes the sing-box file itself when sing-box has an equal for every line; `rule-sets show` lists the lines that have none.
- The Admin API contract adds `POST /v1/client-rule-presets:import` and `POST /v1/client-rule-presets:render`, the template fields of `ClientRulePresetSpec`, `ClientRule`, `ClientRuleMatch` and `ClientRuleGroup`, `accept_warnings` and `new_rule_sets` when a preset is saved, `to_template` in `POST /v1/client-rules:convert`, and `classical` rule sets. These need `catboat-server` 1.1.0-beta.3.
- **`migrate apply` lets you choose how many source addresses each imported login may use at once.** `max_ips` on a device in the migration file, which `migrate plan` now writes, or `--max-ips DEVICE=N`, or `--max-ips N` for every device; 0 is no limit. On a terminal it shows the limits and asks before it makes anything, unless `--max-ips` or `--yes` is given. A limit other than 2 becomes the subscriber's quota, which the console shows, or the device's own where the subscriber has other devices or a quota already. Devices an earlier run imported keep their limit.

### Fixed

- `catboatctl nodes add-host --wait` came back at once when another Host already reached the proxy, and a route published right after it could fail with `capability_missing`. It now waits for the added Host's own check and `nodes probe --host HOST --wait` waits for that Host only.
- `migrate apply` said that a login shared by several people or devices may use 2 source addresses "in a new quota". The limit of 2 holds from a device's first connection to Catboat, also without a quota, so the connections from a third address were closed with nothing to see in the app. `migrate plan`, `migrate apply` and the help of `quotas set` now say so. For logins that an earlier version imported, set the limit with `catboatctl quotas set --subscriber S --max-ips N` (0: no limit).

## 1.1.0-alpha.2

The second test version of 1.1, published as a pre-release, for `catboat-server` 1.1.0-alpha.2, which ships it.

### Added

- Alerts for a Host under load. `catboatctl host-alert-rules list|set|reset` shows and changes the rules for every Host: CPU, load, memory, CPU steal, network, pressure (time tasks wait for the CPU, memory or I/O), disk, tracked connections, the engine's open files, and the monthly traffic cap. `catboatctl hosts alert-rules HOST` shows what applies to one Host, where each setting comes from and what it reads now; `hosts set-alert-rule HOST RULE --reason TEXT` gives the Host its own setting and `hosts reset-alert-rule HOST RULE` removes it. Disk, tracked connections and open files are on by default. The rules only alert: no route is paused, moved or slowed. The alerts are `host.cpu_high`, `host.load_high`, `host.memory_high`, `host.cpu_steal_high`, `host.network_high`, `host.pressure_high`, `host.disk_high`, `host.conntrack_high`, `host.engine_fds_high` and `host.traffic_cap`.
- `catboatctl hosts set-traffic-cap HOST SIZE` registers the traffic a Host's provider includes a month, with how it counts (`--counting sum|tx|rx|max`), the day it starts again (`--reset-day`), the interfaces that count (`--interfaces`; by default all but bridges and tunnels, whose traffic crosses another one too) and what it shows as used already (`--used`). `hosts traffic-cap HOST` shows how much is used and when it runs out at this period's average, `hosts list` shows the share, and `hosts remove-traffic-cap HOST` forgets it. Nothing stops at the cap, and the provider's own count decides.
- `catboatctl hosts stats` shows pressure, tracked connections and the engine's open files, from Agents that report them.
- The Admin API contract adds `GET /v1/tenant/host-alert-rules`, `PATCH /v1/tenant/host-alert-rules/{rule}`, `GET /v1/hosts/{id}/alert-rules`, `PUT` and `DELETE /v1/hosts/{id}/alert-rules/{rule}`, `GET`, `PUT` and `DELETE /v1/hosts/{id}/traffic-cap`, `Host.traffic_cap`, and the new readings in `HostSystem`. These need `catboat-server` 1.1.0-alpha.2, and pressure, tracked connections and open files its Agent too.
- Routes can be listed by the protocols they use, such as `catboatctl routes list --tag proto:hysteria2`: from 1.1.0-alpha.2 on, `catboat-server` tags each published route with `proto:` and the protocol devices connect with (`ss2022`, `vless-reality`, `hysteria2`, `trojan`), and `link:` and each protocol after the entry, between Hosts and to an external Node (`socks5`, `http`). `routes get` names their rules, `route.entry_protocol` and `route.link_protocol`. The Admin API contract describes both prefixes, which manual tags may no longer use, and says that a manual tag from before can still be removed.
- **Encrypted backups of the control plane, on a schedule.** `backup keygen --out FILE` makes an age key pair on your own computer: it writes the private key to FILE (mode 0600, never over a file that exists) and prints the public key. `backup recipients add|list|remove` tell the control plane which public keys to encrypt backups for; a private key is refused before anything is sent. `backup targets add|set|list|test|remove` manage the S3-compatible storage backups go to, `backup run [--wait]` makes one now, and `backup list` shows how they went and which key opens each. The storage's secret access key comes from `--secret-file`, `$CATBOAT_BACKUP_SECRET_ACCESS_KEY` or a prompt. **Without the private key file nobody can open the backups, so keep copies away from the server.** Platform admins only. The Admin API contract adds `/v1/backup-recipients`, `/v1/backup-targets`, `/v1/backup-targets:test`, `/v1/backups` and `/v1/backups:run`. Needs `catboat-server` 1.1.0-alpha.2. Built with `filippo.io/age` (BSD-3-Clause), now in the notices.
- Changes that need a fresh one-time code ask for it: 403 `mfa_code_required` makes `catboatctl` ask for one, or take it from `$CATBOAT_TOTP`, and send the change again. `--totp` sends it at once. Adding a backup key or target, changing where backups go and keeping them for a shorter time need one.

### Changed

- **Making a platform admin asks for a fresh one-time code**: `members add --role platform_admin`, `members set-role MEMBER platform_admin` and `members setup-link` for a platform admin. `catboatctl` asks for the code when the control plane wants one, or takes it from `--totp` or `$CATBOAT_TOTP`. Other roles need none. From `catboat-server` 1.1.0-alpha.2 on, an older `catboatctl` gets 403 `mfa_code_required` for these three, with a message to update it; a script passes `--totp`. In the contract, `MemberCreate` and `MemberUpdate` have `totp_code`, and `POST /v1/members/{id}:setup-link` takes an optional body with it.
- `catboatctl hosts remove` names the Agent by its full path in the command it suggests, `/usr/local/bin/catboat-agent uninstall`: a root shell from `sudo -i` on Rocky Linux and AlmaLinux has no `/usr/local/bin` in its PATH, so the short name wasn't found there.
- `migrate plan` and `migrate apply` say when the old server answered DNS queries itself (a `hijack-dns` rule, or an outbound of type `dns`) and a route no longer carries UDP: DNS over UDP (port 53) then stops when its clients move over, and they need DNS over HTTPS, TLS or TCP. `migrate plan` only said that the rule "also matches by protocol". The migration file has the new field `dns_answered` on such routes.
- `migrate plan` says that `migrate apply` asks before it applies each route's plan, and that `--yes` doesn't.

### Fixed

- Without `--yes` and with nobody to answer, as over `ssh` without a terminal, `migrate apply` made the Nodes and the listeners, then stopped at the first route with "not applied". It now stops before it makes anything and names `--yes`, and so does the error of every other command that asks "apply this plan?".
- With standard input from `/dev/null`, questions are no longer asked as if on a terminal.
- A size with a decimal fraction keeps its last byte: `2.3TB` was sent as 2,299,999,999,999 bytes. That is so for quotas and traffic caps, and a size too large to send is refused.

## 1.1.0-alpha.1

The first test version of 1.1, published as a pre-release, for `catboat-server` 1.1.0-alpha.1, which ships it.

### Added

- `catboatctl members setup-link MEMBER` makes a new one-time setup link for a member, with which they choose a new password and add a new authenticator app, such as after losing either one. It replaces the member's earlier link; their current password and app keep working until the new link is used. Platform admins only. The Admin API contract adds `POST /v1/members/{id}:setup-link`, and the two calls the console's setup page makes, `POST /v1/account-setup:begin` and `POST /v1/account-setup:complete`, which need no sign-in: the link is the credential.
- `catboatctl public-access show|setup|check` puts the console and the subscription links on the internet through Cloudflare Tunnel, and checks that they work. `setup --console NAME --links NAME [--portal NAME] [--access-email EMAIL]...` takes a Cloudflare API token from `--cloudflare-token-file FILE` or `$CLOUDFLARE_API_TOKEN`, sends it once and never prints it, then prints each step, the connector command (once: it holds the tunnel's token) and the checks; it exits 1 when a step fails. `--mode cloudflare_manual` prints every value to enter in Cloudflare's dashboard and a `config.yml`; `--mode ssh_tunnel`, `other` (with `--trusted-proxy` and `--client-ip-header`) and `none` say how else the console is reached. `check` runs the checks again and exits 1 when one fails. The contract adds `GET` and `PUT /v1/public-access` and `POST /v1/public-access:check`; each check and setup step carries a stable message `code` with its `params` beside the English text, which `catboatctl` prints, so that other clients can show it in their own language.
- `catboatctl portal-domains cert-installation HOSTNAME` gives a portal domain a certificate from the control plane's installation CA, for a tunnel's connector on the control plane, such as Cloudflare Tunnel's, which checks it against the CA. Browsers don't trust it; the control plane renews it. The server accepts it only while the portal listener is on a loopback address. In the contract, `PortalCertificate.source` and `PortalCertificateUpdate.source` take `installation`.
- The Admin API contract describes the console's Get started list, `GET /v1/get-started` (each step's state, detail and link), and `PUT /v1/me/preferences`, an operator's own console preferences such as `get_started_hidden`. catboatctl has no command for them.
- `catboatctl nodes update NODE` changes an external proxy's address, username or password in place, for every route through it, from `--endpoint`, `--username` with `--password-file`, `--no-auth`, or `--proxy-file` with a provider's line such as `socks5://USER:PASSWORD@HOST:PORT` or `HOST:PORT:USER:PASSWORD`. Each dialing Host probes the change first, then gets one deployment for all of its routes. `--save-only` stops after the probes, `nodes apply NODE` publishes what was saved, and `nodes restore NODE` goes back to the previous settings, kept for 7 days. `nodes discard NODE` drops a saved change that no Host uses yet. Routes whose whole path couldn't be checked, because their entry Host is offline, are listed as not checked, and other routes of these Hosts that were down before the change and still are, as such. `routes history` says "proxy settings" for such a change, and `routes compare` lists it under `/node`, with the sign-in as `(secret)`. The contract adds `PATCH /v1/nodes/{id}/settings`, `POST /v1/nodes/{id}/settings:plan`, `:restore` and `:discard`, `NodeReplacement` kind `node_update` with `batches`, one per Host, each with its `still_down` routes, and `DeploymentPlan` kind `node_exit`. These need a `catboat-server` that supports them.
- Shared entry listeners: `listeners list|create|get|update|apply|delete`. Several routes can use one port, and the device's credential picks the route. A listener can be made disabled, so its routes and devices are ready before the Host listens.
- `devices import-credential` and `devices revert-credential` let a device keep the credential it used before Catboat on a route of a shared listener, or move it to a derived one.
- `migrate plan --from-singbox` reads sing-box server configurations and writes a migration file of listeners, Nodes, routes, subscribers and devices with their current credentials. `migrate apply` creates them through the Admin API. It has the Hosts check the VLESS + REALITY listeners' sites before it makes anything, and stops if one isn't fit; `--confirm-shared-address` keeps a site whose only fault is that its addresses also serve other sites. It keeps IPv6 and UDP where the Host and the proxies have them, and lists what clients will notice where they don't.
- `routes history` and `routes compare` show a shared listener's changes: a listener deployment that changes what its routes serve makes a revision of each.
- `--take-over-unit` on `routes apply` and `listeners apply` names the systemd service that holds the plan's ports. The Agent stops it, and starts it again if the Host fails verification within 60 seconds. Plans list port conflicts with the process and its unit.
- The Admin API contract adds `EntryListener`, `ImportedCredential`, `PortConflict` and `TakeOver`, `DeploymentPlan` kind `listener`, `ImpactSummary.port_conflicts`, `ApplyRequest.take_over` and `Credential.imported_routes`. These need a `catboat-server` and Agent that support them. `RouteChange.area` can be `listener`, `Alert.subject_type` can be `entry_listener`, and assignments answer 422 `single_key_limit`.
- Commands that publish or remove something, such as `routes apply`, `routes revert`, `routes remove`, `listeners apply`, `routes replace-node` and `operations watch`, name the other routes on the same entry Hosts that were already down and still are, with the reason. From its next release, `catboat-server` no longer undoes a change because of them. The contract adds `still_down` to `Operation` and `NodeReplacement`.
- The Admin API contract describes the error `local_ports_used`, for a Host that has no room for another route, a VLESS + REALITY link or listener, or the routes of a replacement, and `LocalPorts`, the figures it comes with in `local_ports`. `GET /v1/hosts/{id}` has them too. `catboat-server` sends both from its next release.
- `migrate apply` stops before it makes anything when the file puts more on a Host than it has room for: each route takes one of the Host's 40 places, and each VLESS + REALITY listener one more. It needs a control plane that says how many places a Host has.
- UDP through SOCKS5 Nodes: `nodes show` prints whether a proxy carries UDP (`udp_relay`) and the address UDP leaves it from, once a Host with a new enough Agent has probed it, and `migrate apply` keeps UDP on the routes through it when the Host runs Chantey 1.14.10-chantey.3 or later, and otherwise says to upgrade the Host first. The Admin API contract describes the property's value and the route problem `udp_egress_differs`. Needs the next `catboat-server` and Agent.
- `license show` says when the License in force is renewed with a new file rather than online, and the Admin API contract adds `LicenseRenewal.by_file` for it: such a License is never renewed online on its own, though a check for updates (`license refresh`) still asks.

### Changed

- `-o`/`--output` takes `text` or `json` only. Any other value was ignored and the text form printed; it is now an error, which names `--out` for commands that write a file.
- `catboatctl members add` and `catboatctl tenants create` print the new account's one-time setup link and when it runs out (24 hours), instead of a generated password and TOTP secret: the member opens the link, chooses a password and adds an authenticator app on the console's setup page, and is signed in. When the link opens the console on the control plane's loopback address, catboatctl says that an SSH tunnel is needed. From a server older than setup links, they still print the password and TOTP secret. In the contract, `Member.setup_link` is new, and `password`, `totp_secret` and `totp_uri` are no longer set for a new member.
- `catboatctl login` takes the one-time code as you type or paste it, from `--totp`, `$CATBOAT_TOTP` or the prompt: spaces of any kind, hyphens and full-width digits are fine, such as `123 456`. Anything that isn't six digits then is refused before the password is sent, with "This is your authenticator's setup key, not a code. Add it to your authenticator app, then type the 6-digit code the app shows." for a pasted setup key or `otpauth://` URI, and "Type the 6-digit code from your authenticator app." otherwise; at a terminal the prompt asks again, up to three times. In the Admin API contract, `LoginRequest.totp_code` loses its six-digit pattern and says how the control plane reads it: from its next release, a code that isn't six digits gets 422 with the field error `code_format` or `code_is_setup_key`, before the password is checked.
- The Admin API contract (`api/openapi/admin.yaml`) names Ubuntu 26.04 among the systems tested for every release, in `HostSupport.level`, as `catboat-server` does from its next release. Only the description changed; the client code is regenerated from it.
- The Admin API contract describes the alert `reality.target_shared`, which `catboat-server` raises from its next release when the addresses of a published entry's site also serve other sites, and says that `GET /v1/hosts/{id}/reality-targets` leaves out a site that passed with an older list of names until it is checked again. Only descriptions changed.
- `quotas set --expires-at` says what it does on a device and after an expiry: with `--device` it ends that device, and a later end, or `none`, makes an expired subscriber or device active again. The Admin API contract says the same in `QuotaWrite.expires_at`, and what `:resume` answers for an expired subscriber. Earlier versions of `catboat-server` didn't enforce an end on a device's quota, and left an expired subscriber expired.
- URLs that last until the service ends move with it: from its next release, `catboat-server` gives them the service's new end when `quotas set --expires-at` changes it, so they need no `device-group renew` of their own. The Admin API contract says so in `QuotaWrite.expires_at` and `SubURLExpiry`, and `devices url` says to renew the service for such URLs.
- `license activate` says its one-time code comes from Packet Boats, and so does the Admin API contract. The contract also says that a server built without License keys answers `POST /v1/license:activate` and `:refresh` with `409` and `no_license_keys`, and sends nothing to the License Service.

## 1.0.2

It has the same code as 1.0.1: nothing has changed since. Catboat 1.0.2's server package includes it.

## 1.0.1

It has the same code as 1.0.0: nothing has changed since. Catboat 1.0.1's server package includes it.

## 1.0.0

The first public release of `catboatctl`. It has the same code as 1.0.0-rc.1: nothing has changed since. Catboat 1.0.0's server package includes it.

`catboatctl` is the command line client for the Catboat Admin API, for Linux and macOS on amd64 and arm64; on macOS it needs macOS 13 Ventura or later. It signs in to the control plane, prints the one-line install command for a Host, imports external SOCKS5 and HTTP proxy Nodes, applies routes (validate, plan, confirm, apply, follow), manages subscribers, devices and the routes assigned to them, and exports a device's configuration and subscription URL. `api/openapi/admin.yaml` is the Admin API contract that `catboat-server` and `catboatctl` are generated from.

## 1.0.0-rc.1

### Fixed

- When an Agent is too old to clean up after `hosts remove`, catboatctl names the documentation page by its title, "Remove a host, node or route". Before, it called it "Remove a Host".

## 1.0.0-beta.1

### Added

- External HTTP proxy nodes: `catboatctl nodes import --name N --type http --endpoint HOST:PORT --dialed-from HOST [--username U --password-file F]` imports an HTTP proxy that takes CONNECT, without TLS, with the username and password as its Basic authentication, never printed. `--type socks`, a SOCKS5 proxy, stays the default. `nodes list --type external.http` lists them, and `routes health` shows a check that a Host's Agent is too old to run as "not checked", with the reason.

### Changed

- `dns-credentials add`'s help and `dns-credentials list` mark Alibaba Cloud DNS (`alidns`) and Tencent Cloud DNSPod (`tencentcloud`) as Preview.
- Trojan + TLS entries are marked Preview in `devices paths`.
- The Admin API's plan step `skip` is also set in a node replacement's plans, for the replaced Host when its Agent isn't connected.
- The Admin API's Problem `operation_id` says it's absent for a link-sources rollout too, as for a restore resync.
- `routes health` says a slow route's round trip was far above its median twice running, as the control plane now requires.

### Fixed

- When Cloudflare Access refuses a request with 403 instead of sending it to its sign-in page, as it does for an application with only a Service Auth policy, catboatctl says Access refused it and how to log in again. Before, it printed Access's whole web page. Any other web page in place of the Admin API's answer is named as such, not printed.

## 1.0.0-alpha.1

The first pre-release, for internal testing only.
