# catboatctl

Command line client for the Catboat Admin API. Licensed under Apache-2.0;
contributions need a DCO sign-off (see `packet-boats/.github`).

`api/openapi/admin.yaml` is the Admin API contract. The client in
`internal/client` is generated from it (`go generate ./internal/client`).

## Use

```sh
catboatctl login --server https://cp.example.com:8443 --ca-sha256 <fingerprint> --login admin
catboatctl hosts token --name vps-a            # prints the one-line install command for the Host
catboatctl nodes import --name socks-c --endpoint 203.0.113.9:1080 --dialed-from vps-b --username u --password-file pw --wait
catboatctl routes apply -f west-us.json         # validate, plan, confirm, apply, follow
catboatctl subscribers create --name alice
catboatctl devices create --subscriber alice --name laptop
catboatctl assignments add --subscriber alice --device laptop --route west-us
catboatctl config export --subscriber alice --device laptop --format singbox
```

`catboatctl help` lists every command. Add `-o json` to any command for JSON
output. The login is saved in `~/.config/catboat/config.json` (or
`$CATBOAT_CONFIG`); the control plane CA is pinned by fingerprint, with no
trust on first use.

`catboatctl login --web` signs in without typing a password or one-time code
here. It prints a page of Catboat Console and an eight-letter code. Open the
page in a browser where you are signed in to the console, check that it shows
the same code, and approve it. catboatctl then gets a token for whoever
approved. Only approve a code you started yourself.
