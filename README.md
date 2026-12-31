# Personal Little Snitch rules

A collection of Little Snitch rule groups for apps and services I use. Import a
`.lsrules` file in Little Snitch or subscribe to its raw URL for updates.

## Rule groups

- [`rex-derp.lsrules`](rex-derp.lsrules) allows outgoing DERP (TCP 443) and STUN
  (UDP 3478) for the signed Rex Server process only. It uses exact hostnames
  from
  [Superlogical's relay feed](https://relays.superlogical.com/v1/relays.json),
  including relays marked as closing while they still appear in the feed. It
  also uses exact IPs from
  [Tailscale's DERP map](https://controlplane.tailscale.com/derpmap/default),
  because Rex's built-in Tailscale connection dials them without a DNS lookup.
  It does not cover unlisted relays, direct peers, Tailscale's control servers,
  or fetching the feeds.
- [`syncthing-relays.lsrules`](syncthing-relays.lsrules) allows Syncthing
  installed through Homebrew on Apple Silicon to fetch the public pool list over
  HTTPS and reach each public relay at its advertised TCP port. It uses the
  [full pool list](https://relays.syncthing.net/endpoint/full) because
  `/endpoint` returns a random sample. The process path matches across Homebrew
  upgrades. The group does not cover direct syncing, discovery, or private
  relays.

## Refresh generated rules

The daily workflow opens or updates a PR from `rules-refresh`. A dedicated
GitHub App publishes the PR so CI starts. A separate Actions job approves only
the inspected revision, and GitHub squash-merges it after required checks pass.
If any feed fails, the workflow fails without publishing.

Install a GitHub App on this repository with **Contents: read and write** and
**Pull requests: read and write**, but no ruleset bypass. In the `refresh`
environment, set `RULES_REFRESH_APP_CLIENT_ID` to the client ID and store the
PEM key in `RULES_REFRESH_APP_PRIVATE_KEY`. Allow `main` in the environment's
deployment branch policy: the workflow runs from `main`, not `rules-refresh`.
Enable repository auto-merge and **Allow GitHub Actions to create and approve
pull requests**. Reserve `rules-refresh` for the workflow.

Run `just refresh` locally to refresh both groups, or use `just refresh-rex` or
`just refresh-syncthing` for one group. If GitHub pauses the schedule due to
inactivity, re-enable it in the Actions tab.

## Development

Install the pinned tools with `mise install`, then run `mise exec -- just check`
for lint, formatting checks, type checking, tests, and an offline workflow
audit. CI runs the same quality checks and uses its read-only GitHub token for
Zizmor's online audit.

## Dependency updates

Renovate labels minor and patch PRs `lcm/approve`. The LCM workflow uses the
same repository Actions approval setting to approve them on `acidghost/lsrules`.

## Credits

- [tailscale-lsrules](https://github.com/ideabucket/tailscale-lsrules) inspired
  the generated subscriptions. This repository does not consume its output.
- [Superlogical's Rex relay feed](https://relays.superlogical.com/v1/relays.json)
  supplies the Rex hostnames. [Tailcat](https://github.com/tailscale/tailcat)
  and the
  [public Tailscale DERP map](https://controlplane.tailscale.com/derpmap/default)
  provided context for DERP and STUN. The DERP map also supplies the IPs for
  Rex's built-in Tailscale connection.
- [Syncthing's relay documentation](https://docs.syncthing.net/users/relaying.html)
  and
  [relay pool server](https://github.com/syncthing/syncthing/tree/main/cmd/infra/strelaypoolsrv)
  describe relay URLs and how the public pool serves them.
- [Little Snitch's rule file format](https://help.obdev.at/littlesnitch6/adv-lsrules-file-format)
  and
  [tmux-claude-monitor's rule generator](https://github.com/tedwardd/tmux-claude-monitor)
  are references for rule syntax and Homebrew process path patterns.
