# Personal Little Snitch rules

A collection of Little Snitch rule groups for apps and services I use. Import a
`.lsrules` file in Little Snitch or subscribe to its raw URL for updates.

## Rule groups

- [`rex-derp.lsrules`](rex-derp.lsrules) allows outgoing DERP (TCP 443) and STUN
  (UDP 3478) for the signed Rex Server process only. It uses exact hostnames
  from
  [Superlogical's relay feed](https://relays.superlogical.com/v1/relays.json),
  including relays marked as closing while they still appear in the feed. It
  does not cover unlisted relays, direct peers, or fetching the feed itself.
- [`syncthing-relays.lsrules`](syncthing-relays.lsrules) allows Syncthing
  installed through Homebrew on Apple Silicon to fetch the public pool list over
  HTTPS and reach each public relay at its advertised TCP port. It uses the
  [full pool list](https://relays.syncthing.net/endpoint/full) because
  `/endpoint` returns a random sample. The process path matches across Homebrew
  upgrades. The group does not cover direct syncing, discovery, or private
  relays.

## Refresh generated rules

The refresh workflow runs daily. It updates each generated group independently
and keeps the previous file if its source fails to fetch or validate. If GitHub
pauses the schedule due to inactivity, re-enable it in the Actions tab.

Run `just refresh` to refresh all generated groups locally, or use
`just refresh-rex` or `just refresh-syncthing` for one group.

## Development

Install the pinned tools with `mise install`, then run `mise exec -- just check`
for lint, formatting checks, type checking, tests, and an offline workflow
audit. CI runs the same quality checks and uses its read-only GitHub token for
Zizmor's online audit.

## Dependency updates

Renovate labels minor and patch PRs `lcm/approve`. To let the LCM workflow
approve them on `acidghost/lsrules`, enable **Allow GitHub Actions to create and
approve pull requests** in the repository’s Actions settings.

## Credits

- [tailscale-lsrules](https://github.com/ideabucket/tailscale-lsrules) inspired
  the generated subscriptions. This repository does not consume its output.
- [Superlogical's Rex relay feed](https://relays.superlogical.com/v1/relays.json)
  supplies the Rex hostnames. [Tailcat](https://github.com/tailscale/tailcat)
  and the
  [public Tailscale DERP map](https://controlplane.tailscale.com/derpmap/default)
  provided context for DERP and STUN.
- [Syncthing's relay documentation](https://docs.syncthing.net/users/relaying.html)
  and
  [relay pool server](https://github.com/syncthing/syncthing/tree/main/cmd/infra/strelaypoolsrv)
  describe relay URLs and how the public pool serves them.
- [Little Snitch's rule file format](https://help.obdev.at/littlesnitch6/adv-lsrules-file-format)
  and
  [tmux-claude-monitor's rule generator](https://github.com/tedwardd/tmux-claude-monitor)
  are references for rule syntax and Homebrew process path patterns.
