# cvefeed-client

Open-source CLI and GitHub Action for [CVEfeed](https://cve.zerocrew.in). It reads
your lockfile, asks the CVEfeed service which packages are vulnerable at their
exact installed version, and lists first the ones that have **public exploit
code**. This repo holds only the client. The data and matching run on the service.

## CLI

```bash
npx cvefeed-client check            # every lockfile in the current directory
npx cvefeed-client check package-lock.json --fail-on any
```

Reads `package-lock.json`, `yarn.lock`, `package.json`, `requirements.txt`,
`poetry.lock`, `Pipfile.lock`, `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`.
Lockfiles give exact answers; `package.json` is approximate.

| Option | |
|---|---|
| `--fail-on exploit\|any\|none` | exit 1 on known exploit code (default), any vulnerability, or never |
| `--only-exploitable` / `--include-clean` | filter the report |
| `--json` | raw service answer |
| `--api <url>` | service address (or `CVEFEED_API`) |

Exit codes: `0` ok, `1` findings at the `--fail-on` level, `2` could not check
(including when the advisory source was unreachable, which is never reported as clean).
Set `CVEFEED_API_KEY` for a per-account rate budget.

## GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: d0gra/cvefeed-client@v0
  with:
    fail-on: exploit
    api-key: ${{ secrets.CVEFEED_API_KEY }}   # optional
```

## MCP (for agents)

```bash
claude mcp add --transport http cvefeed https://imphhoxdrcgmjnamstbi.supabase.co/functions/v1/mcp
```

Tools: `check_dependencies`, `search_cves`, `get_cve`, `get_exploits`,
`list_exploited`, `feed_status`.

## Notes

An empty result means no advisory is known for that exact version, not that the
package is safe. Exploit maturity says whether exploit code exists, not whether you
are reachable. Your lockfile is sent to the service to be checked.

MIT licensed. The CVEfeed service and its data are separate and not covered by this licence.
