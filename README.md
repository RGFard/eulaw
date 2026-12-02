# eulaw

**Know within hours when the EU says a flaw in your product is being actively exploited.**

![eulaw demo: Dependency-Track finds 74 vulnerabilities, eulaw flags the 3 the EU says are actively exploited](docs/eulaw-demo.gif)

eulaw is a free, open-source add-on for [OWASP Dependency-Track](https://github.com/DependencyTrack/dependency-track).
It reads the list of actively exploited vulnerabilities from ENISA's
[EU Vulnerability Database (EUVD)](https://euvd.enisa.europa.eu/), matches it against the findings
Dependency-Track already has, and flags the ones that matter for the
[EU Cyber Resilience Act](https://eur-lex.europa.eu/eli/reg/2024/2847/oj) (CRA).

Since 11 September 2026, makers of products with digital elements sold in the EU must send an early
warning within 24 hours of becoming aware of an actively exploited vulnerability in their product
(CRA Article 14). Dependency-Track finds the vulnerabilities, but it does not read the EU's own
exploited list ([dependency-track#4863](https://github.com/DependencyTrack/dependency-track/issues/4863)).
eulaw fills that gap.

## What it does

1. Downloads every record ENISA flags as actively exploited (public API, no account needed).
2. Matches them to your Dependency-Track findings by CVE or GitHub advisory ID.
3. For each match, adds a comment to the finding with the EU ID, when exploitation started, and the
   24-hour deadline, and moves the analysis to *In Triage* if your team has not set one yet.
   It never overwrites your team's own analysis decision.
4. Prints a list of EU-exploited findings, soonest deadline first.

It talks to Dependency-Track only through its REST API. Nothing in Dependency-Track is modified
except analysis comments and states.

## Try the demo (one command)

Needs Docker with at least 6 GB of memory.

```bash
git clone https://github.com/RGFard/eulaw.git
cd eulaw/demo
docker compose up -d
docker compose logs -f demo-setup eulaw   # watch it get ready (Ctrl+C to stop watching)
```

This starts Dependency-Track, loads a sample app with old Log4j and Spring libraries, and runs eulaw.
The first start takes about 5 to 10 minutes. Then open http://localhost:8080, log in as
`admin` / `eulaw-demo-2026!`, open the project **demo-shop-app** and its **Audit Vulnerabilities**
tab: three findings are flagged as EU-exploited, with the 24-hour deadline in their comments.
Remove everything with `docker compose down -v`.

## Quick start

You need a running Dependency-Track (v4) and an API key whose team has `VIEW_PORTFOLIO`,
`VIEW_VULNERABILITY` and `VULNERABILITY_ANALYSIS`.

```bash
pip install git+https://github.com/RGFard/eulaw
export EULAW_DT_URL=http://localhost:8081      # Dependency-Track API server
export EULAW_DT_API_KEY=odt_...
eulaw sync --dry-run    # see what would be flagged
eulaw sync              # flag it
```

Example output:

```
Fetched 1841 EU-exploited records from ENISA.
3 EU-exploited finding(s), soonest deadline first:
- demo-shop-app 1.0.0: log4j-core 2.14.1 EUVD-2021-34769 [CVE-2021-45046] 24.0h left, due 2026-12-03 04:41 UTC (2026-12-02 20:41 PST) (new)
- demo-shop-app 1.0.0: log4j-core 2.14.1 EUVD-2021-34768 [CVE-2021-44228] 24.0h left, due 2026-12-03 04:41 UTC (2026-12-02 20:41 PST) (new)
- demo-shop-app 1.0.0: spring-beans 5.3.17 EUVD-2022-1283 [CVE-2022-22965] 24.0h left, due 2026-12-03 04:41 UTC (2026-12-02 20:41 PST) (new)
```

### With Docker

`deploy/docker-compose.yml` runs Dependency-Track and eulaw together; eulaw re-syncs every 6 hours.
See the comments at the top of that file.

## Options

| Option | Environment variable | Default |
| --- | --- | --- |
| `--dt-url` | `EULAW_DT_URL` | `http://localhost:8081` |
| `--dt-api-key` | `EULAW_DT_API_KEY` | (required) |
| `--data-dir` (saved EU list and clock state) | `EULAW_DATA_DIR` | `./eulaw-data` |
| `--timezone` (show deadlines in this zone too, e.g. `Europe/Berlin`) | `EULAW_TIMEZONE` | this machine's zone |
| `--every N` (keep running, sync every N hours) | `EULAW_EVERY_HOURS` | `0` (run once) |
| `--report FILE` (write flags as JSON) | | |
| `--dry-run` (change nothing) | | |

If ENISA cannot be reached, eulaw uses the last saved copy of the list.

## If something is wrong

Before changing anything, eulaw checks that it can reach Dependency-Track, that the API key works,
and that the key's team has the three permissions. If not, it prints one line saying what to fix
and exits with code 2. For example:

```
eulaw: http://localhost:8080 does not look like the Dependency-Track API server. If this is the web page address, use the API server address instead (port 8081 in the default Docker setup).
eulaw: Dependency-Track rejected the API key. Copy it again from Administration > Access Management > Teams and set --dt-api-key (or EULAW_DT_API_KEY).
eulaw: The API key's team "Automation" is missing: VULNERABILITY_ANALYSIS. Add the missing permission(s) in Dependency-Track under Administration > Access Management > Teams > Automation > Permissions.
```

With `--every`, eulaw reports the problem and tries again at the next round.

## Important limits

- **Not legal advice.** eulaw shows facts and deadlines. Whether you must report depends on whether
  the product is on the EU market and other conditions; a person decides.
- The clock starts when eulaw first sees the match. Under the CRA the 24 hours run from when you
  *become aware*, which may be earlier.
- EUVD data quality is still maturing; some records are missing or late.

## Development

```bash
pip install -e '.[test]'
pytest            # unit tests
pytest -m live    # also calls the real ENISA API
```

## License

Apache 2.0. EU vulnerability data comes from ENISA's EUVD.
