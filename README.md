# Shield Check

Compare DNS filtering on familiar sites, a separate URLhaus sample when available and public hostnames you enter. Published at **https://coolcode.ca/shieldcheck/**.

Every six hours a GitHub Actions job takes a fixed list of familiar sites plus an optional sample from URLhaus and resolves each one through every filtering service and through the same operator's unfiltered service. With a resolving baseline, NXDOMAIN, an empty successful answer, explicit filtering errors, null addresses and suspected block pages count as block signals. DNS failures such as SERVFAIL or REFUSED alone are inconclusive.

| Operator | Unfiltered (baseline) | Filtered |
|---|---|---|
| CIRA Canadian Shield | Private | Protected (malware and phishing), Family |
| Cloudflare | 1.1.1.1 | 1.1.1.2 Malware, 1.1.1.3 Family |
| Quad9 | 9.9.9.10 | 9.9.9.9 Threat blocking |

The control list helps identify unexpected filtering. [URLhaus](https://urlhaus.abuse.ch/) supplies a separate sample of names from recent malware URLs.

OpenPhish is suspended pending permission. Do not ingest or republish it or restore the previous mixed archive. The new cache starts empty, including the first-signal history. The build checks even unlinked capture files.

**URLhaus needs a free abuse.ch key.** Create an account at https://auth.abuse.ch/, generate an Auth-Key, and save it in this repository under **Settings → Secrets and variables → Actions → New repository secret** as `ABUSECH_AUTH_KEY`. If URLhaus is unavailable or too few names resolve, only the familiar sites are shown. They do not measure malware detection.

## Reading the results

The date selector follows the last successfully displayed measurement if another date fails to load. A later selection takes priority over an earlier pending request. Unknown browser comparisons include a separate opt-in relay button and the number of unavailable comparisons.

<!-- coolcode:guide -->
Compare two filters on familiar sites or, when available, a separate URLhaus sample. The comparison counts only domains with usable replies from both filters. Select a bar to see which names both flagged, only one flagged or neither flagged. Share the dated comparison while it remains in the archive. For a familiar example, open the saved www.google.com replies and look for a SafeSearch alias. Try the browser check. If a browser comparison is inconclusive, compare it with the selected saved sample and its timestamp right on the page. The optional CoolCode relay sends the hostname for a separate check from Cloudflare’s network. A successful lookup cannot establish that a site is safe.
<!-- /coolcode:guide -->

The opening comparison uses URLhaus names, or familiar sites when the sample is unavailable, with a usable verdict from every security profile. Select an agreement count to inspect its rows. A failed or missing comparison excludes the name first. Among the remaining names, a missing baseline IPv4 address excludes it separately. The two samples are never pooled.

[Compare two filters](https://coolcode.ca/shieldcheck/#compare) to see overlap and differences on exactly the same names. The sample selector keeps the two groups separate. These samples cannot establish an overall provider ranking. The dated link shares the capture and public filter choices. It leaves private input and domain searches out. If a capture expires, the page identifies the replacement.

Individual scores use each filter’s own usable comparisons. “Only here” requires usable comparisons without signals on every other security profile. The explorer reclassifies earlier saved DNS replies under the current rules. Archived files and the separate first-signal history retain their original classifications. A missing signal in that history can reflect failed queries, missed checks or a name leaving the sample. The history always uses the latest build. Check control-list flags with the provider before calling them false positives.

- **Sinkholes:** CIRA answers blocked HTTP names with the address of its block page instead of refusing them. Any address that a filtered service returns instead of the baseline answer for several different domains in one capture (`sinkhole_min_domains`, default 3) is treated as a block page. `0.0.0.0`, `::` and private addresses always count as blocks.
- **Shared platforms** such as Google Docs, GitHub Pages or Cloudflare Pages are skipped, because no DNS filter can block one user's page without blocking everyone's (`skip_suffixes`).
- Each capture is one DNS lookup per domain per service over HTTP/2 (CIRA and Quad9 refuse HTTP/1.1), made from GitHub's servers. It's a snapshot rather than a benchmark. Providers may answer differently in other regions or as their lists change.
- Feed domains are shown as plain text, never as links.

## Checking a name

Open [Check your own list](https://coolcode.ca/shieldcheck/#live-title). Use one public hostname or URL per line. Bare names may also share a comma-separated line. The app strips credentials, ports, paths, queries and fragments. It never visits the submitted site. Do not submit private names.

- **Saved results** search the selected six-hour measurement locally for exact hostnames. The example buttons use this mode. Older measurements may predate the Google control.
- **Browser** asks the providers directly. A DNS endpoint can reply successfully without allowing the browser to read the answer across origins (CORS). For example the three CIRA endpoints omitted Access-Control-Allow-Origin in our December 2026 check. Other failures include timeouts, network policies and provider errors. JavaScript cannot always distinguish them.
- **CoolCode relay** first previews the exact hostnames. Cancel to stay with the current evidence or confirm to send them for this check only. It sends one hostname per POST to the CoolCode visitor Worker on Cloudflare, which queries the configured providers from its own network. It never fills missing browser results. The Worker does not save submitted names or replies. It counts requests for rate limiting. Cloudflare and DNS operators may log traffic. Stop or Clear cancels pending browser work, but cannot recall requests already sent.

A browser comparison without usable evidence shows three separate columns for browser, selected archive and optional relay. The archive column uses only the data already loaded, checks the filter and baseline IDs and tracks the selected measurement. An absent sample stays unknown. Editing the list clears the comparison.

Live checks request IPv4 addresses. Open a filter to compare its answer with the unfiltered service. Addresses can differ by location and time. An alias such as forcesafesearch.google.com can indicate a changed search policy even when the name resolves. Unknown means a query failed or could not be read. No baseline IP means the unfiltered lookup returned no IPv4 address. Neither proves the site is blocked or offline.

The optional relay is maintained in the [main site's visitor Worker](https://github.com/jsdyer/jsdyer.github.io/tree/main/services/cloudflare-visitor). Deploy its reviewed provider list before enabling new relay services. Use the main site's deployment and verification instructions. POST a JSON object with only a public domain field to `/api/shieldcheck/compare` from https://coolcode.ca. Replies identify each resolver by ID with either a base64 DNS packet or an error object. Local previews and forks use the offline browser tests for this origin-restricted route.

## Expand or customize

Everything is in **`web/config.json`**:

| Key | Meaning |
|---|---|
| `resolvers` | Each DNS-over-HTTPS service: `id`, `name`, `short` (column label), `operator`, `url`, and either `"role": "baseline"` or `"baseline": "<id of its unfiltered sibling>"` with `"level": "security"` or `"family"`. |
| `feeds` | Threat feeds: `id`, `name`, `url` (plain lists with one URL or host per line, or CSV with a URL column), `kind`, `max_domains` per capture, and optional `secret`: the name of a repository secret substituted for `{NAME}` in the URL. The collector accepts only the approved URLhaus endpoint. |
| `controls` | Legitimate domains that should never be blocked. |
| `skip_suffixes` | Shared platforms to leave out. |
| `sinkhole_min_domains`, `concurrency`, `timeout_ms` | Detection threshold and query limits. |
| `keep_captures` (default 120 = 30 days), `history_days` | Retention. |
| `min_live_domains` | Minimum resolved URLhaus names to include a sample. A smaller sample is discarded. |
| `live_max_domains` | Cap on the in-browser check. |

To add a service, append it to `resolvers` and point `baseline` at an unfiltered sibling (add one if needed). For example:

```json
{ "id": "adguard", "name": "AdGuard DNS · Default", "short": "AdGuard", "operator": "AdGuard",
  "url": "https://dns.adguard-dns.com/dns-query", "baseline": "adguard-unfiltered", "level": "security" }
```

Direct and scheduled lookups need no code changes (`tests/model.test.mjs` covers an extra resolver). Add the same resolver to the Worker allowlist for relay support. Configuration changes apply from the next capture. Earlier captures keep the services and feeds they were taken with.

**Refresh and publish:** a push to `main` runs the tests, takes a capture and deploys. Scheduled runs repeat every six hours. To capture without pushing, use **Actions → Browser tool · Check and publish → Run workflow**. If the URLhaus sample is too small, publish only the controls with baseline replies. If no baseline can resolve a single name in that fallback, the last good deployment stays live. Captures and the block-time history persist in a separate dns-captures-v2 Actions cache.

## Develop and test

```sh
node --test tests/*.test.mjs
python3 -m unittest discover -s tests -v
node scripts/capture.mjs --fixtures tests/fixtures/sim --now 2026-11-23T18:00:00Z   # offline capture
python3 scripts/build.py
python3 -m http.server 8000 --directory dist
```

`tests/fixtures/sim/` holds feed text and simulated resolver answers for each service's blocking style. `tests/browser_smoke.py` serves the build at `/shieldcheck/` and simulates the DNS services, including CIRA refusing browser requests.

## Publish

Settings → Pages → Source → **GitHub Actions**. GitHub pauses schedules in public repositories after 60 days without activity; run the workflow by hand to resume.

<!-- schedule-reliability -->
## Schedule reliability

GitHub Actions schedules refreshes through [pages.yml](.github/workflows/pages.yml). GitHub can disable public schedules after 60 days of inactivity. The weekly [schedule guard](.github/workflows/schedule-guard.yml) asks GitHub to keep the listed workflows and the guard itself enabled. It can restore workflows disabled for inactivity, respects manual disables and never collects data.

The [CoolCode VPS watchdog](https://github.com/jsdyer/jsdyer.github.io/tree/main/services/refresh-watchdog) checks the central registry every five minutes. With GitHub App access, it can request an overdue run through GitHub Actions after a grace period. A dispatch alone does not confirm publication. Compare the [run history](https://github.com/jsdyer/shieldcheck/actions) with the [published freshness data](https://coolcode.ca/shieldcheck/data/index.json).
<!-- /schedule-reliability -->
