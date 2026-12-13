<p align="center">
  <img src="logo.svg" width="96" alt="IIS Log Viewer logo">
</p>

<h1 align="center">IIS Log Viewer</h1>

<p align="center">
  See attacks, failed logins, errors and slow pages in your IIS logs.<br>
  One HTML file. Nothing to install, and your logs are never uploaded.
</p>

<p align="center">
  <a href="https://vansh-shah.github.io/iis-log-viewer/"><b>Open the viewer</b></a>
</p>

![Overview of the built-in sample data, with a timeline of requests and a list of what needs attention](screenshot.png)

## Get started

1. [Open the viewer](https://vansh-shah.github.io/iis-log-viewer/), or download `index.html` and open it in your browser.
2. Drop your log files onto the page. To look around first, press **Try sample data**.
3. Start with **Overview**, which lists what needs attention. Click anything to see the requests behind it.

The downloaded file works without a network connection, including from a file share.

IIS usually keeps its logs here:

```
%SystemDrive%\inetpub\logs\LogFiles\W3SVC<siteId>\u_ex*.log
```

The viewer reads W3C extended logs (files with a `#Fields:` line) as `.log` or `.txt`, or inside `.zip`, `.gz`, `.tar` and `.tgz` archives. It is tested in Chrome.

## What you can do

- **Find attacks.** Check for the December 2026 IIS flaws, with advice on what to do next. See [Threat checks](#threat-checks).
- **Spot trouble.** See likely password guessing, server error spikes and slow endpoints.
- **Search and filter.** Every word must match, and `-word` leaves matches out. Filter by status, site, method, slow requests, logins or suspicious requests.
- **Pick a time.** Use the calendar, which shows requests and suspicious activity for each day, or drag across the timeline.
- **Set time zones.** Choose the zone the log was recorded in (IIS uses UTC by default) and the zone you want to see.
- **Group requests.** View them by IP address, browser, operating system, endpoint or login attempts.
- **Read the details.** Click a request to see every logged field, the decoded URL, and what codes such as `500.19` and `401.3` mean.
- **Add IP information.** Optionally show city, country and public blacklists. See [Privacy](#privacy).
- **Export to CSV.** The export uses your current filters and keeps the original log times.

Browser and operating system come from the user agent, which clients can fake. Windows 10 and 11 look the same, and recent macOS and Android versions are often hidden.

## Threat checks

| Finding | Looks for | Severity |
|---|---|---|
| NemesIIS attack attempt (CVE-2026-142748) | `aspnet_webadmin` reached through WinSxS or multi-dot paths, or injected VB code in the URL | High |
| NemesIIS output file read | A request for `o_` plus six characters and `.txt` | High if the same server saw an attempt, otherwise Medium |
| IIS access bypass attempt (CVE-2026-105519) | A cookieless token such as `/(X(A))`, then a path ending in `/..` right before the query string | High |
| Possible IIS access bypass attempt | Only part of that shape, with a query string that starts by climbing out of the folder (`\..\`) | Medium |
| IIS2Bleed likely (CVE-2026-145705) | A short-name 404 with Win32 status 0 within 30 seconds of a 206 with Win32 status 998, same client | High |
| IIS2Bleed possible | A short-name 404, then any 206 to the same client | Medium |
| Short file name scanning | Short-name 404s only | Low |

**A finding shows an attempt, not proof that it worked. No findings does not prove a server is safe.**

The checks need `c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status` and `sc-win32-status` in the log. The Threats view tells you if any are missing.

The patterns are based on published work by [Elastic](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection), [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) and [Recon InfoSec](https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/). The CVE-2026-105519 patterns follow the [example request](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) and [Azure WAF rule](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-105519-upgrade-guidance-and-azure-waf-mitigations/4581166) Microsoft published. It is not confirmed how IIS records these requests in its own log, so this check may miss some. If a proxy or firewall sits in front of IIS, check its logs too.

All the checks have been tested on made-up log lines, not on logs from a real attack.

## Large logs

Logs over about 300 MB in total don't fit in a browser tab all at once. The viewer reads them once and shows totals, threats, IPs, endpoints and logins for the whole log. To see individual requests, pick a time range or a filter, then press **Load matching requests**.

Times for a generated log of 20 million requests (5 GB), in Chrome on an 8-thread Windows PC:

| Action | Time |
|---|---|
| Open the log | 78 s |
| Load one hour of requests | about 2 s |
| Search the whole log for rare text | 7 s |
| Load everything from one IP | 14 s |

Things to know:

- Opening that log used about 3.8 GB of memory at its peak, and the page paused for about 10 seconds at the end.
- You can load up to 500,000 requests at a time.
- Peaks, p95 times and the "top" columns are close estimates in the whole-log view.
- With more than 200,000 different IPs, URLs or user agents, the rarest may be left out of the lists and counts for uncommon ones may be low. Request totals stay exact.

## Privacy

Your log files are read in your browser and never uploaded. The page contacts other sites only when you press one of these buttons in **Settings**:

- **Look up IPs online** sends the public client IPs in the current view to [GeoJS](https://www.geojs.io/) to get their city and country. Nothing else from the log is sent. Check that your organisation allows this before using it on production logs.
- **Update blacklists** downloads public lists from GitHub and checks them on your computer. No IPs are sent.

To get locations without sending any IPs, load the free DB-IP file from the same screen. Locations, blacklists and your chosen display time zone are saved in your browser. Logs are not.

## Development

Everything is in `index.html`, with no build step and no dependencies. Run the tests with [Node.js](https://nodejs.org/):

```
node --test
```

Pushing to `main` publishes the site through GitHub Pages.

## License

[MIT](LICENSE). The embedded [Inter](https://github.com/rsms/inter) font is under the [SIL Open Font License](Inter-LICENSE.txt).
