<p align="center">
  <img src="logo.svg" width="96" alt="IIS Log Viewer logo">
</p>

<h1 align="center">IIS Log Viewer</h1>

<p align="center">
  A single-file, fully client-side viewer for W3C IIS log files —
  built to show what needs attention first.
</p>

---

## What it does

Drop one or more IIS log files (W3C extended format) into the page and explore them in your browser. No server, no upload, no dependencies — just open `index.html`. Press **Try sample data** to look around first.

**Features**

- **Overview** of attack patterns, likely password guessing, server error spikes, slow endpoints and blacklisted IPs, each linked to its requests
- **Threats** tab for the December 2026 IIS flaws, with what each finding means and what to do next
- Filter, sort and search, with one-click filters for errors, slow requests, logins and suspicious requests
- Full details of any request, with decoded URL and IIS substatus and Win32 codes (e.g. `500.19`, `401.3`)
- Browser version and operating system for each request, with views grouped by either. These come from the user agent, which clients can fake; Windows 10 and 11 look the same, and recent macOS and Android versions are often hidden
- IP address, user agent, endpoint and login views, plus a timeline with attack markers
- Pick a time range on a calendar that shows requests and suspicious activity per day, or by dragging across the timeline
- Set the time zone the log was recorded in (IIS uses UTC by default) and the one you want to see times in. CSV exports keep the original log times
- Optional city, country and blacklist data for client IPs
- Reads `.log`, `.txt`, `.gz`, `.zip`, `.tar` and `.tgz` files

## Threat checks

| Finding | Looks for | Severity |
|---|---|---|
| NemesIIS attack attempt (CVE-2026-142748) | `aspnet_webadmin` reached through WinSxS or multi-dot paths, or injected VB code in the URL | High |
| NemesIIS output file read | A request for `o_` plus six characters and `.txt` | High if the same server saw an attempt, otherwise Medium |
| IIS2Bleed likely (CVE-2026-145705) | A short-name 404 with Win32 status 0 within 30 seconds of a 206 with Win32 status 998, same client | High |
| IIS2Bleed possible | A short-name 404, then any 206 to the same client | Medium |
| Short file name scanning | Short-name 404s only | Low |

A finding shows an attempt, not proof that it worked. No findings does not prove a server is safe. The checks need `c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status` and `sc-win32-status` in the log, and the Threats tab says so if any are missing.

The patterns are based on published work by [Elastic](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection), [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) and [Recon InfoSec](https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/).

## Usage

**Online:** open the [GitHub Pages site](https://vansh-shah.github.io/iis-log-viewer/).

**Offline:** clone or download the repo and open `index.html` in any modern browser. Works from a file share or a locked-down support workstation — no network access required.

```
git clone https://github.com/Vansh-Shah/iis-log-viewer.git
cd iis-log-viewer
start index.html    # Windows
open index.html     # macOS
```

## Log format

Expects W3C extended log files as produced by IIS (`#Fields:` directive present). Typical location on a server:

```
%SystemDrive%\inetpub\logs\LogFiles\W3SVC<siteId>\u_ex*.log
```

## Large logs

Above about 300 MB in total, requests no longer fit in a browser tab. The viewer then reads the log once, using up to four processor cores, with a progress bar and a Cancel button, and shows totals, threats, IPs, endpoints and logins for the whole log.

To see individual requests, pick a time range or a filter and press **Load matching requests**. Up to 500,000 can be loaded at a time. Time ranges are quick because only that part of the file is read. Other filters read the whole log again, but skip lines that can't match an IP, endpoint or search word.

In the whole-log view, peaks, p95 times and "top" columns are close estimates. If there are more than 200,000 different IPs, URLs or user agents, the rarest may be left out of the lists; request totals stay exact.

## Privacy

Log files are parsed in your browser and never uploaded. The page contacts other sites only when you press one of these buttons in **Settings**:

- **Look up IPs online** sends the public client IPs in the current view to [GeoJS](https://www.geojs.io/) to get their city and country. Nothing else from the log is sent. Check that your organisation allows this before using it on production logs.
- **Update blacklists** downloads public lists from GitHub and checks them locally. No IPs are sent.

To get locations without sending any IPs, load the free DB-IP file from the same screen. Locations and lists are saved in your browser.

## Tests

```
node --test
```

## License

[MIT](LICENSE). The embedded [Inter](https://github.com/rsms/inter) font is under the [SIL Open Font License](Inter-LICENSE.txt).
