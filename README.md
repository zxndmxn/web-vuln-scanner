# web-vuln-scanner

**Point it at a practice site you own. It finds five common web holes, shows the proof and says how to fix each.**

<img src="docs/hero.svg" width="480" alt="A test tag comes back as a real element, so reflected XSS is confirmed; the escaped twin stays quiet">

It checks for reflected XSS, SQL error messages, open redirects, missing security headers and open folder listings.

**Lab targets only.** It connects to loopback and private addresses and nothing else. No flag changes that.

## Try it

A practice site with real holes ships in the tests. Start it in one terminal:

```
python3 -m tests.practice_site
```

Scan it from another:

```
python3 -m web_vuln_scanner http://127.0.0.1:8000/vuln/
```

The end of the report (the test values are random each run):

```text
Findings: 5
[!] CONFIRMED  directory-listing
    where: GET http://127.0.0.1:8000/vuln/files/
    proof: page title: Index of /vuln/files, with the server's file list
    fix:   Turn directory listing off (Apache: Options -Indexes, nginx: autoindex off) and remove files that should not be public.
[!] CONFIRMED  missing-headers
    where: GET http://127.0.0.1:8000/vuln/headers
    proof: the response has no Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options or CSP frame-ancestors, Referrer-Policy
    fix:   Set these headers once in the web server or app so every response has them.
[!] CONFIRMED  open-redirect
    where: GET http://127.0.0.1:8000/vuln/redirect  parameter next
    proof: GET /vuln/redirect?next=https%3A%2F%2Fwvs-probe.invalid%2F -> 302 with Location: https://wvs-probe.invalid/
    fix:   Only redirect to a fixed list of places, or to paths that start with a single / and have no backslash. Do not send people to a URL taken from the request.
[!] CONFIRMED  reflected-xss
    where: GET http://127.0.0.1:8000/vuln/xss  parameter q
    proof: GET /vuln/xss?q=x%22%27+wvsaa78b3558%3D1+%3E%3Cwvsta78b3558%3E -> the test tag came back as a real element: le></head><body><p>You searched for x"' wvsaa78b3558=1 ><wvsta78b3558></p><input value="x"' w
    fix:   Escape the value for the place it lands in before putting it in the page (your template engine's auto-escaping does this), and quote every attribute.
[!] CONFIRMED  sql-error
    where: GET http://127.0.0.1:8000/vuln/sql  parameter id
    proof: GET /vuln/sql?id=1%27 -> 500, SQLite error: ><head><title>error</title></head><body>sqlite3.OperationalError: unrecognized token: &quot;&#x27;1&#x27
    fix:   Pass values to the database as parameters, never by joining strings into the query. Show visitors a plain error page and keep database messages in the server log.
This covers five kinds of hole on the pages it reached. It is not proof there are no others.
```

## Install

Python 3.12+, no third-party packages.

```
git clone https://github.com/zxndmxn/web-vuln-scanner
cd web-vuln-scanner
python3 -m web_vuln_scanner http://127.0.0.1:8000/
```

`pipx install .` adds the `web-vuln-scanner` command.

## Use

```
web-vuln-scanner URL [--post-forms] [--max-pages N] [--max-seconds S] [--delay S] [--json] [--no-color]
```

## What it cannot find

It reads HTML and never runs JavaScript, never logs in, and only looks for the five holes above. Nothing found is not proof there are none.

<details>
<summary><b>The full list</b></summary>

- **Single-page apps.** Links and forms built by JavaScript are not seen, and
  neither is DOM-based XSS or a redirect done in script.
- **Anything behind a login.** No cookies are kept or sent.
- **Stored XSS and blind SQL injection.** Only what comes back in the same
  response is read. "SQL error" means a database message showed, not that data
  can be taken.
- **Places it does not test:** request headers, cookies, JSON bodies, path
  segments, file uploads, and parameters named like passwords or tokens.
- **Certificates.** An `https` target whose certificate does not verify (a
  self-signed one, say) is not scanned.
- **Folder listings** are recognised in the Apache, nginx and Python styles.

</details>

<details>
<summary><b>What it sends, and what it leaves alone</b></summary>

Test values are inert: a made-up tag and attribute with no script, a single
quote, and a redirect to `wvs-probe.invalid`, a name that never resolves. That
redirect is read, not followed.

It does not send:

- POST forms, unless you pass `--post-forms`. They can change data.
- Links and forms that look like logout, delete, reset or setup.
- Forms with a password or file field.

The word check is a guess from names and labels. A GET link with an innocent
name can still change something, and a GET form can store the test value. Use a
lab copy you can rebuild.

</details>

<details>
<summary><b>Which addresses are allowed</b></summary>

Allowed: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`
and `fc00::/7` (except the cloud metadata address `fd00:ec2::254`).

Refused: everything else, including public addresses, link-local
(`169.254.0.0/16`, `fe80::/10`) and carrier-grade NAT (`100.64.0.0/10`, which
some VPN meshes use).

The name is looked up again for every request and every answer must be allowed.
The address actually connected to is checked too. A name that moves during the
scan, even to another private address, stops it. The scan stays on the one
scheme, host and port you gave. Proxy variables are ignored.

</details>

<details>
<summary><b>Confirmed or possible</b></summary>

- `[!] CONFIRMED`: the response itself shows it, for example the test tag parsed
  as a real element, or a database error that appears with one quote and not
  with two.
- `[?] possible`: something came back that needs a person to look, for example
  markup inside a `<textarea>` or an error page that shows without any test value.

Confirmed XSS means your markup became part of the page. No script was run.

</details>

<details>
<summary><b>Limits, flags and exit codes</b></summary>

| Flag | Default | Meaning |
|------|---------|---------|
| `--max-pages` | 50 | pages to visit |
| `--max-seconds` | 300 | time for the whole scan |
| `--delay` | 0.5 | seconds between requests |
| `--post-forms` | off | also send POST forms |
| `--json` | off | pages, forms, parameters and findings as JSON |
| `--no-color` | off | `NO_COLOR` is honoured too; colour is only used on a terminal |

Each request gets 10 seconds and 1 MiB. Pages that differ only in parameter
values are visited once. Folders above a page are requested too, but never above
the folder you started in.

| Exit | Meaning |
|------|---------|
| 0 | nothing found by the checks that ran |
| 1 | findings |
| 2 | error, or the scan was incomplete (even if it found something) |

Fixed limits keep a hostile page from stalling the scan:

| Limit | Value |
|-------|-------|
| link or URL length | 2000 characters |
| folder depth asked for | 20 |
| links per page | 2000 |
| forms | 50 per page, 200 per scan |
| fields per form | 200 (a bigger form is not sent) |
| field name, field value | 200 and 10000 characters |
| parameters tested per form or link | 40 |
| distinct links queued | 2000 |
| "Left alone" lines | 50, the rest counted |

The time limit covers reading and parsing pages as well as requests. That uses
Unix timers, so use Linux or macOS.

A limit reached, a request that failed or that the server would not take (413,
414, 429, 431), a refused address or a start page that
answers 400 or higher makes a scan incomplete. The report says why.

</details>

<details>
<summary><b>Build and test</b></summary>

```
python3 -m unittest
```

The tests run the practice site on 127.0.0.1: each of the five holes must be
found, each safe twin must stay quiet, and public addresses, redirects to them
and names that change to them must be refused.

</details>

---

Use it only on systems you own or are authorized to test.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
