# saas-checkup

**Start here: [the one-page security self-check](self-check.md).** Six questions, nothing to install.

This repo also has a small tool that checks the public email and website settings of a domain you own.
It explains each problem in plain English, says how serious it is, and suggests a safe first fix.

## Install

You need [Python](https://www.python.org/downloads/) 3.11 or newer and
[Node.js](https://nodejs.org/) 24 or newer. In this folder, run:

```bash
npm ci
```

## Run

```bash
python3 -m saas_checkup --domain example.com
```

Use your own domain. The tool asks you to confirm that you own it before it sends anything.

You get the three most important problems first, then the rest:

```text
1. [HIGH] No DMARC record
   Means:  Nothing tells mail servers to refuse email that pretends to come
           from you, so a fake invoice or password reset is more likely to
           arrive.
   Fix:    Start by only watching. [...]
```

The same findings are saved in `report.json`. Use `--json FILE` to choose another name.

If something couldn't be checked, the report says **NOT CHECKED** in large letters, with the reason.
That means unknown, not safe.

## What it checks

| Check | What it looks at | What it leaves out |
| --- | --- | --- |
| Email | SPF and DMARC, the public records that make fake email harder to send | **DKIM isn't checked.** It can't be looked up from the domain name alone. Services named inside your SPF record aren't followed. |
| Website | Your home page's security settings, using the [MDN HTTP Observatory](https://github.com/mdn/mdn-http-observatory) | Every other page, anything behind a login, and the app itself |

A clean report means these public settings look fine. It doesn't mean the product is secure.

## What it sends, and to whom

| When | Who receives it | What they receive |
| --- | --- | --- |
| Run | Google's public DNS service (`dns.google`) | The domain name, and any parent domain when looking for DMARC |
| Run | The website you check, and any site it redirects to | A few ordinary page requests, and one that asks which other sites may read its data |
| Install | `registry.npmjs.org` | Requests for the pinned packages |
| Install | `raw.githubusercontent.com`, `data.iana.org`, `ccadb.my.salesforce-sites.com` | Requests for public lists of HTTPS-only sites, domain endings and trusted certificates |

Like any internet request, each one shows your IP address. The website checker runs on your computer,
and your report isn't uploaded anywhere. No account, key or admin rights are needed.

## For scripts

`--i-own-this-domain` answers the ownership question in advance. Exit codes:

- `0`: everything was checked, even if problems were found
- `2`: stopped before finishing, for example because you didn't confirm
- `3`: something was NOT CHECKED

## Tests

```bash
python3 -m unittest
```

The tests use made-up records and never touch the network. GitHub runs them on every push.

## Versions

- The Python part uses no outside packages.
- `package-lock.json` pins every website checker package. The public lists it downloads at install time
  are always the latest ones.
- The GitHub Action pins each action to an exact commit.

## Licence

[MIT](LICENSE). The MDN HTTP Observatory is installed separately, under its own licence (MPL-2.0).
