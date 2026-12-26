# Drainer Guard

A local web tool that **warns you before you connect a wallet** to a suspicious website or dApp.

Paste a URL. Drainer Guard checks it against a public phishing host list and a set of impersonation heuristics, then tells you whether to stay away. It is a warning layer, not a guarantee.

> **No match is not a green light.** New drainers appear faster than any blocklist. When you are unsure, do not connect.

## Why this exists

Wallet drainers copy familiar brands (Uniswap, MetaMask, Phantom, NFT mints, airdrops) and rush people to click **Connect**, then **Approve** or **Sign**. You can lose funds without ever typing a seed phrase.

This project helps you pause and inspect the URL first.

## What it checks

| Signal | Example |
| --- | --- |
| MetaMask [eth-phishing-detect](https://github.com/MetaMask/eth-phishing-detect) blocklist | Known malicious hosts (~198k when the list loads) |
| Your local extra list | Hosts you add in `data/extra-blocklist.json` |
| Typosquats / lookalike domains | `app-uniswap.org` instead of `app.uniswap.org` |
| Brand name on the wrong site | `metamask.io.claim-airdrop.example` |
| Homograph / punycode hosts | International characters that mimic a brand |
| URL tricks | Userinfo in the URL, `javascript:` / `data:` links, raw IP hosts |
| Lure wording | `airdrop`, `claim`, `verify-wallet`, `free-mint`, … |

Official product domains in `data/brands.json` are used only to detect impersonation. They are **not** a “safe to connect” allowlist.

## What it will not do

- It does not fetch or execute the target page.
- It does not inspect contracts, signatures, or wallet prompts.
- It does not connect to MetaMask, Phantom, or any other wallet.
- It cannot prove a site is legitimate.

Those limits are intentional so the tool stays a defensive checker, not an attack surface.

## Run locally (Windows)

No Node or Python required. PowerShell serves the app on localhost. You need [Git](https://git-scm.com/downloads) for the clone step.

```powershell
git clone https://github.com/Achyuth777/drainer-guard.git
cd drainer-guard
.\Start-DrainerGuard.ps1
```

Your browser should open [http://127.0.0.1:8787/](http://127.0.0.1:8787/). If it does not, open that address yourself.

The first check downloads the MetaMask host list from GitHub (network required). If that fetch fails later, the browser can reuse a cached copy.

### Other systems

Any static file server in this folder works, for example:

```bash
python3 -m http.server 8787
```

Then open `http://127.0.0.1:8787/`. Opening `index.html` as a `file://` page may block the blocklist download.

### Troubleshooting

**"Running scripts is disabled on this system"**

Windows is blocking PowerShell scripts. Run this one without changing your system settings:

```powershell
powershell -ExecutionPolicy Bypass -File .\Start-DrainerGuard.ps1
```

**"Could not bind http://127.0.0.1:8787/. Is another copy already running?"**

Something is already using port 8787. If it is an earlier copy of Drainer Guard, open the address in your browser or close that PowerShell window. Otherwise, change `$port` near the top of `Start-DrainerGuard.ps1`.

**The status line says the MetaMask list could not be downloaded**

The download failed and the browser has no cached copy. Blocklist matches will be missed until it loads. Check that you can reach `raw.githubusercontent.com`, then reload the page.

**How to stop the server**

Close the PowerShell window that is running it.

## How to use it

1. Copy the URL from the tab or message (do not click Connect yet).
2. Paste it into Drainer Guard and click **Check**.
3. Read the verdict:
   - **danger** — do not connect or sign.
   - **suspicious** — treat it as unsafe until you confirm the official domain independently.
   - **unknown** — not on the loaded lists; still verify the domain letter by letter.
4. Open real apps only from bookmarks you saved yourself. Ignore search ads and Discord/Twitter DMs.

If you already signed on a bad site, revoke token approvals on a known-good tool such as [revoke.cash](https://revoke.cash), then move remaining funds to a fresh wallet.

## Add hosts you want blocked

Edit `data/extra-blocklist.json`:

```json
{
  "description": "Optional extra hostnames you add yourself.",
  "hosts": ["suspicious-dapp.example"]
}
```

Reload the page after saving.

## Project layout

```
drainer-guard/
├── index.html              # UI
├── styles.css
├── js/
│   ├── app.js              # form + results
│   └── checker.js          # URL parsing, lists, heuristics
├── data/
│   ├── brands.json         # official domains for impersonation checks
│   └── extra-blocklist.json
├── Start-DrainerGuard.ps1  # local server (Windows)
└── README.md
```

## Disclaimer

This is a defensive, best-effort checker. Lists lag. Heuristics miss sites. It is not financial, legal, or security advice, and it is not a substitute for hardware wallets, official bookmarks, and reading every signature.
