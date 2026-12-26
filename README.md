# pspnetfronttls

TLS 1.3 for the PSP’s built-in Internet Browser (NetFront).

The stock browser stops at TLS 1.0, so most HTTPS sites refuse to talk to it. This plugin hands the browser’s TLS connections to [wolfSSL](https://www.wolfssl.com/) (TLS 1.2 and 1.3, with SNI). It patches memory only and never writes to flash.

![The PSPDEV home page on a PSP-1000](docs/img/pspdev.jpg)

> **Warning: server certificates are not checked yet.** Someone between you and a site could impersonate it, read what you send and change what you download. Don’t log in, pay or type anything private.

## Status

Early, and **tested only on a PSP-1000**. Reports from other models are welcome.

| Site | Result |
| --- | --- |
| pspdev.github.io | Loads |
| ppsspp.org | Loads |
| BBC | Loads, though not every image does |
| DuckDuckGo Lite | Loads |
| playstation.com | Loads |
| Wikipedia | Fails with error `80431066` (cause not yet known) |
| Google | Connects, but searching says the browser isn’t supported |

The plugin changes only the secure connection. The browser’s old JavaScript and page rendering stay as they were.

![ppsspp.org on a PSP-1000](docs/img/ppsspp.jpg)

![A BBC news story on a PSP-1000](docs/img/bbc.jpg)

(The photos are of the screen because NetFront doesn’t work with the screenshot plugin.)

## Install

Build with the PSPDEV toolchain and make (`./build.sh`, which downloads wolfSSL on the first run), then copy `dist/seplugins/nftls/` to the memory stick (`ms0:/seplugins/nftls/`, or
`ef0:` on a PSP Go; the plugin uses whatever folder it was loaded from). Enable
`nftls_kernel.prx` **for VSH only** in your CFW's plugin list, for example

    vsh, ms0:/seplugins/nftls/nftls_kernel.prx, on        (ARK)
    ms0:/seplugins/nftls/nftls_kernel.prx 1               (vsh.txt, PRO/ME)

Do not list `nftls_user.prx`: the kernel plugin loads it. Keep recovery access
handy: to undo, disable the plugin and restart.

Turn the PSP fully off and on after installing or updating.

## Troubleshooting

- The log is `ms0:/seplugins/nftls/nftls.log`. Delete it, reproduce the problem once, and attach it to your report with your PSP model and firmware.
- To rule out the patching, create an empty file named `nopatch` in `seplugins/nftls/`. The module loads but the browser is left alone.
- Suspending with the browser open is untested.

## What it’s good for

You can host a page for the PSP on somewhere like GitHub Pages, which is HTTPS only, instead of hunting for a web host that lets you turn HTTPS off.

Sony’s [content guidelines for the PSP Internet Browser](https://archive.org/details/psp-browser-guidelines) explain how to write pages that work well on it.

### Installing things from your page (XPD)

The PSP browser can open `.xpd` files, small text files that tell it what to download and where to put it. See the [XPD description (in French)](https://fr.wikipedia.org/wiki/XPD). A minimal one looks like this:

```ini
[Info]
; gdp# saves under ms0:/PSP/GAME, adp# under ms0:/PSP/APP
EID=gdp#
Desc=My homebrew
; size of the download in KB
Size=1024
; destination folder name
Code=MYHOMEBREW
[File]
C=https://yourname.github.io/myhomebrew/EBOOT.PBP
```

XPD installs over HTTPS have **not been tested** with this plugin yet. Only install from sites you trust, especially while certificates aren’t checked.

## Licences and credits

- [wolfSSL](https://github.com/wolfSSL/wolfssl) 5.9.4 (downloaded at build time,
  GPLv3): a binary linking it, `nftls_user.prx`, is distributed under GPLv3.
- KIRK RNG (`kernel/kirk.c`): kirk-rng by
  [pierrelouys](https://github.com/pierrelouys), using mcidclan's (m-c/d, m-cid)
  kernel loader code, MIT, see [the licence file](kernel/LICENSE-kirk-rng.md).
- [Links Browser PSP](https://github.com/pierrelouys/links_browser), pierrelouys's
  fork of the [2007 port by raf](https://sourceforge.net/projects/pspradio/files/links2/):
  the KIRK code, wolfSSL build settings and hooks come by way of it.
- [pspwlanfwpatch](https://github.com/denisuntila/pspwlanfwpatch): the
  patch-in-RAM discipline follows it.
- [PSPLibDoc](https://github.com/pspdev/psplibdoc) (MIT): `tools/nids.tsv` is a
  subset of it.
- `assets/ca_bundle.der`: Mozilla roots (MPL 2.0), from the Links port; unused so
  far.
- The photos were taken on a PSP-1000.
