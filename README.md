# PSP NetFront TLS

TLS 1.3 for the PSP’s built-in Internet Browser (NetFront) and RSS Channel.

The stock browser stops at TLS 1.0, so most HTTPS sites refuse to talk to it. This plugin hands the browser’s TLS connections to [wolfSSL](https://www.wolfssl.com/) (TLS 1.2 and 1.3, with SNI). It patches memory only and never writes to flash.

It also lets the XMB’s RSS Channel, which never had HTTPS, load feeds and play episodes over it.

It also makes two related changes to the browser:

- **No more encrypted-page questions.** The “You are about to move / return / be redirected…” dialogs are answered “Yes” for you.
- **Longer response headers.** The stock limit of 5,000 bytes is too small for sites such as Wikipedia and x.com, so it is raised to 12 KB.

> [!IMPORTANT]
> **Set your PSP’s date and time correctly before using the plugin.** Otherwise TLS certificate checking fails. If the clock is wrong, certificates look expired or not yet valid, so the browser shows only its generic SSL error.

![The PSPDEV home page on a PSP-1000](docs/img/pspdev.jpg)

> **Certificate checking is new and only partly tested.** The plugin verifies the certificate chain, dates and host name. On a PSP-1000 an expired certificate was refused; the wrong-host and self-signed cases have so far been tested only on a PC. Revocation is not checked, and NetFront itself is old and unpatched. Don’t use it for banking or important passwords.
>
> If sites are refused, check the PSP’s date and time first. Addresses written as numbers (such as `https://192.168.1.1`) are refused. Keep `ca_bundle.der` next to the two plugin files.

## What it’s good for

You can host a page for the PSP on somewhere like GitHub Pages, which is HTTPS only, instead of hunting for a web host that lets you turn HTTPS off.

For a working example, open the [KIRK Lava Lamp site](https://pierrelouys.github.io/kirk-lava-lamp/) on the PSP. It is made for the PSP’s browser and served by GitHub Pages, with Flash movies that fetch further movies over HTTPS as they play. Its source is in the `site` branch of [kirk-lava-lamp](https://github.com/pierrelouys/kirk-lava-lamp/tree/site), along with `NETFRONT_REFERENCE.md`, a reference to what this browser can and can’t do.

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

The PSP saves the files as they are and unpacks nothing. An app with more than an `EBOOT.PBP` can follow the showcase site: its XPD downloads a small installer and a `data.zip`, and running the installer once unpacks the app. The source and an XPD template are in the `installer/` folder of the `site` branch of kirk-lava-lamp.

This works over HTTPS with the plugin: on a PSP-1000 the showcase site’s XPD installed, and the installer unpacked the app.

## Status

Early, and **tested mainly on a PSP-1000**. One user has reported that it works on a PSP-3000. Reports from other models are welcome!

### Browser

These results are from a PSP-1000.

| Site | Result |
| --- | --- |
| pspdev.github.io | Loads |
| ppsspp.org | Loads |
| BBC | Loads, though not every image does |
| DuckDuckGo Lite | Loads |
| playstation.com | Loads |
| Wikipedia | Loads; a very long article ran out of memory |
| x.com | Loads |
| Google | Connects, but searching says the browser isn’t supported |

The browser’s old JavaScript and page rendering stay as they were, and so does its memory limit: on a PSP-1000 a very large page can still run out of memory.

A refused certificate shows only the browser’s generic SSL error. There is no “continue anyway”.

![ppsspp.org on a PSP-1000](docs/img/ppsspp.jpg)

![A BBC news story on a PSP-1000](docs/img/bbc.jpg)

(The photos are of the screen because NetFront doesn’t work with the screenshot plugin.)

### RSS Channel

HTTPS feeds load and episodes play. This was done with The Joe Rogan Experience and Byzantium & Friends.

![An episode playing in RSS Channel over HTTPS](docs/img/rss.png)

- **Long feeds are slow to open.** Expect about a full minute for the episode list of a show with thousands of episodes, such as Joe Rogan. In one log that feed was 5.6 MB and took 52 seconds.
- **The list stops at 100 episodes.**
- Adding a feed from the browser and saving episodes to the memory stick have not been checked.

## Known problems

- **Firmware other than 6.61 may freeze or restart** after using the browser or RSS Channel. The fixes for this match 6.61 only and change nothing elsewhere. They were tested on a PSP-1000 with the Infinity CFW and LME.
- Occasional freezes during ordinary browser and search use were seen before these fixes. It is not yet known whether the fixes cover all of them.
- A very large page can run out of memory.
- Google’s search refuses this browser.

## Search engine

The browser’s built-in search points at a Google address that no longer works on the PSP. The plugin sends the XMB search and the browser’s search to the address in `search.txt` instead. As shipped, that is [DuckDuckGo Lite](https://lite.duckduckgo.com/lite/), which works on a PSP-1000.

### Changing the search provider

No rebuild is needed.

1. Connect the PSP or memory stick to a computer and open `seplugins/nftls/search.txt` in a text editor.
2. Replace the address line. It must hold everything that comes before your search words, because what you type is added at the very end:

   ```
   https://lite.duckduckgo.com/lite/?q=
   ```

3. Save it as plain text, then close and reopen the browser.

To find the line for another service, search for a word such as `test` there on a computer and look at the address bar. Put the word last and delete it: `http://frogfind.com/?q=test` becomes `http://frogfind.com/?q=` (this one has not been tried on a PSP). A service that only accepts searches through a form, without the words in the address, won’t work.

Rules: the first line that is not empty and does not start with `#` is used. It must start with `http://` or `https://`, contain no spaces, use plain ASCII and be at most 255 characters. If the file is missing or breaks a rule, the browser keeps its stock search. Before trying a new service, you can type its full address with a word on the end into the PSP’s address bar.

Copying a new build overwrites `search.txt`, so keep a copy of your own line.

## Encrypted-page dialogs

All of them are answered “Yes”, **including the warnings about leaving encryption**, so check the address before typing anything private. On a PSP-1000 this has been seen working for pages going into encryption (moving, returning and redirecting); the leaving direction uses the same code but has only been run in an emulator. Other dialogs, such as the one asking to re-send form data, are left alone.

To get the dialogs back, create an empty file named `keepwarn` in `seplugins/nftls/` and restart the PSP.

## Install

Build with the PSPDEV toolchain (`bash build.sh release` for everyday use, or `bash build.sh` for a build that logs; it needs make, and curl or wget to download wolfSSL on the first run), then copy `dist/seplugins/nftls/` to the memory stick (`ms0:/seplugins/nftls/`, or
`ef0:` on a PSP Go; the plugin uses whatever folder it was loaded from). Enable
`nftls_kernel.prx` **for VSH only** in your CFW's plugin list, for example

    vsh, ms0:/seplugins/nftls/nftls_kernel.prx, on        (ARK)
    ms0:/seplugins/nftls/nftls_kernel.prx 1               (vsh.txt, PRO/ME)

Do not list `nftls_user.prx`: the kernel plugin loads it. Keep recovery access
handy: to undo, disable the plugin and restart.

Turn the PSP fully off and on after installing or updating.

## Troubleshooting

- A normal `./build.sh` build logs to `ms0:/seplugins/nftls/nftls.log`; `./build.sh release` writes no log at all, so reproduce problems with a normal build. Delete it, reproduce the problem once, and attach it to your report with your PSP model and firmware. It lists the sites you visited, so trim it first.
- To rule out the patching, create an empty file named `nopatch` in `seplugins/nftls/` and restart the PSP. The TLS module still loads, but the TLS hooks and the browser and RSS Channel patches stay off. The two crash fixes still apply.
- Suspending with the browser or RSS Channel open is untested.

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
- `assets/ca_bundle.der`: Mozilla roots (MPL 2.0), from the Links port, used to
  verify servers.
- The photos were taken on a PSP-1000.

