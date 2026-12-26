# Handoff - pspnetfronttls

State as of 2026-12-26. Open work and how to do it: TODO.md.

## Resume here
Both crash fixes worked on the PSP-1000 in the traced build
`psp_netfront_tls_20261226_140132` (log nftls_a51536). This tree has the same
fixes with the tracing removed; it has not been built or run. First step: build
it and repeat RSS -> USB, RSS -> search and browser -> search.

## Working rules (from the user)
- Community release for all PSP models; the user tests on a PSP-1000. The test PSP runs 6.61, Infinity + LME.
- The first goal (TLS 1.3 in the browser) is met; RSS Channel is in scope too.
- Diagnostics stay out of the release build. No leftovers of failed attempts.
- To find a fault, add precise logging; do not ship guesses.
- Do not load the shim into partition 2.
- English replies. Do not use the memory tool. Compile host tools only, nothing
  for PSP. Use `nproc` (or equivalent) for make.
- Output zip: `psp_netfront_tls_<timestamp>.zip` containing `psp_netfront_tls/`,
  with everything needed to resume.
- If a file is missing, ask for it first. Keep these docs current.

## Where things stand
Working on the PSP-1000: TLS with certificate verification, the header-limit
patch, the encrypted-page dialog patch, the search provider, RSS Channel over
HTTPS and the two crash fixes (see "Freezes"). Kernel/shim ABI is 2.

Seen on the PSP-1000:
- 119 of 119 roots load in about 250-260 ms. TLS 1.2 and 1.3 handshakes work.
- expired.badssl.com is refused. Closing and reopening the browser reloads cleanly.
- Loads: pspdev.github.io, ppsspp.org, BBC, DuckDuckGo Lite, playstation.com,
  Wikipedia and x.com (both needed the header patch).
- Google connects, but search says the browser is unsupported (its side).
- A 2.4 MB Wikipedia article failed out of memory.
- Encrypted-page dialogs: 24 answered in one log, types 3 (16), 5 (5), 9 (3),
  all entering encryption.

Not tested on the PSP: the dialog types for leaving encryption (4, 6, 10) and
types 7/8; that JavaScript dialogs still appear; `keepwarn`; refusal of
wrong-host, self-signed and untrusted-root certificates; the date error with a
wrong clock; suspend/resume; XPD installs; POST, proxy, abort/back; other models.

Checked on a PC on this tree (2026-12-26): `tools/check_hooks.py` (22 hooks, 0
problems), `tools/searchtest/run.py` (passes), the two `vshstop.h` words against
ref/enc/VSHMAIN.PRX, and a syntax check of `kernel/main.c`. `tools/uitest` and
`tools/hosttest` passed on an earlier tree and were not rerun; `tools/bootfixtest`
needs the boot dump, which is not here.

## Error 80431066: fixed
Wikipedia sent 9095 bytes of response headers and x.com 9163 and 8686, over
libhttp's 5000-byte default. With `hdr_patch` (12 KiB) they load.
Details: the send paths (0x14C0, 0x2334) return 80431066 for an already-sent
request; the header loop (sub_137AC) returns 80431064 past request +0xB0 bytes,
settings word 10 of the template, which NetFront never raises.

## Encrypted-page dialogs: done
The user wants all of them gone, both directions. Strings: `htmlviewer.res`, English table, index
= the UI's dialog ID; 5-10 are the six warnings. NetFront raises dialog 0x1010A
with a type (0x1149C); the UI (`sceHVUI_Module`, poll loop, 0x29D5C) maps type to
ID through 0x2CF84. Types 3,4,5,6,7,8,9,10 give strings 6,5,8,7,6,5,10,9 (7 and
8 via IDs 0xE6/0xE7). Reply: `BB2076F2(type, 1)` = yes, 0 = no.

`patch_ui` (kernel/main.c, common/uiwarn.h) writes `j cave` at 0x29D78; the cave
(partition 2) replies yes for types 3..10 and counts. The log shows
`encrypted-page warnings off`, then `warning answered: count, type` (the count is
sampled every 50 ms). It does not depend on the TLS module. `keepwarn` and
`nopatch` are read when the UI module is patched.
Tested in an emulator: `tools/uitest/run.py ref/enc/htmlviewer_ui.prx`.

Why the first attempt failed: it patched NetFront's handlers for 0x1010E/F,
which are UI kinds 5/6 (JavaScript dialogs), not these warnings, and it replied
wrongly. It is removed. A kernel plugin from that attempt logs
`netfront encrypted-page warnings off`; if that line shows up, it is outdated
(the ABI number did not change).

## Next
Scope (user's decision): TLS for NetFront and RSS Channel, plus the header limit,
dialog and search patches. Page speed, memory use of large pages, gzip and disk cache are set
aside. Follow TODO.md from section 1.

NetFront cache (NETFRONT 0x12B8C): it frees the old buffer and allocates a new
one only if the configured size is not 0, then gives it to
`sceHttpInitExternalCache`. So a size of 0 (presumably "off") frees that memory.

## Search provider: done
The user reports it working on the PSP-1000 (2026-12-26); the log shows
`search provider set` with the default line and DuckDuckGo connections.
`patch_search` (kernel/main.c, common/search.h) patches
`htmlviewer_plugin_module`. Both search boxes go through sub_097FC (XMB calls
it from sub_14F98 with "xmbmenu"; history re-search is sub_099D0). The URL comes
from 15 pointers (0x1DA3C, stride 0x104) to Google's address at 0x1C04C. They are
pointed at a 256-byte buffer in partition 2 holding the line from
`search.txt`; "?q=" (0x1D9D8) is blanked and the two appends of
`&hl=..&client=..&adsafe=low` (0x996C, 0x9AB0) are nop'ed. All originals are
checked first. The strlen of "?q=" stored at 0x3F790 has no reader that was found.
`assets/search.txt` defaults to DuckDuckGo Lite; no file means stock behaviour.
The user confirmed `https://lite.duckduckgo.com/lite/?q=psp` typed by hand.
PC test: `tools/searchtest/run.py ref/enc/htmlviewer_plugin.prx` (passes).

Risks: the XMB search may build its URL before the 50 ms poll has patched the
plugin (fix: module start handler, CFW-specific); whether the query bytes are
UTF-8 is unverified (`sub_09B04` percent-encodes byte by byte).

## RSS Channel HTTPS: works
Confirmed by the user on the PSP-1000 (2026-12-26): feeds load and episodes play
(The Joe Rogan Experience, Byzantium & Friends). A 5.6 MB feed took 52 s; the
list shows 100 episodes at most. Cause of the old "does not support SSL
communication": `launcher_plugin` started only the HTTP service (system_plugin
+260, stop +264), so `sceHttpsInit` never ran and libhttp failed https with
80431079, which `file_parser_base` turns into 80109232. `patch_rss`
(common/rssssl.h) points the 4 calls at the HTTPS service (+272, +276).

## Freezes: two fixes
1. **USB mode after RSS.** The CFW's boot code at 88F50000 (user memory,
   unreserved) points loadcore +0x5994 and +0x5970 at its own code (+0x54,
   +0x1A4). Once that memory was reused, loading a kernel module ran garbage
   (epc 88F50054, ra loadcore+0x599C). `bootfix()` copies the two functions
   into the kernel plugin at module_start and repoints the calls
   (`common/bootfix.h`).
2. **RSS, then web search.** The shim sits in volatile memory and was still
   loaded after libhttp had gone; stopping it then crashed (inferred: the
   memory had been given away). `patch_vsh` hooks vsh_module's HTTP stop at
   +0x36EBC, between sceHttpEnd and the module unload, and waits there (3 s at
   most) while the shim is unloaded (`common/vshstop.h`). Browser and RSS.

Log: `boot fix applied`, `early unload hooked`, then on each exit
`unloading shim`, `U module_stop`, `shim unloaded`. The user does not want the
shim moved to partition 2.

## Other open observation
In log nftls_a51536 one browser host was refused six times with `certificate
date`, while other hosts connected. Not checked whether its certificate is really
outside its dates.

In one run wrong.host and self-signed.badssl.com failed with -308 (socket error)
in about 15 ms, before any certificate check, and every later HTTPS connection
failed too. Cause unknown: the user's PSP drops Wi-Fi in other apps as well, or
the shim may misbehave after a refusal. When it happens again, load
http://frogfind.com without closing the browser, then HTTPS again. If http also
fails, the connection is down.

The 2026-12-26 log has 3 failed handshakes out of 52 and one failed read, all
-308 (socket error), two of them with errno 4. Later connections succeeded.
Cause not established.

## Design
- `kernel/main.c` (kernel plugin, VSH): at module_start runs `bootfix`, then
  polls every 50 ms.
  - `vsh_module`: `patch_vsh`, the early shim unload.
  - `launcher_plugin_module`: `patch_rss`.
  - `htmlviewer_plugin_module`: `patch_search`.
  - `sceHVUI_Module`: `patch_ui`, see above.
  - `SceHttp_Library` + `sceSsl_Module`: all 22 stubs must be `j <inside libssl>`
    (load order does not matter; NIDs are looked up at run time). Then it loads
    `nftls_user.prx` into libhttp's partition, rewrites the stubs and applies
    `hdr_patch`. It unloads the shim just before libhttp goes (`patch_vsh`) and
    patches again after each reload. A failed shim load is not retried until a restart.
- Never borrow a heap block as a thread stack; use real threads.
- `kernel/kirk.c`: hardware random numbers, exported to the shim.
- `user/shim.c`: the 22 functions on wolfSSL 5.9.4. One shared WOLFSSL_CTX holds
  the roots; SSL objects are created and freed under `g_hs_lock` (wolfSSL is
  SINGLE_THREADED). One 48 KiB handshake thread, so handshakes are serialised,
  and one 16 KiB I/O thread per connection (16 at most).
- `user/trust.c`: loads `ca_bundle.der` from the plugin folder one certificate
  at a time, and sets the host name check. IP addresses are refused.
- `user/mem.c`: TLS memory comes from PAF's heap (`user/paf_stubs.S`).
- Kernel and shim talk through `nftls_mail` (common/nftls_abi.h). Bump
  `NFTLS_ABI` when it changes. The kernel plugin stays loaded from boot, so the
  PSP must be powered fully off after an update.
- A file named `nopatch` in the plugin folder loads the shim but turns off the
  TLS hooks and the header, dialog, search and RSS patches. `bootfix` and
  `patch_vsh` still apply. `keepwarn` keeps only the dialogs.
- libhttp reads headers a byte at a time; the shim reads up to 4 KiB and serves
  those reads on the caller's thread.
- There is no certificate dialog: libhttp's verify callback and NetFront's SSL
  callback are never called. No session resumption.

## Release build
`bash build.sh release` defines `NFTLS_RELEASE`: `klog` is empty, `shim_log` and
`shim_mark` compile away (arguments not evaluated). Same output folder. NOT built
or run yet. The log writes slow the hooks down, so timing differs; retest.

## Reading the log
Delete `nftls.log` before a test: it appends, and it lists visited hosts.
`K` lines are the kernel plugin, `U` lines the shim.

| Line | Meaning |
|---|---|
| no log | plugin not loaded |
| `patcher running 00000002` | current kernel plugin |
| `patcher running 00000001` | an old kernel plugin is in use |
| `boot fix applied` | loader calls moved into the plugin |
| `boot fix not needed` | loader does not call into 88F50000 |
| `boot fix NOT applied: ...` | code or pointers differ; nothing changed |
| `early unload hooked` | VSH unload hook in place |
| `no early unload: ...` | unknown vsh_module, or no memory |
| `unloading shim`, `shim stopped`, `shim unloaded` | shim removal |
| `rss https on` / `rss unchanged: unknown launcher` | RSS patch |
| `encrypted-page warnings off` | dialog patch in place |
| `netfront encrypted-page warnings off` | outdated kernel plugin |
| `warning answered: N, T` | N dialogs answered so far, last type T (hex) |
| `warnings unchanged: unknown viewer` / `no memory` | dialog patch not applied |
| `stub not (yet) linked` | stubs are not `j target` (yet) |
| `patched libhttp stubs` | TLS hooks in place |
| `search provider set: length` | search patch in place |
| `search unchanged: ...` | unknown plugin, no or bad `search.txt`, or no memory |
| `header limit raised` / `unchanged: unknown libhttp` | header patch |
| `shim load failed X` | 800200D9 = no room in that partition |
| `start returned 00000000 00000001`, `shim never became ready` | shim refused to start: ABI mismatch or init failure |
| `U sh_...`, `U io_...`, `U hs: ...` | step markers, first 6 of each per load |
| `U roots: N of M loaded` | trust store is up |
| `U no usable roots` | bundle missing, or the clock is wrong |
| `U PAF heap: no room` | the browser's pool is exhausted |
| `U KIRK failed` | hardware RNG call failed |
| `U thread failed` | a worker thread could not be created |
| `U no stack in partition N` | thread stack fell back to partition 2 |
| `U too many connections` | more than 16 at once |
| `U REFUSED: ...` | certificate or host name rejected |
| `U wolfSSL error N` | N is listed in wolfssl/error-ssl.h or error-crypt.h |
| `U recv errno=N`, `U send errno=N` | socket error |
| `U read ret=...` | read failed or ended before the headers were complete |
| `U up: TLSv1.x ...` | handshake done |
| `U headers N bytes` / `unfinished after N` | response header size |
| `U done fd=...` | per response: bytes, time in recv, rest of the read, total span |

`mem free` in the handshake line is user memory, not PAF's heap. `stack free`
is the handshake thread's.

## Measurements (PSP-1000)
- Long pre-verification session: 247 handshakes succeeded, 1 failed; median
  165 ms, maximum 863 ms; `mem free` never below about 530 KB.
- With verification: first connection 699 ms including the roots;
  pspdev.github.io 206-235 ms (203-226 ms before).
- An I/O thread has used at most about 1.5 KB (of 16 KiB now).
- Log nftls_a51536 (48 KiB handshake stack): at least 39956 bytes stayed free;
  31 handshakes succeeded and 6 were refused (see "Other open observation");
  1.7-2.6 MB free in the shim's partition (5) at load.
- Roots: about 83 KB of heap on a 64-bit PC. Not measured on the PSP.
- Log of 2026-12-26 (two browser sessions, 49 good handshakes): median about
  310 ms, first of a session 700-1600 ms; `mem free` 473-596 KB; handshake stack
  never below 88716 of 96 KiB free.
- A 2.4 MB Wikipedia article: 1.1 s in recv and 2.0 s in TLS out of a 29 s span,
  then out of memory.

## Memory, from static analysis
- PAF (VSH UI library) creates two FPLs in partition 2 (sizes at PAF data
  0x18C71C = 0x9D0000 and 0x18C720 = 0x850000; larger above 36 MiB total; init
  at 0x32b60). This is why so little is free there.
- htmlviewer_plugin takes its buffers from PAF's heap. PAF's allocator locks by
  suspending interrupts, so any thread may call it.
- VSHMAIN exports an allocator over volatile memory (library `vsh`, D2F7566A
  create, 6BCE9323 lock, 9D6FBA1A unlock). Not used.

## Firmware analysis
- NetFront has no TLS and no socket imports. It uses `sceHttp` (41 imports) and
  7 `sceSsl` certificate getters.
- libssl is RSA BSAFE SSL-C 1.4.0. libhttp imports 54 functions of
  `sceSsl_lib`; the 22 in common/hooks.def form the connection. No tail calls
  bypass the stubs.
- LIBDNAS and np_matching2 use sceSsl_lib directly (unaffected).

libhttp connection struct (firmware-specific offsets):

| Off | Meaning |
|---|---|
| +0x04 | 1 = https |
| +0x28 | error code (0x80435061 SSL, 0x80435062 syscall) |
| +0x2c | certificate error flags |
| +0x30 | socket fd |
| +0x34 | state |
| +0x38 | char *host (origin, also behind a proxy); used for SNI and the name check |
| +0x4c / +0x50 | SSL * / SSL_CTX * |
| +0x54 | 1 after verify; cleanup then calls SSL_shutdown |
| +0xc0 / +0xf0 | proxy in use / proxy host |
| +0x114 | option flags (bit 0: run the checks in the verify callback) |
| +0x140 / +0x144 | user SSL callback / its argument (NetFront's) |
| +0x180 | EOF flag |

SSL_get_error codes libhttp acts on: connect 1, 5 (otherwise ret >= 0 counts as
success); read 1, 5, 6 (6 sets EOF); write 1, 5.

`SSL_reuse` is `lw 0x64(ssl)`, taken to be SSL-C's "resumed" flag (inferred);
we return 0. `sceSsl_lib_D5ABC603(ctx, 1)` only sets ctx+0xd4; ignored.

## Building
`./build.sh` (PSPDEV) fetches wolfSSL v5.9.4-stable and checks every file against
`third_party/wolfssl.sha256`. Without network:
`WOLFSSL_URL=file://$PWD/ref/wolfssl-5.9.4-stable.tar.gz ./build.sh`.
`dist/size-report.txt` has the module sizes; none has been sent back for the
current build.

## Tools
- `tools/searchtest/run.py htmlviewer_plugin.prx`: search patch and
  `search.txt` parser (needs cc).
- `tools/bootfixtest/run.py boot_88F50000.bin`: the boot code fix (needs cc).
  The file is 64 KB of RAM from 0x88F50000 on the test PSP; it is not in this
  tree.
- `tools/uitest/run.py htmlviewer_ui.prx`: dialog patch words and routine
  (needs cc and `pip install unicorn`).
- `tools/prxtool.py`: info / imports / exports / dis / users (`python3 -I`;
  `dis` needs capstone or llvm-objdump). Uses prxlib.py and nids.tsv.
- `tools/check_hooks.py LIBHTTP.PRX LIBSSL.PRX PAF.PRX`: run per firmware.
- `tools/build_relocate.sh <pspdecompiler dir>`, then `tools/relocate IN OUT`:
  apply relocations so disassembly shows real addresses (needs libexpat dev).
- `tools/hosttest/run.sh <unpacked wolfSSL dir>`: certificate tests on a PC.

## Reference material (ref/, never publish)
`enc/` (decrypted firmware modules, Sony's), `PSPLibDoc.xml`, `pspsdk/` (parts
only), `pspdecompiler-master.zip`, `pspwlanfwpatch.zip`, the wolfSSL tarball,
`resource/` (htmlviewer.res and htmlviewer_plugin.rco, the dialog strings).
Not carried: the Links sources and the rest of hb_stuff (media engine samples,
PSP docs). Ask if needed.
