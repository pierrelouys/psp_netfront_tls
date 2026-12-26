# Handoff - pspnetfronttls

## Decisions (from the user)
- Community release, all PSP models (the user owns/tests a PSP-1000). CFW not stated.
- Scope: whichever is easiest; browser only is fine.
- First goal: get TLS 1.3 working at all. Security can wait.
- Do not compile anything except host tools. Output in English.
- Deliverable zip: `pspnetfronttls_<timestamp>.zip` containing `pspnetfronttls/`.
- Use `nproc` (or equivalent) for make/cmake.

## Reference material (in ref/, nothing to re-attach)
The user asked for everything needed to resume to be in the zip.
- ref/enc/        decrypted firmware modules (Sony's: never publish ref/)
- ref/PSPLibDoc.xml, ref/pspsdk/, ref/pspdecompiler-master.zip, ref/pspwlanfwpatch.zip
- Not carried: Links sources (wolfSSL settings and KIRK code already taken),
  the rest of hb_stuff (media engine samples, PSP docs). Ask if needed.

## Test history (PSP-1000)
1. Draft 1: `free 000A0C00`, `shim load failed 800200D9` (image too big).
2. 230902: loads. file 0x96522, text 0x80080, data 0x7C8, bss 0x8700;
   `shim start failed 80020190` (no memory). The patcher gave no start options,
   so module_start got the default 256 KB stack (my understanding of the
   kernel; not verified in ModuleMgr). An earlier "no log at all" report was
   not reproduced; its boot markers (231922) are removed again.
3. This tree: 4 KB start stack, 8 KB main stack, 16 KB heap, ML-KEM/SHA-3 and
   other extras dropped, CMake replaced by wolfssl.mk + wolfcfg/user_settings.h.
   NOT built or run.

4. 233047: loads (text 0x70114, data 0x7B0, bss 0x86E8), 0x27C00 free after
   load, then hard freeze and power off during sceKernelStartModule or shim
   init. Cause unknown.
5. This tree: no crt0/main thread (module_start does init), step markers in
   nftls.log, 16 KB start stack, 16 KB patch thread stack (was 6 KB). NOT built.
   Last line "K starting shim" with no "U module_start" = died before our code.

6. 233541: start-up works. 0x34B00 free after load, all 22 stubs patched
   (libhttp at 0x085984A0, i.e. volatile memory), then freeze with no hook log.
7. This tree: valid_user_ptr accepts 0x08400000+, TRACE marks in every hook and
   handshake step, `nopatch` file switch. NOT built.
   Suspect if it dies at "hs: switch stack": running on a heap stack. The
   alternative is a worker thread with a real stack (memory now allows it).

8. 233950: browser -> type be.com -> start = freeze, Wi-Fi not yet up.
   Patched, but no hook was ever traced. Suspected (not proven): partition 2 has
   only ~200 KB left with the shim in it, too little for bringing up Wi-Fi.
9. This tree: shim loaded into libhttp's own partition (SceModule.mpid_text;
   libhttp was at 0x085984A0 = volatile), unloaded again when libhttp goes;
   KIRK accepts buffers there. NOT built. Suspend with browser open: untested.
   If it still freezes, run with `nopatch`; if that freezes too, check whether
   partition 2 free really stayed ~660 KB.

10. 234357: Wi-Fi comes up (partition 2 stayed ~643 KiB free; shim in
    partition 5, which had 0x1BD600 free). Redirect to https, then freeze right
    after "hs: switch stack": the borrowed heap stack.
11. This tree: no stack switching. One handshake thread (96 KiB) plus one I/O
    thread per connection (32 KiB), stacks in the shim's partition. ABI 2.
    NOT built.

Watch: even if it starts, only what is left of ~646 KiB after the image stays
free for the browser. Read `free user mem` lines, and shrink further if needed.

## Memory, from static analysis
- PAF (VSH UI library) creates two FPLs in partition 2: sizes in PAF data at
  0x18C71C = 0x9D0000 and 0x18C720 = 0x850000 (0xA00000 / 0xC50000 if total
  memory > 36 MiB). Init function at PAF 0x32b60. This is why so little is free.
- htmlviewer_plugin takes its buffers from PAF's heap (`scePaf_0C2CD696` =
  sce_paf_private_memalign): two 522240-byte buffers, one 0x180000, and in some
  modes four of 0x80000 (around plugin 0x5398-0x5504).
- PAF's allocator locks by suspending interrupts, so any thread may call it.
- So: the shim imports sce_paf_private_{malloc,free,memalign} (user/paf_stubs.S)
  and puts all TLS memory there (user/mem.c). Only the image itself and 64 KiB
  of libc heap use partition 2. Handshake stack is now per handshake.
- Volatile memory: VSHMAIN exports an allocator over it (library `vsh`,
  D2F7566A create, 6BCE9323 lock, 9D6FBA1A unlock), imported by the viewer and
  14 other plugins. The viewer creates it with size 0; no caller of its lock
  wrapper (plugin 0x1974) was found. Not relied upon: it must be released on
  suspend and other plugins use it.

## If the image still does not fit
1. From size-report.txt, cut the largest symbols (more wolfSSL features; e.g.
   drop TLS 1.2 with WOLFSSL_NO_TLS12, or P-384).
2. Shrink a PAF pool before PAF creates it (patch 0x18C71C; needs a plugin that
   runs before PAF's init, or a VSH restart; firmware-specific).
3. Load the code itself into PAF memory with our own relocating loader.

## Verified by static analysis of those modules
- NetFront has no TLS and no socket imports. It uses `sceHttp` (41 imports) and
  7 `sceSsl` certificate getters.
- libssl is RSA BSAFE SSL-C 1.4.0. libhttp imports 54 functions of `sceSsl_lib`;
  22 form the TLS connection (common/hooks.def), no tail calls bypass the stubs.
- libhttp loads `TLSv1_client_method` or `SSLv3_client_method`. No sign of SNI.
- UTILITY.PRX loads netfront, libwww, libslim, libfont_hv, libhttp, libssl.
- Module names: `SceHttp_Library`, `sceSsl_Module`.
- LIBDNAS and np_matching2 use sceSsl_lib directly (unaffected).

libhttp connection struct (firmware-specific offsets):

| Off | Meaning |
|---|---|
| +0x04 | 1 = https |
| +0x28 | error code (0x80435061 SSL, 0x80435062 syscall) |
| +0x2c | certificate error flags |
| +0x30 | socket fd |
| +0x34 | state |
| +0x38 | char *host (origin, also behind a proxy); used for SNI |
| +0x4c / +0x50 | SSL * / SSL_CTX * |
| +0x54 | 1 after verify; cleanup then calls SSL_shutdown |
| +0xc0 / +0xf0 | proxy in use / proxy host |
| +0x114 | option flags (bit 0: run the checks in the verify callback) |
| +0x140 / +0x144 | user SSL callback / its argument (NetFront's) |
| +0x180 | EOF flag |

SSL_get_error codes libhttp acts on: connect 1, 5 (otherwise ret >= 0 counts as
SUCCESS); read 1, 5, 6 (6 sets EOF); write 1, 5.

`SSL_reuse` is `lw 0x64(ssl)`, taken to be SSL-C's "resumed" flag (inferred).
Returning 0 makes libhttp discard any stale SSL object, which is what we want.
`sceSsl_lib_D5ABC603(ctx, 1)` only sets ctx+0xd4; meaning unknown, ignored.

## Design as written
- kernel/main.c polls every 50 ms; all 22 stubs must be `j <inside libssl>` before
  any is rewritten. Works whichever of libhttp/libssl loads first. NIDs are
  looked up at run time, so no stub addresses are hardcoded.
- Shim is loaded on first browser use and stays resident (never unloaded).
- user/shim.c: one WOLFSSL_CTX per connection (wolfSSL is SINGLE_THREADED),
  handshakes serialised on one 96 KiB thread, one 32 KiB I/O thread each.
- VERIFY_NONE. The verify callback and NetFront's SSL callback are never called,
  so there is no certificate dialog.
- The planned "forward to original libssl" pass-through step was skipped, to
  get to TLS 1.3 sooner. If hooking itself misbehaves, write that first.

## Unverified assumptions, most likely to break first
1. The code compiles. It never has. wolfSSL names were checked against headers only.
2. Memory on PSP-1000: the image must fit in ~646 KiB, with enough left over for
   the browser's later needs (thread stacks etc.). PAF's heap must have room
   for ~150 KiB per handshake plus ~24 KiB per open connection (estimates).
   Also: a user module loaded by a kernel plugin can import scePaf.
3. User-to-user import stubs are `j target; nop` once linked.
4. A kernel plugin can load this user PRX in VSH.
5. (Disproved) a heap block as stack froze the console.
6. 24 KiB is enough for read/write (see `high water` log lines).
7. NetFront's thread count is small enough for the per-connection allocation.

## If the shim does not load for another reason
An unresolved import would give a different error from 800200D9. Try
`PSP_MODULE_INFO("nftls_user", PSP_MODULE_VSH, ...)` (0x0800) in user/main.c,
or `mpidtext/mpiddata = 5` in kernel/main.c. Both are guesses; log the code.

## Next steps
1. Compile; send back dist/size-report.txt.
2. Run on PSP-1000; send back nftls.log.
3. Test http (unaffected), https, redirects, keep-alive, POST, proxy, abort/back.
4. Verification: wolfSSL VERIFY_PEER with assets/ca_bundle.der (load code exists
   in Links' psp_tls.c: per-certificate offsets are in assets/ca_bundle.h),
   hostname check, then replicate libhttp's callback contract: set +0x2c bits and
   call the +0x140 callback with SSLCERT objects made by libssl's
   SSLCERT_from_binary. Verify callback is at libhttp 0x8f68:
   (?, SSLCERT **certs, int count, void *conn, int *out). Flag bit meanings
   still to be reversed.
5. Session resumption.

## Tools (python3 -I, standard library only; `dis` also needs llvm-objdump)
- tools/prxtool.py  info / imports / exports / dis / users
- tools/check_hooks.py LIBHTTP.PRX LIBSSL.PRX PAF.PRX  (run per firmware)
- tools/build_relocate.sh <pspdecompiler dir>, then `tools/relocate IN OUT`:
  apply relocations so disassembly shows real addresses (needs libexpat dev)
- prxtool `dis` uses python capstone if installed
- tools/prxlib.py, tools/nids.tsv

## TODO

Certificate verification and release tasks, with how to do them: TODO.md.

## Status, 2026-12-26 (tested on a PSP-1000)

- ABI 2 build works: TLS 1.3 handshakes, about 180-470 ms, no crash.
- Loads: pspdev.github.io, ppsspp.org, BBC, DuckDuckGo Lite, playstation.com.
- Fails: Wikipedia, error 80431066. No log of that attempt yet.
- Next: that log, certificate verification, less per-call tracing.
- Untested: suspend/resume, XPD installs, other models.

## First test

1. Restart the VSH, open the browser, visit an `https://` page.
2. Read `ms0:/seplugins/nftls/nftls.log`. `K` lines are the patcher, `U` the shim.

| Last thing in the log | Meaning |
|---|---|
| nothing | plugin not loaded |
| `patcher running` only | libhttp/libssl never seen (module names differ?) |
| `stub not (yet) linked` | stubs are not `j target` as assumed; note the word printed |
| `shim load failed 800200D9` | image too big for free memory: send size-report.txt and the log |
| `shim load failed XXXXXXXX` | see HANDOFF.md, "if the shim does not load" |
| `U PAF heap: no room` | the browser's own pool is exhausted |
| `U KIRK failed` | KIRK export not resolved on this setup |
| `U wolfSSL error N` | handshake problem, N is in wolfssl/error-ssl.h |
| `U up: TLSv1.3 ...` | it works |

## wolfSSL source

No longer vendored: tools/fetch_wolfssl.sh downloads v5.9.4-stable and checks
third_party/wolfssl.sha256. Offline copy for sessions without network:
WOLFSSL_URL=file://$PWD/ref/wolfssl-5.9.4-stable.tar.gz ./build.sh
