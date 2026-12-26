# TODO

Scope: TLS for NetFront on the PSP, plus the two small fixes already in
(libhttp header limit, encrypted-page dialogs, search provider). Page speed, out-of-memory pages,
gzip and disk cache are set aside.

## RSS over HTTPS (first)
- On the PSP: add an https feed, open it, refresh it, leave and re-enter RSS
  Channel, then open the browser. Also check an http feed still works.
- If it fails, send `nftls.log` and the exact message.
- Adding a feed from the browser and downloading enclosures are unchecked.

## 0. Release build and search leftovers
- `bash build.sh release`: builds, loads, browses, and writes no `nftls.log`.
- Search: non-English words, `&` and `#`, search again from the history, and a
  changed `search.txt`.

## 1. Finish checking the dialog patch on the PSP
Entering encryption is confirmed (types 3, 5, 9 in the log). Still open:
- Leave an encrypted page by link, back and redirect: no dialog, page loads,
  and the log shows types 4, 6, 10.
- A JavaScript confirm or new-window dialog still appears.
- With `keepwarn`, after a restart, the dialogs are back.

## 2. Finish testing refusal on the PSP
- Must fail with `U REFUSED`: wrong.host.badssl.com, self-signed.badssl.com,
  untrusted-root.badssl.com. (expired.badssl.com already does.)
- Set the clock back several years: good sites must fail with the date error.
- If HTTPS stops working after a failure, see HANDOFF.md, "Other open
  observation".

## 3. NetFront's certificate warning dialog
libhttp's verify callback is at 0x8f68, `(?, SSLCERT **certs, int count,
void *conn, int *out)`. Set the flag bits at conn +0x2c and call the callback at
+0x140, with certificates made by libssl's `SSLCERT_from_binary`. The flag bit
meanings still need reversing. Until then a bad certificate just fails.

## 4. Before a public release
- Publish binaries from `bash build.sh release` (no log of visited sites).
- Add the GPLv3 text as `LICENSE`.
- Delete `ref/`.
- `kernel/kirk.c`: mcidclan's copyright block still sits over the whole file,
  although only the kernel loader code is his. To be settled in kirk-rng.
- Refresh `assets/ca_bundle.der` from the current Mozilla list (the shim walks
  the DER file; no offset table is needed), and check wolfSSL for security
  releases.

## 5. Later
- Test suspend/resume with the browser open, XPD installs, POST, proxy,
  abort/back.
- Other models and firmware: run `tools/check_hooks.py` and
  `tools/uitest/run.py` on their modules, and compare the `hdr_patch` words in
  `kernel/main.c` with their libhttp. An unknown module is left unpatched and
  logged.
- Session resumption.
- Shrink the I/O thread stack once error paths have been measured (its free
  space is no longer logged).

## Done: certificate verification
How it works, for reference:

- **Chain:** `shared_ctx()` in `user/shim.c` loads the roots into one context
  (`trust_load` in `user/trust.c`) and sets `WOLFSSL_VERIFY_PEER`. It fails
  closed if no root loads. P-384 is enabled (`HAVE_ECC384`).
- **Host name:** `get_host()` reads it from libhttp's struct (+0x38), and
  `trust_set_host` calls `wolfSSL_check_domain_name`. An unreadable host or an
  IP address is refused.
- **Dates:** wolfSSL takes the time from the PSP clock through `nftls_time`.
- **Failure:** `handshake()` returns -1 with E_SSL, with no unverified retry.

Still not covered: revocation (CRL or OCSP), and NetFront itself is old and
unpatched.
