# TODO: making the connection reasonably safe

Today `user/shim.c` uses `WOLFSSL_VERIFY_NONE`: any certificate is accepted.
Items 1 to 4 belong in one change. None of this is implemented or tested.

## 1. Check the certificate chain

- Add `#define HAVE_ECC384` first (see item 5), or many good chains will fail.
- `assets/ca_bundle.der` is 119 concatenated DER roots; `assets/ca_bundle.h`
  has the offset of each (names start with `LINKS2_`).
- Have `build.sh` copy the bundle into `dist/seplugins/nftls/`. The shim reads it
  from `g_mail->dir`, so it does not enlarge the module.
- Load each root with `wolfSSL_CTX_load_verify_buffer(ctx, der + off[i],
  off[i + 1] - off[i], WOLFSSL_FILETYPE_ASN1)`, then use
  `WOLFSSL_VERIFY_PEER` in place of `WOLFSSL_VERIFY_NONE`.
- The shim makes one `WOLFSSL_CTX` per connection. Loading 119 roots into each
  will probably cost too much time and memory. Keep one shared context, and
  create and free all SSL objects under `g_hs_lock`, because wolfSSL is built
  `SINGLE_THREADED`. Log free memory before and after loading.
- Fail if the bundle is missing or a load leaves no roots.

## 2. Check the host name

- `get_host()` already reads it from libhttp's struct (`CONN_HOST`, +0x38).
- Call `wolfSSL_check_domain_name(ssl, host)` before `wolfSSL_connect`.
- If the host cannot be read, fail the handshake.
- IP address URLs need IP SAN matching (`WOLFSSL_IP_ALT_NAME`); until that is
  tested, fail them.

## 3. Check the dates

- wolfSSL already gets the time through `XTIME` (`user/wolf_hooks.h`,
  `nftls_time`). Confirm it returns UTC from the PSP clock.
- Log `ASN_BEFORE_DATE_E` / `ASN_AFTER_DATE_E` as "check the PSP's date".

## 4. Fail properly

- On any verify error, `handshake()` returns -1 with `s->err = E_SSL` and leaves
  `CONN_TLS_UP` unset. Log the wolfSSL error number.
- Never retry without verification.
- Later, NetFront's own warning dialog: libhttp's verify callback is at 0x8f68,
  `(?, SSLCERT **certs, int count, void *conn, int *out)`. Set the flag bits at
  conn +0x2c and call the callback at +0x140, with certificates made by libssl's
  `SSLCERT_from_binary`. The flag bit meanings still need reversing.

## 5. Common certificate types

- P-384 is off in `wolfcfg/user_settings.h` (checked with the preprocessor),
  although `shim.c` lists `SECP384R1` among its groups. Add `HAVE_ECC384`.
- Compare module size in `dist/size-report.txt` before and after.

## 6. Test on the PSP

- Must load: the sites in HANDOFF.md, over both RSA and ECDSA chains.
- Must fail: expired.badssl.com, wrong.host.badssl.com,
  self-signed.badssl.com, untrusted-root.badssl.com.
- Set the PSP clock back several years: good sites must fail with the date error.
- Open several pages in a row and watch free memory.

## 7. Before a public release

- Logging opt-in: only write `nftls.log` if a file named `log` exists in the
  plugin folder (`klog` in `kernel/main.c`, `shim_log` and `shim_mark` in
  `user/main.c`). The log records every host visited.
- Refresh the CA bundle and its offsets from the current Mozilla list, and check
  wolfSSL for security releases.

## Still not covered afterwards

No revocation checking (CRL or OCSP), and NetFront itself is old and unpatched.
