# Fix: per-connection GnuTLS credentials leak on OSP scanner polling

**Affected:** gvm-libs `util/serverutils.c` + `osp/osp.c` (observed on v23.2.2, bundled
with gvmd 26.29.0).
**Branch:** `fix/osp-tls-credentials-leak`
**Severity:** slow but unbounded memory leak that exhausts host RAM over days on
busy multi-tenant managers; here it crashed gvmd (SIGABRT) repeatedly and once
filled a 32 GB host to the point of an I/O-livelock freeze.

---

## Symptoms observed in production

- gvmd scan-handler worker processes (the double-forked children that run
  `handle_osp_scan`, one per running scan) grew their RSS steadily at
  **~130 MB/h**, reaching multiple GB, never releasing it.
- The growth was **pure anonymous heap** (`Private_Dirty`/`Anonymous` climbed)
  while the process's **file-descriptor and socket counts stayed flat** — so it
  was *not* a leaked socket/connection, it was leaked *heap*.
- The rate was **steady and independent of result volume** — it tracked the
  number of OSP **polls**, not the number of findings.
- Periodically a worker aborted (`SIGABRT`, gvmd core dump), which freed the
  memory and reset the climb (an involuntary, ungraceful "recycle").

## Root cause

Every OSP poll, gvmd opens and closes **three** TLS connections to the scanner
(progress fetch + full-report fetch + status fetch — see `update_osp_scan` in
gvmd's `manage_osp.c`). Each connection is opened via:

```
osp_connection_new()                       (gvm-libs osp/osp.c)
  -> gvm_server_open_with_cert()           (gvm-libs util/serverutils.c)
     -> gvm_server_open_verify()           (the actual implementation)
        -> gvm_server_new_mem(..., &credentials)   // allocates + parses
                                                    // CA + client cert + key
```

`gvm_server_open_verify()` **deliberately leaked** the GnuTLS certificate
credentials on the success path. The original code even documented it:

```c
/** @warning On success we are leaking the credentials. We can't free
    them because the session only makes a shallow copy. */
```

The reasoning is correct — `gnutls_credentials_set()` stores only a *shallow*
reference, so the credentials must outlive the session and can't be freed during
`open`. But the `credentials` handle was a **local variable** that was discarded
when the function returned, so nothing downstream could ever free it:

- `struct osp_connection` (osp/osp.c) stored only `session, socket, host, port`
  — **no credentials field**, so the connection could not track them.
- `osp_connection_close()` called `gvm_server_close(socket, session)`, which is
  `gvm_server_free(socket, session, NULL)` — it passes **NULL** for credentials,
  so `gnutls_certificate_free_credentials()` was never called.

**Result:** every successful TLS OSP connection permanently leaked one
`gnutls_certificate_credentials_t` holding the parsed CA cert, client cert and
private key.

### Why it matched the numbers

3 connections/poll × one poll/5 s ≈ **2,160 leaked credential blobs per hour**.
A credentials object with a parsed CA + client cert chain + private key is on the
order of tens of KB, so ≈ `2160 × ~60 KB ≈ ~130 MB/h` — matching the measured
rate, with the socket fd correctly closed (matching the flat fd count).

### Why it is specific to remote-sensor (TLS) deployments

The leak only happens on the **cert/TLS** branch of `osp_connection_new`. A
**local unix-socket** scanner (`host[0] == '/'`) takes a plain socket with no
credentials and does **not** leak. Deployments that manage many **remote OSP
sensors over TLS**, polling continuously, hit the leaking path on every poll of
every tenant's scan, so the leak scales with the number of sensors and their
scan activity. This also explains why upgrading gvmd (26.21 → 26.29) did not
help: the bug is in gvm-libs, untouched by the gvmd version bump.

## The fix

Thread the credentials handle out of the connect call, store it on the
connection, and free it on close. The existing `gvm_server_free(socket, session,
credentials)` already frees credentials correctly when given a non-NULL handle —
OSP simply never gave it one.

### `util/serverutils.c`

- Renamed the implementation to a private `gvm_server_open_verify_internal()`
  that takes an extra `gnutls_certificate_credentials_t *credentials_out`. On
  success it sets `*credentials_out = credentials` (ownership transferred to the
  caller); when `credentials_out` is `NULL` the legacy leaky behaviour is kept,
  so existing callers are unchanged.
- Kept the public `gvm_server_open_verify()` and `gvm_server_open_with_cert()`
  as thin wrappers passing `NULL` — **no public signature changes**.
- Added a new public function **`gvm_server_open_with_cert_credentials()`** that
  passes through the credentials handle.
- Also fixed a secondary leak on the `verify`-failure path, which previously
  returned without `gnutls_deinit()` / `gnutls_certificate_free_credentials()`.

### `util/serverutils.h`

- Declared `gvm_server_open_with_cert_credentials()`.

### `osp/osp.c`

- Added a `gnutls_certificate_credentials_t credentials;` field to
  `struct osp_connection` (zeroed by `g_malloc0`, so it stays `NULL` for unix
  sockets).
- `osp_connection_new()` now calls `gvm_server_open_with_cert_credentials()`,
  capturing the handle into `connection->credentials`.
- `osp_connection_close()` now calls
  `gvm_server_free(socket, session, connection->credentials)` for TLS
  connections, which frees the credentials. The unix-socket path is unchanged.

Net effect: the credentials live exactly as long as the session and are freed
when the connection is closed. The unbounded per-poll leak becomes zero.

## Verifying the fix

1. Build gvm-libs from this branch and rebuild gvmd against it (or build a
   patched container image).
2. Run a scan against a remote OSP sensor over TLS and watch the scan-handler
   worker:
   - `Private_Dirty`/`Anonymous` in `/proc/<pid>/smaps_rollup` should stay flat
     across polls instead of climbing ~130 MB/h.
   - Host `mem_used_percent` should no longer ramp during active scanning.
3. No more periodic gvmd `SIGABRT` core dumps from memory pressure.

## Upstream

This is a genuine upstream bug (the `@warning` shows it was known). The change is
backward compatible (no public signatures changed; one function added) and is a
good candidate for a PR to greenbone/gvm-libs.
