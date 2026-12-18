# Wave 2 Dedicated Code Review: K93Desk v1.3.0, k93beam-macos v1.3.0 & K93Reader v1.1.0

**Reviewer:** `@reviewer-apps` (Wave 2 Dedicated Application Code Reviewer)
**Scope:** Full audit of `k93-desk` (`K93Desk v1.3.0` + `host/k93beam-host/` `k93beam-macos v1.3.0`) and `k93-reader` (`K93Reader v1.1.0`) targeting Apple iPad 2 (`iPad2,4`, 32-bit `armv7`, iOS 8.4.1, 512 MB RAM, PowerVR SGX543MP2) and macOS 12+ (`x86_64` / `arm64`).
**Outcome:** **12 findings identified (1 Critical, 4 High, 5 Medium, 2 Low) — all 12 fixed directly in app code** with regression tests added, plus **1 Kit Gate 3 hardening item** escalated to `@reviewer-kit` (`loadViewIfNeeded` / `viewIfLoaded`). All rebuilds, host test suites, portable wire checks, and static/binary gates pass with **0 compiler warnings**.

---

## Executive Summary

| Severity | Found | Fixed | Deferred | Distribution |
| --- | ---: | ---: | ---: | --- |
| **Critical** | 1 | 1 | 0 | K93Reader (1) |
| **High** | 4 | 4 | 0 | K93Desk (2), k93beam-macos (1), K93Reader (1) |
| **Medium** | 5 | 5 | 0 | K93Desk (1), k93beam-macos (2), K93Reader (2) |
| **Low** | 2 | 2 | 0 | K93Desk (1), Cross-Repo Kit Gate (1, escalated & adopted by `@reviewer-kit`) |
| **Total** | **12** | **12** | **0** | **100% resolved and verified** |

---

## Detailed Findings & Fixes

### Critical

#### [CRIT-1] iOS 9.0+ `loadViewIfNeeded` Crash on iOS 8.4.1 in `K93SelfTest`
- **Component:** `k93-reader/src/app/K93SelfTest.m` (lines 6098, 6105)
- **Root Cause:** Test `9d-5` (`v1.1.0 K93TelemetryInspectorViewController & Diagnostics UI Wiring`) invoked `[diagVC loadViewIfNeeded]` and `[inspVC loadViewIfNeeded]`. `-[UIViewController loadViewIfNeeded]` was introduced in **iOS 9.0** (`NS_AVAILABLE_IOS(9_0)`). Running `--self-test` on real iPad 2 iOS 8.4.1 immediately throws `NSInvalidArgumentException: unrecognized selector sent to instance`. Neither `k93-reader/tests/run_host_tests.py` nor `k93-appliance-kit/scripts/k93_gates.py` Gate 3 previously checked for `loadViewIfNeeded` / `viewIfLoaded`.
- **Fix Applied:**
  - Replaced both calls in `k93-reader/src/app/K93SelfTest.m` with iOS 8-safe `(void)diagVC.view;` and `(void)inspVC.view;`.
  - Hardened `verify_zero_alert_ios8_api_gate()` in `k93-reader/tests/run_host_tests.py` to permanently ban `loadViewIfNeeded` and `viewIfLoaded` across `src/`.
  - Notified `@reviewer-kit` to add `loadViewIfNeeded|viewIfLoaded` to `k93-appliance-kit/scripts/k93_gates.py` Gate 3 (confirmed adopted).
  - Verified zero occurrences of `loadViewIfNeeded` or `viewIfLoaded` in both compiled Mach-O binaries (`K93Desk` and `K93Reader`).

---

### High

#### [HIGH-1] Use-After-Free on Memory Warning in `K93BeamBackend`
- **Component:** `k93-desk/src/backends/beam/K93BeamBackend.m` (lines 1635–1640) and `K93BeamProto.h` (line 620)
- **Root Cause:** `-[K93BeamBackend handleMemoryWarningTier:]` (called on the main thread) acquired `_clientAccessLock` and immediately called `k93_beam_client_trim_buffers(_client)`, which `free()`s `client->rx_buf` and `client->tile_buf`. However, the polling worker thread does not hold `_clientAccessLock` across `[self handlePacket:&pkt client:client]`, where `K93BeamPacketView` exposes direct non-owning pointers (`nal_data`, `pixels`, `pcm_data`) into `rx_buf` / `tile_buf`. A memory warning arriving mid-packet freed the active buffer underneath VideoToolbox/GLES/audio consumers.
- **Fix Applied:**
  - Added `_trimClientBuffersPending` guarded by `_stateLock` in `K93BeamBackend.m`.
  - When `_workerRunning` is `YES`, `handleMemoryWarningTier:` sets `_trimClientBuffersPending = YES` and defers `k93_beam_client_trim_buffers(client)` to the top of `runWorkerLoop` right before `k93_beam_client_poll()` (guaranteed safe with no live `K93BeamPacketView`). When `_workerRunning` is `NO`, trimming runs immediately.
  - Documented the single-poll-thread precondition on `k93_beam_client_trim_buffers` in `K93BeamProto.h`.

#### [HIGH-2] Concurrent `CGDisplayStream` / `VTCompressionSession` Teardown Race & Late `KEYFRAME_REQ` in `k93beam-macos`
- **Component:** `k93-desk/host/k93beam-host/k93beam_macos.m` (lines 1862–1883, 2497–2517, 2704–2745)
- **Root Cause:** In `-[K93MacSession runSession]` `cleanup:`, `_idleTimer` was cancelled asynchronously and `k93mac_stop_display_stream(self)` was called directly on the session thread while an already-running `k93mac_on_idle_timer` (`MODE_CTRL` reconfiguration) on `_encodeQueue` could concurrently call `k93mac_stop_display_stream` / `k93mac_start_display_stream`, racing on `_displayStream`, `_displayStreamStarted`, and ARC ivar `_streamStoppedSem` (risking double `CFRelease` or restarting capture after teardown). Additionally, `rxThread` was joined *after* draining `_encodeQueue`, allowing a late `KEYFRAME_REQ` packet to `dispatch_async` onto `_encodeQueue` after cleanup drain.
- **Fix Applied:**
  - Serialized `k93mac_stop_display_stream(self)` onto `_encodeQueue` via `dispatch_sync` in `cleanup:`, followed by a second `dispatch_sync(_encodeQueue, ...)` to drain any capture blocks queued prior to stop and invoke `k93mac_destroy_vt_session(self)`.
  - Re-checked `_stopFlag` inside `k93mac_on_idle_timer` before recreating VT or restarting `CGDisplayStream`.
  - Guarded `KEYFRAME_REQ` dispatch in `rxThread` with `if (!s->_stopFlag)` and added a final `dispatch_sync(_encodeQueue, ^{})` barrier *after* `pthread_join(rxThread, NULL)` before closing `_tlsCtx` / `_clientFd`.

#### [HIGH-3] Worker-Thread / `_ioQueue` `dealloc` ARC-Resurrection Crashes & Thread-Stack/Client Leaks Across All 5 K93Desk Backends
- **Component:**
  - `k93-desk/src/backends/beam/K93BeamBackend.m` (`dealloc`, `disconnect`)
  - `k93-desk/src/backends/moonlight/K93MoonlightBackend.m` (`dealloc`, `disconnect`)
  - `k93-desk/src/backends/rdp/K93RDPBackend.m` (`dealloc`, `disconnect`)
  - `k93-desk/src/backends/vnc/K93VNCBackend.m` (`dealloc`, `disconnect`)
  - `k93-desk/src/backends/rustdesk/K93RustDeskBackend.m` (`dealloc`, `disconnect`)
- **Root Cause:**
  - In `K93BeamBackend` and `K93MoonlightBackend`, if the last strong reference dropped on `_workerThread` after the worker loop exited, `dealloc` called `disconnect`, saw `pthread_equal(pthread_self(), _workerThread)`, skipped `pthread_detach(pthread_self())` (leaking a 512 KiB pthread stack) and in Beam skipped destroying `_client` (leaking Mbed TLS/socket state), and could invoke delegate callbacks while deallocating.
  - In `K93RDPBackend`, `K93VNCBackend`, and `K93RustDeskBackend`, `disconnect` captured strong `self` in a `dispatch_block_t` local variable (triggering ARC `objc_retainBlock` / `objc_retain(self)` during `-dealloc` — an ARC resurrection crash) and dispatched asynchronously to `_ioQueue` if `dealloc` ran on `_ioQueue`.
- **Fix Applied:**
  - Added `-disconnectFromDealloc:(BOOL)fromDealloc` across all 5 backends.
  - In `K93BeamBackend` and `K93MoonlightBackend`: when `fromDealloc && onWorkerThread`, detach the exiting worker thread via `pthread_detach(pthread_self())`, destroy `_client` (Beam), and suppress delegate notifications during `dealloc`.
  - In `K93RDPBackend`, `K93VNCBackend`, and `K93RustDeskBackend`: extracted `-cleanupClientOnIOQueue`; when `fromDealloc && onIOQueue`, execute inline with zero block retain; when `fromDealloc && !onIOQueue`, use `dispatch_sync(_ioQueue, ...)` with `__unsafe_unretained` `self` (strictly synchronous before `dealloc` returns).

#### [HIGH-4] Transient Keychain/Vault Read Failure Permanently Wipes Stored Credentials on Next Save (Both K93Desk & K93Reader OPDS)
- **Component:**
  - `k93-desk/src/core/K93DeskHostStore.h` & `K93DeskHostStore.c` (`k93_desk_host_store_load_file_with_secrets`, `k93_desk_host_store_save_file_with_secrets`)
  - `k93-reader/src/net/K93OPDSClient.m` (`decodeCatalogArray:migratedCount:`, `saveCatalogs:`, `updateCatalogAtIndex:`, `resetDefaultCatalogs`)
- **Root Cause:**
  - **K93Desk:** When loading a host referencing `"k93sec:<id>"`, if `cb->load_secret` failed transiently (`rc < 0`, e.g., locked Keychain), `h->credential_key` was scrubbed to `""`. On the next save (e.g., toggling TLS or editing another host), `k93_desk_host_store_save_file_with_secrets` saw `credential_key[0] == '\0'` and called `cb->delete_secret(cb->ctx, h->id)`, permanently wiping the user's password.
  - **K93Reader OPDS:** `decodeCatalogArray:migratedCount:` discarded `error:` from `stringForAccount:service:error:`; a transient read error left `cat.password = nil`, causing the next `saveCatalogs:` to call `deleteSecretForAccount:` and persist `hasPassword = @NO`. Additionally, editing a catalog URL in `updateCatalogAtIndex:` or calling `resetDefaultCatalogs` left old secret accounts orphaned in `K93SecretStore`.
- **Fix Applied:**
  - **K93Desk:** Added `preserved_secret_ids[K93_DESK_MAX_HOSTS][K93_DESK_HOST_ID_MAX]` to `K93DeskHostStore` (maintained in lockstep across `clear`, `upsert`, `remove`, and `clear_demo_hosts`). On transient `load_secret` failure (`lrc < 0`), the secret ref is preserved in `preserved_secret_ids[i]` while `credential_key` stays `""` (never sent as a live password). On save, unresolved refs are serialized back as `"credential_secret_id"` without calling `delete_secret`, while explicit clearing of a hydrated password still invokes `delete_secret`. Added full C99 regression coverage in `k93-desk/tests/test_desk_core.c`.
  - **K93Reader OPDS:** Added internal `hasUnresolvedStoredSecret` / `unresolvedSecretAccount` properties on `K93OPDSCatalog` (preserved across `copyWithZone:`), recorded when `hintedHasPass` is `YES` and `stringForAccount:error:` fails with a non-nil `NSError`. `saveCatalogs:` preserves `hasPassword = @YES` and `secretAccount` without calling `deleteSecretForAccount:`. Also cleaned up orphaned secret accounts when changing catalog URLs in `updateCatalogAtIndex:` or resetting catalogs in `resetDefaultCatalogs`.

---

### Medium

#### [MED-1] SecureTransport `SSLWrite` `errSSLWouldBlock` Flush Protocol Violation & `/tmp` Keychain Permissions TOCTOU in `k93beam-macos`
- **Component:** `k93-desk/host/k93beam-host/k93beam_macos.m` (lines 270–345, 977–1035)
- **Root Cause:**
  1. In `k93mac_tls_write_all_locked`, when `SSLWrite` returned `errSSLWouldBlock` with partial progress (`sent < len`), the retry iteration passed `(data + sent, len - sent)` instead of `(NULL, 0)` as required by Apple SecureTransport before submitting additional plaintext. Additionally, checking `s->_stopFlag` aborted graceful `BYE` frames during TLS teardown if `POLLOUT` briefly blocked.
  2. `k93mac_tls_identity_load` created `/tmp/k93beam_tls_<pid>_<4B>.keychain-db` directly in shared `/tmp` before `chmod(0600)`, leaving a brief permission/symlink window.
- **Fix Applied:**
  - Updated `k93mac_tls_write_all_locked` to strictly pass `(NULL, 0)` while `needFlush == true` until `SSLWrite` returns `noErr`, only advancing `sent` when `!needFlush`. Added `allowDuringStop` (with a bounded 500 ms flush timeout) so graceful `BYE` completes cleanly during shutdown.
  - Replaced direct `/tmp` file creation with an atomic `0700` directory via `mkdtemp("/tmp/k93beam_tls_XXXXXX")` containing `ident.keychain-db`, removed cleanly via `unlink` + `rmdir` in `k93mac_tls_identity_destroy`.

#### [MED-2] Still-4:4:4 Motion Abort Dead Code, Unconditional Completion Flag & `_inIdleMode` Lock Discipline in `k93beam-macos`
- **Component:** `k93-desk/host/k93beam-host/k93beam_macos.m` (lines 1573–1630, 1695–1785, 1901–1916, 2506–2530)
- **Root Cause:**
  1. `_motionGen` was only incremented on serial `_encodeQueue`, so the mid-sweep abort check inside `k93mac_send_still_444` (which also runs on `_encodeQueue`) could never fire while bands were transmitting.
  2. `k93mac_on_idle_timer` unconditionally set `_stillTileSent = true; _inIdleMode = true;` even when `k93mac_send_still_444` aborted early on motion, encode error, or TX failure.
  3. `_inIdleMode` was mutated under `_stateMu` by `rxThread` (`MODE_CTRL`), but read/written without `_stateMu` on `_encodeQueue`.
- **Fix Applied:**
  - Changed `k93mac_send_still_444` to return `bool` (`true` only when the complete height sweep transmitted cleanly without abort), setting `_stillTileSent = true` / `_inIdleMode = true` only on success.
  - Incremented `_motionGen` atomically on `_captureQueue` when `CGDisplayStreamUpdateGetRects(updateRef, kCGDisplayStreamUpdateDirtyRects, &dirtyCount)` reports `dirtyCount > 0`, enabling immediate inter-band abort when live desktop motion resumes.
  - Synchronized all `_inIdleMode` reads/writes under `_stateMu`.

#### [MED-3] Premature Switch to Incomplete GLES Still-4:4:4 Surface on Dropped or Backgrounded Final Band
- **Component:** `k93-desk/src/backends/beam/K93BeamBackend.m` (lines 1205–1285)
- **Root Cause:** When all 4 tile ring slots were in use (`slotIdx < 0`) as the final band arrived, the fallback branch dropped the upload yet still invoked `[self updateStill444Active:YES]`, switching the UI onto an incomplete GL texture. Likewise, on the main queue when `renderer.glesContext.backgrounded` was `YES`, the upload was skipped yet `updateStill444Active:YES` was still invoked.
- **Fix Applied:** Tracked `BOOL uploaded = NO;` on the main-queue upload block (set only after `renderer.textureID != 0` and `updateDirtyRect:pixels:stride:` ran), invoking `updateStill444Active:YES` and EMA/telemetry updates only when `stillCurrent && uploaded`. Restricted the `else` branch to headless mode (`renderer == nil`).

#### [MED-4] Telemetry Inspector Top Summary Card Clipped Behind Translucent `UINavigationBar` & Missing Modal Dismiss Button
- **Component:** `k93-reader/src/ui/K93DiagnosticsViewController.m` (lines 382–399)
- **Root Cause:** `K93DiagnosticsViewController` is hosted inside a `UINavigationController` (translucent bar by default) and pushes `K93TelemetryInspectorViewController`, which sets `automaticallyAdjustsScrollViewInsets = NO` with `topContentInset = 0.0f`. As a result, the top 44 pt of the Postmortem Summary card was clipped underneath the navigation bar. Additionally, the modal presentation fallback (when `self.navigationController == nil`) presented a navigation controller with no `Done` dismiss button.
- **Fix Applied:** Set `vc.edgesForExtendedLayout = UIRectEdgeNone;` in `openTelemetryInspector` so the inspector layout starts cleanly below the navigation bar, and wired a `UIBarButtonSystemItemDone` button calling `dismissPresentedTelemetryModal` in the modal fallback branch.

#### [MED-5] Telemetry URL Fallback Sanitizer Omitted `#fragment` Stripping
- **Component:** `k93-reader/src/core/K93ReaderTelemetry.m` (lines 112–132)
- **Root Cause:** When `NSURL` parsing failed, `+[K93ReaderTelemetry sanitizedURLSummary:]` stripped `?query` and `userinfo@`, but did not strip `#fragment` tokens (unlike `k93_secret_sanitize_url_for_log()` in `K93SecretKeyHelper.c`).
- **Fix Applied:** Routed `sanitizedURLSummary:` directly through `k93_secret_sanitize_url_for_log()` (and added `#` stripping to the conservative fallback path) so C99 and ObjC URL sanitization are unified. Added fragment-only and schemeless URL regression tests to `k93-reader/tests/test_reader_telemetry_secrets.c`.

---

### Low

#### [LOW-1] Coalesced GLES Present Dimension Sync on Mid-Burst Resize
- **Component:** `k93-desk/src/ui/K93DeskCanvasViewController.m` (lines 2528–2531)
- **Root Cause:** When multiple dirty rects were coalesced and `scheduleCoalescedGLESPresentForTargetSeq:` deferred redraw behind a newer upload that resized the GLES texture, the deferred block still wrote the earlier `fbw`/`fbh` parameters to `remoteWidth`/`remoteHeight`.
- **Fix Applied:** Preferred live `renderer.framebufferWidth` / `renderer.framebufferHeight` (clamped to valid K93Desk bounds) when presenting, falling back to `fbw`/`fbh`.

#### [LOW-2] Kit Gate 3 Coverage Gap for `loadViewIfNeeded` / `viewIfLoaded` (Escalated to `@reviewer-kit`)
- **Component:** `k93-appliance-kit/scripts/k93_gates.py` Gate 3 (`ios9_re`)
- **Root Cause:** `loadViewIfNeeded` and `viewIfLoaded` (iOS 9.0+ `UIViewController` APIs) were not listed in Gate 3, allowing `[CRIT-1]` to pass static checks.
- **Fix Applied:** Reported directly to `@reviewer-kit` on the swarm board (respecting strict file ownership), who confirmed adding `loadViewIfNeeded|viewIfLoaded` to Gate 3; also added to `k93-reader/tests/run_host_tests.py`.

---

## Verified Clean Invariants

The following checklist areas were exhaustively audited and verified clean across both repositories:
- **K93Beam RSS Leak & RTT Guarantee:** Verified bounded 4-slot tile staging ring reclamation (`<= 512 KiB` steady-state bands, oversized buffers auto-freed after upload), `VTCompressionSession` / `CVPixelBuffer` / `CMSampleBuffer` / `IOSurface` retain/release balance, `sendmsg` partial writes and `EAGAIN`/`EINTR` handling in `k93w_send_packet_fd`, PONG TX priority preemption (`_ctrlTxWaiting`) deadlock safety, and `k93_beam_client_poll` bounded allocations.
- **TLS-vs-Plaintext Mismatch & STARTTLS:** Verified `K93_DESK_PRESET_K93BEAM_LAN` defaults `tls_enabled = false`; verified `K93DeskErrorTLSMismatch` flows cleanly from `K93BeamProto.c` (`k93_beam_bytes_look_like_tls_record` / plaintext heuristic) -> `K93BeamBackend.m` -> `K93DeskSessionManager.m` -> `K93DeskCanvasViewController.m` 1-tap "Disable TLS & Retry" -> persisted in `K93DeskHostStore`; verified RDP NLA (`k93_stream_upgrade_tls`) and VNC VeNCrypt STARTTLS (`k93_stream_wait_readable`) have zero fd leaks, stalls, or security downgrades.
- **Secret Migration & Telemetry Redaction:** Verified non-destructive migration of K93Desk hosts and K93Reader OPDS/KOReader credentials with zero loss of user books, `.dicts/`, `.fonts/`, `library.sqlite`, or saved hosts; verified `"k93sec:..."` tokens are always scrubbed from live credential fields before connect; verified OPDS passwords, KOReader `x-auth-key` hashes, Basic Auth headers, and session tokens are redacted from all Telemetry JSONL logs and `/api/telemetry/*` responses.
- **K93WiFiServer & Reader Selective Kit Link ABI:** Verified Host allowlist, CSRF/Origin checks, PIN rate limiting, and path traversal protection on `/api/telemetry/*` (read-only `GET`, strict session ID regex validation in `K93TelemetryCore.c`). Verified 100% runtime selector & enum ABI compatibility between `libK93KitBase.a` (`K93TelemetryInspectorViewController`, `K93TelemetryRecorder`) and K93Reader's local `K93Theme`, `K93OverlayViewController`, `K93AlertSheetController`, `K93MenuSheetController`, `K93ToastView`, and `K93MemoryCoordinator`.
- **iOS 8.4.1 / `armv7` Silicon Invariants & Privacy:** Zero `UIAlertController`, zero `UIVisualEffectView`, zero `UIPickerView`, zero iOS 9+ APIs (`loadViewIfNeeded`/`viewIfLoaded`), zero compiler warnings, and zero Gate 7 privacy violations across all source files, binaries, and this report.

---

## Verification Results

All builds and test runs were executed cleanly under `flock /tmp/k93-kit-build.lock` (`-j2` max):

1. **`k93-desk` (`K93Desk v1.3.0` + `k93beam-macos v1.3.0`)**
   - `make clean && make -j2 deb`: **PASS** (`-Wall -Wextra -Werror`, **0 warnings**; `K93Desk` 2.7 MB `armv7` binary, `org.olekkut.k93desk_1.3.0_iphoneos-arm.deb` 1.4 MB).
   - `tests/run_host_tests.py --require-binary`: **PASS** (clang + gcc `-std=c99 -Wall -Wextra -Werror`: `test_desk_core` 267/267, `test_moonlight` 64/64, `test_rdp` 68/68, `test_vnc_rustdesk` 188/188, `test_beam` 73/73; `k93beam_host.py --self-check` PASS; `k93_gates.py --require-binary` **10/10 PASS**).
   - `host/k93beam-host` `HOST_CC=clang check-wire` & `HOST_CC=gcc check-wire`: **PASS** (**0 warnings** on both compilers; `test_wire` + `k93beam_host.py --self-check` PASS).
2. **`k93-reader` (`K93Reader v1.1.0`)**
   - `make clean && make -j2 deb`: **PASS** (`-Wall -Wextra`, **0 compiler warnings**; `K93Reader` 5.3 MB `armv7` binary, `org.olekkut.k93reader_1.1.0_iphoneos-arm.deb` 3.2 MB).
   - `tests/run_host_tests.py`: **PASS** (**37/37 host test suites PASS**, **10/10 static gates PASS**, **0 warnings**, including clang + gcc C99 cross-checks and strengthened `loadViewIfNeeded|viewIfLoaded` iOS 8 API gate).
3. **Post-Report Gate 7 & Binary Verification:** Re-verified `k93_gates.py --require-binary` on `k93-desk` after creating `CODE_REVIEW_V130_APPS.md` (**10/10 PASS**, including Gate 7 Privacy Gate).
