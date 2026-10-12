# Startup / registration — screen-by-screen owner review

Latest owner decision: the supplied onboarding ZIP and missing-screen V2 were approved, followed by explicit authorization to apply them in the app and check the result. Implementation and current evidence are in [the approved implementation report](mobile-onboarding-approved-implementation-2026-10-05.md). The earlier per-screen hold is superseded. The canonical logo and single unframed desktop phrase remain unchanged.

The numbered gallery and approval column below are a **historical pre-approval inventory**, not the current implementation or an active approval restriction. The current screen-by-screen mapping is in the implementation report. Native recovery presentation has since been adapted without changing its public FFI or security authority.

[Review gallery](../../target/mobile-registration-review-20261005/index.html) contains 21 numbered views: source reconstructions, **not Android screenshots or a proposed redesign**. English protected-ceremony strings are taken from current Android resources; native translation remains owner-deferred. Geometry/font/OS rendering is approximate. Dummy markers are deliberately not BIP39 words. No seed/Pass/private account data is read or captured. The approved phrase's actual physical screenshot remains separate historical evidence.

| Number | View / current source | Conditions / ownership | Approval |
| --- | --- | --- | --- |
| 01 | IdentityWelcomeSurface / StartupFrame | No authoritative local identity; create or restore action | Rejected; await owner specification |
| 02 | RecoveryActivity.renderCreateReview | Protected native draft; current FFI creates **12 words**, not 24 | Await owner specification |
| 03 | renderCreateChallenge | **3 challenges**, 4 options each; same presentation repeated with native-selected position/choices | Await owner specification |
| 04 | renderReady CREATE | Explicit encrypted-identity creation confirmation | Await owner specification |
| 05 | renderCommitting | Actual native commit / encrypted-vault read-back | Await owner specification |
| 06 | SecureRuntimeGate pending invitation | Native Pass metadata only; secret bearer remains native; not mandatory when no invitation pending | Await owner specification |
| 07 | SecureRuntimeGate unlock | Conditional lock/reopen; not an invented JS PIN ceremony | Await owner specification |
| 08 | SecureRuntimeGate Node form | Open local session, no pending invitation, disconnected/error | Await owner specification |
| 09 | Node authentication | Actual connectionState connecting | Await owner specification |
| 10 | Publish device keys | secureSyncState publishing_keys | Await owner specification |
| 11 | Directory synchronization | syncing_directory | Await owner specification |
| 12 | Encrypted history synchronization | syncing_history | Await owner specification |
| 13 | Live reconciliation | History synchronized but directory readiness not authoritative yet | Await owner specification |
| 14 | renderRestoreEntry | Alternative restore branch, 12 word positions, private custom input/suggestions/alphabet keyboard | Await owner specification |
| 15 | renderReady RESTORE | Verify/encrypt existing backup; cancellation never invalidates it | Await owner specification |
| 16 | renderFailed | Failed native commit; safe close | Await owner specification |
| 17 | Welcome failure/notice | PublicFailureCard and recovery notice; restart capability depends on actual reconciliation | Await owner specification |
| 18 | RuntimeBootstrap | Loading; after 10 seconds bounded unavailable copy and manual retry | Await owner specification |
| 19 | RuntimeError | Public failure card / safe retry; exact text depends on existing public code | Await owner specification |
| 20 | PrivacyCurtain | Immediate existing background/lock privacy override; approved motion may not delay clearing | Await owner specification; security behavior unchanged |
| 21 | ReadyEntrance | Only after native ready, one exact original desktop quote, fade into real directory | **USER APPROVED**, preserve |

Other actual variants reuse these views: wrong challenge word (`recovery_wrong_word` on 03), invalid imported phrase (`recovery_invalid_phrase` on 14), opening/closing local session, incomplete secure synchronization, cancellation or interrupted setup with known public recovery notices on 17, loading/failure code variants on 18/19. They do not introduce new UI-authoritative identities or timers for transport progress. Review also covers long text/error variants and required font scaling, not just the first screenshot.

Sources: `RecoveryActivity.kt:497–738`, `res/values/strings.xml`, `RecoveryPhraseGridView.kt`, `UniFfiRecoveryDraftAdapter.kt` → `veil-ffi/src/lib.rs:954–957`; JS welcome/runtime/ReadyEntrance and App startup gating. Read-only native audit only: no protocol/FFI/Kotlin ceremony changes.

The gallery's complete path is not 21 mandatory screens: create is 01→02→03 (3 questions)→04→05; restore substitutes 14→15. Invitation/connection states depend on current native authority, then the approved phrase and genuine directory. Preserve each step's actual purpose during redesign approval; do not hide recovery/trust/Pass outcomes for aesthetics.
