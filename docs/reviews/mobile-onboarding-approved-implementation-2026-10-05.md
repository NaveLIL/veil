# Approved onboarding implementation — 2026-10-05

Status: approved references applied; automatic and exact-artifact device evidence recorded below. This is not `DESIGN12_COMPLETE` or `MOBILE_DESKTOP_PARITY_COMPLETE`.

## Approval and scope

The owner supplied `veil-onboarding-design.zip`, approved missing-screen V2 (10–12, 16–18/18a), and explicitly authorized application in the app and subsequent checking. That supersedes the earlier per-screen implementation hold. The canonical Phase Shift mark and the already-approved single unframed desktop quote are retained. The ZIP's 24-word creation example is adjusted to the actual current native contract: **12 words, 3 challenges, 4 options each**. Reference images are design evidence, not Android verification.

## Implementation

| Screens | Current presentation |
| --- | --- |
| 01 | Shared welcome: canonical hero, wordmark, compact RU/EN selector, fixed actions. |
| 02 | Protected phrase grid, hide/show, acknowledgement before checking; fixed native footer. |
| 03 | Native question/progress and four protected choices; selection followed by explicit confirmation calls the existing native operation. No phrase or selected word crosses into JS. |
| 04/15 | Compact actual setup facts, expandable explanation, existing create/restore commit command. |
| 05 | Actual native commit/read-back with one indeterminate arc and centered waiting island. |
| 06–09 | Existing invitation, lock, origin and authentication gates in shared presentation; native authority is unchanged. |
| 10–13 | Actual native synchronization phases; one pending arc and common waiting island. No percentage, timeout success or artificial sequence. |
| 14 | Native-only input and suggestions; fixed private keyboard, adaptive >=48dp keys, four reserved choice slots when suggestions are shown. Empty input uses the approved hint. |
| 16 | Horizontally centered failure state; existing safe Close/reconciliation only. |
| 17 | Compact setup-review screen, existing recovery warning and restart block, instead of repeating the welcome hero. |
| 18/18a | Existing bounded bootstrap: pending initially, manual recovery after ten seconds; no timer-driven account readiness. |
| 19 | Public reviewed failure copy, safe retry, public code; no raw native exception. |
| 20 | Immediate existing privacy curtain with canonical mark; no delayed clearing. |
| 21 | Existing single unframed desktop quote and ready entrance unchanged. |

Common public geometry: 24dp horizontal insets, 16dp island radius, 52dp minimum primary action, 64dp minimum waiting island, centered 16sp status without a bullet. Text scales and wraps naturally; large content scrolls while actions remain outside the body. The original 100% physical check found a clipped Russian restore-label second line; vertical text shrinking was removed and the exact final artifact is checked again.

`StartupFrame`, `StartupVisuals`, `startupTokens` and `RuntimeStartupSurface` own public presentation. `OnboardingScreen` remains the command/store host. Runtime gate capabilities and authenticated readiness remain in existing native/presenter/store code. Protected Android views stay under the existing recovery Activity, controller, wipe generation, foreground gate and journal. `RecoveryFlowController.challengeProgress()` is only a read-only internal UI projection; no public FFI, bridge, crypto, transport, storage format or server operation was added.

## Motion and safety boundaries

Ordinary stage entrance is 260ms, cubic(.22,1,.36,1), 24dp with native-driver JS motion / Android ViewPropertyAnimator. Native input updates do not replay entrance per letter. The pending arc stops on detach/unmount. Reduce Motion skips public decorative motion; protected native motion follows Android animator settings. Existing privacy loss/lock paths wipe immediately; outgoing secret views are not retained for an animated exit.

The existing protected Back contract cancels a creation challenge/ready draft; it does not rewind to the saved phrase. The UI provides an inline cancel confirmation and preserves that contract. The reference's return-to-phrase behavior is **not implemented by inventing a native method**.

Native recovery EN/RU resources follow Android locale. The existing JS language preference remains device-local presentation state; it does not silently become a new native locale/identity contract. The app-only Reduce Motion preference similarly is not a new protected-native settings API. These are explicit platform/presentation limitations.

## Evidence

Final [build receipt](evidence/approved-onboarding-2026-10-05/build-receipt.json) and [device summary](evidence/approved-onboarding-2026-10-05/device-summary.json): base commit `ac5229522a4d482fa3382050008211bd70edbc82`, local uncommitted mobile source snapshot `ffb0f6db3cba0776b721b8a7dd06ba554501f6e88c61e2978fa294ffe56f5a45`. Both APKs use local version code `2026100514`; the existing tester key is unchanged. Production certificate separation is not provisioned and is not claimed. No commit, push or publication occurred.

| Artifact | Version | SHA-256 | Evidence |
| --- | --- | --- | --- |
| Account tester | `0.1.0-tester.20261005.onboarding.1` | `ccf11cabcc0149c269bd51b1a9a646a8a666215f8b237525a3686b47fcc1f22a` | [Strict verifier](evidence/approved-onboarding-2026-10-05/account-apk-verifier.json); installed package APK was pulled and hashed to confirm equality. |
| Isolated preview | `0.1.0-design.20261005.onboarding.1` | `2d4f51f63ab902b179e3f85c596120e6b616bc5952bc38188fa4562876341652` | [Strict verifier](evidence/approved-onboarding-2026-10-05/design-apk-verifier.json); installed hash equals artifact hash. |

Frozen APKs, source-file manifest and public fixture screenshots: `target/mobile-onboarding-implementation-20261005/ffb0f6db3cba0776/`. These are local artifacts, not uploaded releases. Earlier hashes and screenshots are historical and do not establish checks of the final APKs.

**VERIFIED AUTOMATICALLY:** 441 Jest tests / 70 suites (all preceding tests retained plus meaningful bootstrap, pending cleanup, status layout and language-command separation tests); TypeScript; ESLint; preview isolation; conversation boundaries/cycles; localization and public UniFFI guards; production JS verifier; 63 tester-verifier tests. Native recovery JVM suite: 95 tests / 9 suites, zero errors/failures, in both debug and release. Strict APK and installation evidence must be bound to final hashes below.

Existing Gradle deprecations/path-check warnings, platform/API warnings, JKS-format, LF/CRLF and NO_COLOR warnings remain visible in logs. A first native test invocation lacked ANDROID_HOME; a subsequent compile found two presentation callbacks missing their action argument. Both were corrected, and successful fresh runs were recorded. The initial device probe used an obsolete fixture-route label; the failed evidence was retained and the plan corrected. An interim TalkBack plan waited only 500ms after an 800ms exit fade and failed to find the next control; the corrected 1600ms wait passed, with no animation change. A repeated verifier output path was refused with `EVIDENCE_EXISTS`; a fresh path preserved the earlier receipt and passed.

**VERIFIED ON DEVICE, account:** authorized USB SM-S911B, Android 16, 1080x2340 / 480dpi. In-place installation retained the enrolled identity. At 18:10 UTC the final account APK cold-started to the honest locked gate; its normal public unlock action led to the actual directory with no public error. At 18:15 UTC returning from the preview required explicit session reopening, then returned to the genuine directory. Only whitelisted public state labels/codes were retained; no message, recovery material, PIN, Pass or account screenshot was captured. Metro 8081/8082 had no listening server and ADB reverse was empty. Android's activity-launch time is not an account-ready performance benchmark.

**VERIFIED ON DEVICE, isolated shared presentation:** deterministic welcome RU/EN, language selection, explicit create-preview action, approved quote and Back were exercised at 100/130/150/200% Android font scale on the exact final preview APK. Public screenshot inspection confirms the full restore label and adaptive layout. At 200%, the body scrolls while actions stay fixed; an additional scroll check on the preceding APK (identical public presentation) exposed the full body copy. The original 1.0 font scale was restored. This does not establish protected native creation/restoration font behavior.

The actual Samsung TalkBack service was bound with touch exploration enabled. Instrumented public-fixture accessibility focus and activation of Create identity / Continue / Back completed; the quote waits for explicit Continue. This is a real service/device check, **not a full human spoken-navigation or protected-native accessibility audit**. Original accessibility services were restored. With Android motion scales set to zero, the final fixture skipped the decorative quote, showed the completion state and returned normally; all three original 1.0 motion scales were restored. These checks do not prove frame smoothness or cover every account route.

**VERIFIED BY SOURCE INSPECTION:** pending presentation is selected by the existing authoritative native session/connection/synchronization fields; no timer promotes readiness. Native protected views retain capture protection, private input, autofill/content-capture exclusions, generation guards and immediate wiping. The protected phrase/challenge accessibility policy remains unchanged. No desktop/core/FFI/server source was changed. Native protected resources follow Android locale and motion settings as described above.

**USER VERIFIED:** the ZIP design direction, missing-screen V2 and single desktop phrase were approved before this implementation. No fresh owner acceptance of the installed final UI or full interoperability is inferred.

**DEMO ONLY:** preview welcome/quote fixture never creates an account, loads a real recovery phrase or simulates authenticated synchronization. Actual account and native registration flows remain separate from the fixture.

**BLOCKED / NOT VERIFIED:** actual creation/restoration secret screens cannot be exercised over an already-enrolled identity without an approved fresh test installation/device. The existing account is retained. Protected capture policy is not disabled. A public fixture or JVM test is not a real enrollment test; native layout/font/TalkBack and real Direct compatibility are not inferred from it.

The next onboarding verification is a protected create/restore pass on a fresh authorized test installation, with the owner entering and retaining secrets locally. Fresh desktop/mobile Direct, all-route accessibility and release frame profiling remain separate product gates. No new contract or account reset was used to make those gates appear complete.

The owner subsequently provided both USB phones for unattended testing. The SM-S948B (Android 17) was updated in place to the same final tester APK, with maintained certificate and installed hash confirmed. Both phones already contain enrolled identities, so this does not provide a disposable protected create/restore installation. [Current two-phone account pass](mobile-two-phone-product-pass-2026-10-06.md) records public routes, 100/130/150/200% font, real bound TalkBack, normal/Reduced Motion gestures, session/lifecycle, network finding and standalone release measurements. These observations supersede the earlier second-device-pending note; protected ceremony and fresh Direct gates remain open.
