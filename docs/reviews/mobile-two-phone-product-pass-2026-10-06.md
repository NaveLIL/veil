# Veil — two-phone account product pass

Local session date: 2026-10-06 (Asia/Yekaterinburg). Receipts use UTC 2026-10-05. This report updates physical evidence, not the product definition of done. **DESIGN12_COMPLETE=false; MOBILE_DESKTOP_PARITY_COMPLETE=false.**

## Artifact and authority

The owner authorized both USB phones for unattended testing. Both were already enrolled. Their identities were retained; no account reset, new invitation, protected-secret input, personal conversation inspection or capture-policy relaxation was used.

Base commit: `ac5229522a4d482fa3382050008211bd70edbc82`, branch `ce/mobile-design12-20261005`. Tested mobile source snapshot: `ffb0f6db3cba0776b721b8a7dd06ba554501f6e88c61e2978fa294ffe56f5a45`, including the approved onboarding implementation. No application source was changed during this device pass. Documents and external test tooling were updated; no commit, push or publication occurred.

Actual account APK: `io.veil.mobile.tester`, `0.1.0-tester.20261005.onboarding.1`, version code `2026100514`, SHA-256 `ccf11cabcc0149c269bd51b1a9a646a8a666215f8b237525a3686b47fcc1f22a`. Both installed APKs match this hash. The existing tester certificate is unchanged. The second phone received an ordinary in-place update; see [installation receipt](evidence/account-two-phones-2026-10-05/second-tester-install-final.json). Production signing is neither provisioned nor changed.

| Phone | Android / display | Tested account state | Limit |
| --- | --- | --- | --- |
| SM-S911B, `phone-a`, USB server 5037 | Android 16, 1080×2340, 480dpi, 360dp width | Genuine directory, zero Direct conversations | Empty state is real; no invented conversations |
| SM-S948B, `phone-b`, USB server 5038 | Android 17, 1440×3120, 600dpi, 384dp width | Genuine directory, two existing Direct conversations | Not designated synthetic test peers; their names/history were not inspected or recorded |

Metro 8081/8082 had no listening server; device ADB reverse mappings were empty during release measurements. Account launches, normal unlock and public routes ran from the bundled release. The presence of two phones is not evidence of two-way Direct exchange or same-account linking.

## VERIFIED ON DEVICE — public account routes

Both phones completed Home → floating profile → Settings and all eight real sections: account/recovery facts, devices, privacy, notifications, appearance, Node/connection, storage, About/diagnostics. System Back returned from details to Settings. The visible Appearance Back also returned to Settings. Grip dismissal returned to Home. Unsupported settings remained unavailable; no protected account-removal or server-profile operation was fabricated.

- [SM-S911B routes](evidence/account-two-phones-2026-10-05/account-routes-phone-a-1791225291733.json).
- [SM-S948B routes](evidence/account-two-phones-2026-10-05/account-routes-phone-b-1791225301898.json).

Contacts empty/input/keyboard and Back were exercised on both. On the second phone, the exact synthetic username `veil_test_missing_20261005` was submitted through the actual native lookup and produced the genuine not-found state. [Native not-found receipt](evidence/account-two-phones-2026-10-05/account-public-probe-phone-b-1791225559830.json). This is not a found-result/create-Direct pass. An initial helper incorrectly requested accessibility focus outside TalkBack; the failed receipt is retained and not counted.

### Font scale and touch targets

Both phones passed separate 100%, 130%, 150% and 200% traversals of Home, profile, Settings, Appearance, About and Contacts. Public actions remained reachable through normal scrolling; the inspected enabled button bounds met 48dp minimum targets. Font scaling was not disabled, and the original 1.0 scale was restored.

- [SM-S911B font matrix](evidence/account-two-phones-2026-10-05/account-font-phone-a-1791226075534.json).
- [SM-S948B font matrix](evidence/account-two-phones-2026-10-05/account-font-phone-b-1791226060596.json).

Evidence is public accessibility geometry/traversal. Account screenshots were not taken. It does not establish every visual overlap, conversation/composer layout, native secret-screen typography, cutout/orientation or three-button navigation. An early test expected the profile tab on every reopening, despite the existing retained Settings tab; the test setup was normalized without changing the app.

### English public-route font follow-up

The original four-scale account matrix used Russian labels; changing language during the appearance cold-start pass did not establish four-scale English coverage. A separate **VERIFIED ON DEVICE** run on SM-S911B switched the existing public language control to English, then traversed actual Home/profile/Settings/Appearance/About/Contacts at **100/130/150/200%**. Each scale recorded 13 inspected enabled buttons meeting 48dp. English headings and empty-contact state were asserted in the captured whitelisted public trees, rather than inferred from localization source.

- [English four-scale receipt](evidence/account-two-phones-2026-10-05/account-font-en-phone-a-1791232273462.json).
- [Language/font restoration receipt](evidence/account-two-phones-2026-10-05/account-english-validation-1791232320567.json).

The original Russian preference and 1.0 font scale were restored. Theme, wallpaper, dim/blur and enrolled identity were untouched; no application source changed. This adds English public-route traversal/geometry on the same final tester artifact, not full visual clipping, native-secret typography, message/composer fonts or English coverage on the locked second phone.

### Compact display configuration follow-up

On the retained SM-S911B, an explicit temporary Android `wm size` override changed the effective area to **320×568 dp** (960×1704 pixels at the original 480dpi). This is a configured physical Samsung, not another small handset or emulator. The same real account traversal passed separately at **100/130/150/200%**, covering Home/profile/Settings/Appearance/About/Contacts and parent Back. Each pass recorded 13 inspected enabled-button bounds meeting 48dp. No application source or global typography was reduced.

- [Configuration/restoration receipt](evidence/account-two-phones-2026-10-05/account-small-display-1791230317289.json).
- [Four-scale traversal and target geometry](evidence/account-two-phones-2026-10-05/account-font-phone-a-1791230316818.json).

The original 1080×2340 display, 480dpi density and 1.0 font scale were verified after restoration. Coverage remains public traversal/geometry; it does not prove every text line is visually unclipped, conversation/native-secret layout, orientation, IME with a draft or three-button navigation. Existing accounts and wallpaper were preserved.

The follow-up cleanup helper initially treated absent-probe `pm path` exit 1 as failure. Its first package-list replacement also emitted Android permission errors for protected profiles because it did not specify the user. It was narrowed to exact own-probe package checks under `--user 0`; the final clean checks confirmed both probes absent and original settings on [SM-S911B](evidence/account-two-phones-2026-10-05/account-cleanup-phone-a-1791230409501.json) and [SM-S948B](evidence/account-two-phones-2026-10-05/account-cleanup-phone-b-1791230409104.json). No protected-profile access, permission bypass or account uninstall was performed. This was external test-tool correction, not an application fix.

### Actual TalkBack

The real installed TalkBack service was bound with touch exploration enabled on both phones. Instrumented accessibility focus/activation covered profile entry, Settings, Appearance/language, nested Back, devices, grip dismissal and Contacts input/Back. The profile modal hid background Search controls. After dismissal, focus returned to the Messages heading; the grip supplied a gesture-independent activation equivalent.

- [Samsung service on Android 16](evidence/account-two-phones-2026-10-05/account-public-probe-phone-a-1791225543447.json), 23 steps.
- [Google service on Android 17](evidence/account-two-phones-2026-10-05/account-public-probe-phone-b-1791226554173.json), 25 steps including ordinary return from TalkBack training through the real account gate.

The Samsung package on the second phone did not expose a TalkBack service; its actual Google component was selected after querying installed services. Failed wrong-service/training-foreground attempts remain in evidence. Original accessibility settings were restored. **This is a real bound-service/device check, not a complete human spoken-navigation or message-action/secret-ceremony audit.**

An additional English account pass on SM-S911B completed **25 operations** with the real Samsung TalkBack bound and touch exploration enabled. It covered profile entry, Settings, Appearance/language, Devices, nested Back, grip activation, Contacts, username focus and visible Back. All **11 requested focus targets** were checked against actual focused nodes, including the combined English settings-row labels. Background Search was hidden while the profile was open. [Bound-service device receipt](evidence/account-two-phones-2026-10-05/account-public-probe-phone-a-1791232407836.json), [restoration receipt](evidence/account-two-phones-2026-10-05/account-english-talkback-1791232444764.json), [font/focus/containment assertions](evidence/account-two-phones-2026-10-05/account-english-assertions-1791232480033.json).

After grip activation, the first post-close tree had no retained focused node; the next state observation showed focus on the public Messages navigation element **before any further focus action**. This establishes a bounded return to a reasonable public destination, not an instantaneous focus return or focus on the exact profile trigger. It is neither a human spoken audit nor native-message/secret-screen coverage. Original Russian language, 1.0 font and the owner's existing non-TalkBack accessibility service were restored; the temporary account probe was removed in [final cleanup](evidence/account-two-phones-2026-10-05/account-cleanup-phone-a-1791232482361.json). No application patch, theme/wallpaper change or identity reset occurred.

### Sheets and Reduce Motion

Both phones completed short swipe cancel (30dp), half swipe cancel (60dp), down/reverse cancel, completed downward dismissal, grip close/reopen, ordinary Back and Back during entry. These were actual injected Android gestures against the public grip, with bounded checks for the next real control. The same 20-step sequence passed with all three Android motion scales set to zero. Original scales were restored.

- SM-S911B: [normal](evidence/account-two-phones-2026-10-05/account-public-probe-phone-a-1791226898290.json), [reduced](evidence/account-two-phones-2026-10-05/account-public-probe-phone-a-1791226972093.json).
- SM-S948B: [normal](evidence/account-two-phones-2026-10-05/account-public-probe-phone-b-1791227216611.json), [reduced](evidence/account-two-phones-2026-10-05/account-public-probe-phone-b-1791227561806.json).

No orphan modal was observed in these final states. This does not prove every nested sheet path, internal callback count, per-frame blur quality or visually smooth spring-back. A helper initially tried to read a control while the accessibility root was transiently empty during exit; bounded real-control polling replaced that assumption. No application animation was changed to make the test pass.

### Session and lifecycle

Both phones exercised actual Account settings → End session → honest locked gate → normal native unlock → genuine directory. They also passed profile → Android Home/background → foreground/reopen and force-stop → cold launch → normal unlock → directory.

- [SM-S911B session pass](evidence/account-two-phones-2026-10-05/account-session-phone-a-1791226379305.json).
- [SM-S948B session pass](evidence/account-two-phones-2026-10-05/account-session-phone-b-1791226165273.json).

End session uses the existing native **lock**, retaining encrypted identity. It is not desktop destructive Sign out, account switching or C11 completion. These observations prove public gate/readiness cycles, not canonical account-ID equality, draft/pending-send ownership or received-message history. Privacy-driven clearing remains authoritative.

## Appearance cold-start restoration

**VERIFIED ON DEVICE, both accounts:** selected a different real theme and the other RU/EN language, changed dim and photo-blur controls, force-stopped the process, cold-launched and reopened through normal native unlock. The selected radio states and numeric controls matched after restart. Original theme/language/dim/blur values were then restored through the same public UI.

- [SM-S911B restored values and cleanup](evidence/account-two-phones-2026-10-05/account-appearance-phone-a-1791228093527.json), linked to its preceding cold-restart receipt.
- [SM-S948B restored values and cleanup](evidence/account-two-phones-2026-10-05/account-appearance-phone-b-1791228086004.json), linked to its preceding cold-restart receipt.

The earlier attempts failed in the external helper: it looked for an offscreen generic Back label and then used the wrong English unlock label. One overlapping UI-dump inspection also terminated a helper dump; later controls were verified without concurrent inspection. Those failures remain in evidence and are not application persistence failures. Cold-start values were checked after the actual restart recorded by those receipts, then original controls were restored. Existing wallpaper was neither changed nor read. Custom-image persistence and absence of a visible first-frame flash remain separate unverified gates.

## Network recovery finding

Only client Wi-Fi/mobile-data radios were temporarily disabled and then restored to their original values. USB remained connected. No Node was stopped and no message was sent/retried. Both account clients replaced ready presentation with the native public `VEIL-NODE-004` gate, then initially returned to directory after radio restoration and ordinary unlock/connect.

- [SM-S911B radio test](evidence/account-two-phones-2026-10-05/account-network-phone-a-1791227073312.json).
- [SM-S948B radio test](evidence/account-two-phones-2026-10-05/account-network-phone-b-1791226852985.json).

The second phone subsequently returned to **`VEIL-SYNC-001`**, so the initial immediate-return receipt is **not** a stable reconnect pass. One additional explicit normal reconnect returned it to directory; seven public observations over at least 60 seconds then stayed ready. The first phone also stayed ready during that observation interval.

- [SM-S948B stability after explicit retry](evidence/account-two-phones-2026-10-05/account-stability-phone-b-1791227158064.json).
- [SM-S911B stability](evidence/account-two-phones-2026-10-05/account-stability-phone-a-1791227259088.json).

Root cause is **not established**. Existing closed-enum `VeilRuntime` Direct-failure diagnostics are enabled only by `BuildConfig.DEBUG`; this release tester did not produce those categories. The [bounded diagnostic receipt](evidence/account-two-phones-2026-10-05/account-public-diagnostics-phone-b-1791227111428.json) is empty, not proof of a cause. No unrestricted logcat, private native exception or message/URL was retained. Core/runtime events, public codes and retry semantics were not changed. Loss-before/during-send and Unknown behavior remain untested physically.

### English native-error accessibility at 200%

**VERIFIED ON DEVICE:** SM-S911B used the same final account APK with English selected and Android font scale 2.0. Client-only Wi-Fi/data loss produced the actual native public **`VEIL-NODE-004`**. Its English title, `Veil Node security check failed`, remained reachable through the public startup layout. The real native state offered **`Unlock local account`**, rather than a connect action; its presence was taken from actual UI facts. Both inspected enabled actions measured 312×52dp. The invitation/clipboard action was neither activated nor read.

The final bound-Samsung-TalkBack probe completed six operations, including its two conditional no-op entry checks. Both requested focus targets—the actual English error title and unlock action—were observed focused. Ready-directory Search was absent. No unlock/connect action was activated while the radios were disabled, no message was sent or retried, and no synthetic error was injected. After restoring radios and font, the account returned to the genuine directory through ordinary native entry; original Russian language and accessibility services were restored.

- [Final actual-error/restoration receipt](evidence/account-two-phones-2026-10-05/account-english-error-1791233169299.json).
- [Bound-service focus receipt](evidence/account-two-phones-2026-10-05/account-public-probe-phone-a-1791233103977.json).
- [Actual focus/geometry/restoration assertions and final Metro/reverse check](evidence/account-two-phones-2026-10-05/account-english-error-assertions-1791233240722.json).

Two failed external-helper attempts are retained: [first](evidence/account-two-phones-2026-10-05/account-english-error-1791232861165.json) omitted the bundled English failure catalog from the probe's allowed static labels; [second](evidence/account-two-phones-2026-10-05/account-english-error-1791233014457.json) wrongly expected a connect control despite native requiring unlock. Their [partial probe](evidence/account-two-phones-2026-10-05/account-public-probe-phone-a-1791232948689.json) already observed actual error-title focus. The helper was narrowed to existing public catalog strings and the observed native action; no app, code mapping, security gate or contract changed. All attempts restored radios/font/language and returned to directory.

The known test outage does **not** authorize reclassifying the coarse native security code as another transport code. This is one English public-error/200%/bound-service path and immediate ordinary recovery, not sustained reconnect, human spoken output, all-error typography or loss-before/during-send/Unknown verification. The earlier SM-S948B `VEIL-SYNC-001` finding remains open.

Final cleanup confirmed the account probe removed, original 1.0 font/motion/accessibility and enabled radios on [SM-S911B](evidence/account-two-phones-2026-10-05/account-cleanup-phone-a-1791233242950.json). The independent [SM-S948B check](evidence/account-two-phones-2026-10-05/account-cleanup-phone-b-1791233242544.json) confirmed both probes absent and original settings; its system keyguard remained showing/Dozing. Both product packages remain installed and enrolled data was not removed.

## Actual three-button navigation follow-up

**VERIFIED ON DEVICE:** the same final standalone account APK on SM-S911B completed a bounded Russian/100% public-account pass with actual Android three-button navigation. The existing mutable navigation-mode overlay category was selected temporarily. Both `config_navBarInteractionMode` and secure `navigation_mode` reported `0`; an interactive-window probe observed actual enabled/clickable SystemUI Back, Home and Recents nodes. This is more than sending the generic Back key while gesture navigation remains active. Only SystemUI resource IDs, bounds and boolean states were retained; no SystemUI text or account content was collected.

The floating profile ended at y=2133px; the navigation controls started at y=2196px on the 1080x2340px / density-480 display: **21dp clearance**. Five taps on the actual SystemUI Back node completed Appearance -> Settings -> Profile -> Home, then Contacts input -> keyboard hidden with Contacts retained -> Home. The keyboard was opened on a blank username input; no query, lookup or send was performed. Home/Recents buttons were observed, not exercised as a separate lifecycle test.

- [Final route/geometry/IME/restoration receipt](evidence/account-two-phones-2026-10-05/account-three-button-1791234060487.json).
- [Five-path and configuration assertions](evidence/account-two-phones-2026-10-05/account-three-button-assertions-1791234326565.json).

The external navigation probe was signed with the existing local test credentials and removed afterwards. The actual product APK, release manifest, native bridge, capture policy and account data were unchanged. All original navigation overlay states, including the separate transparent overlay, secure gesture mode `2` and Samsung gesture preference were restored exactly. Ordinary native entry returned to the real directory. [First-phone cleanup](evidence/account-two-phones-2026-10-05/account-cleanup-phone-a-1791234328325.json) and [second-phone check](evidence/account-two-phones-2026-10-05/account-cleanup-phone-b-1791234327691.json) confirm own probes absent, original font/motion/accessibility/radios and both product packages present. The second phone remains Dozing behind its system keyguard; that lock was not bypassed.

Three incomplete helper receipts remain distinct: [plain active-window dump](evidence/account-two-phones-2026-10-05/account-three-button-1791233597162.json) could not observe the separate SystemUI window; [installation-output assertion](evidence/account-two-phones-2026-10-05/account-three-button-1791233788498.json) rejected ADB's normal streaming-install prefix; [nested-Back expectation](evidence/account-two-phones-2026-10-05/account-three-button-1791233883938.json) wrongly expected Settings to skip its parent Profile. The last partial attempt already observed actual buttons and the 21dp gap. Corrections were confined to external test tooling and its expected existing navigation semantics. No failed helper receipt was rewritten as a pass.

An initial overlay diagnostic also emitted irrelevant Samsung theme history. It was not copied to evidence; subsequent queries retained only the exact navigation category/mutability/state fields. The full transcript is not claimed to have been erased. The category-limited operation follows the installed `cmd overlay help` and [Android OverlayManagerShellCommand](https://android.googlesource.com/platform/frameworks/base/+/master/services/core/java/com/android/server/om/OverlayManagerShellCommand.java), rather than disabling unrelated appearance overlays.

This closes only the first phone's public empty-account three-button/IME/Back portion. It does not prove navigation-bar color/contrast, native conversation/composer insets, predictive gestures, three-button behavior on the second phone, rotation recreation or protected ceremonies. Account MainActivity is explicitly portrait-only in the existing manifest; an unsupported forced landscape transition was not introduced for this test.

## Standalone release performance

Uninstrumented samples: prepare public coordinates before each path, reset Android `gfxinfo`, execute one ordinary input, wait 1200ms, read aggregate frame statistics. Five samples/path/phone; font scale 1.0, system motion 1.0, no Metro, no UI tree collection during measured frames. Account source/artifact is unchanged, so **no before/after improvement is claimed**.

| Path | SM-S911B total frames / janky | SM-S948B total frames / janky |
| --- | --- | --- |
| Profile open | 214 / 43 | 221 / 36 |
| Settings root | 5 / 5 | 5 / 5 |
| Appearance open | 11 / 5 | 9 / 5 |
| Nested visible Back | 5 / 5 | 5 / 5 |
| Sheet grip close | 202 / 34 | 213 / 35 |
| Contacts open | 260 / 6 | 265 / 6 |
| Keyboard open | 25 / 4 | 25 / 8 |
| Keyboard close | 22 / 6 | 25 / 6 |

[SM-S911B corrected samples](evidence/account-two-phones-2026-10-05/account-performance-phone-a-1791226729227.json), [SM-S948B samples](evidence/account-two-phones-2026-10-05/account-performance-phone-b-1791226806493.json). The first helper run reopened the retained Settings tab, making its Settings-root operation a no-op; that path is excluded and corrected measurements are used here.

Profile-open per-run p95: 12–36ms on SM-S911B, 14–24ms on SM-S948B; p99: 40–53ms and 21–30ms respectively. Profile/open and sheet/close have a measurable tail. One/two-frame nested paths cannot establish continuous FPS or animation quality from a 100% jank percentage. `gfxinfo` does not distinguish JS rerenders, GPU RenderEffect cost or layout cause. Real dynamic blur remains in place; no speculative optimization/redesign was made. Conversation switching, long-history scrolling and send/reply transitions still need designated data. The next profiling task is to isolate the profile/sheet render path with a content-safe trace, not to replace blur based on these aggregates.

Source inspection of the strict APK guard confirms that adding Android `profileable` is explicitly rejected (`verify-android-tester-apk.mjs`, `MANIFEST_PROFILEABLE`, with a matching verifier test). Neither manifest nor capture/diagnostic policy was loosened for deeper profiling. Access to an intrusive profiler is therefore not assumed merely because ADB is connected.

### Bounded frame-phase follow-up

**VERIFIED ON DEVICE:** the same standalone account artifact on SM-S911B completed five profile-open/grip-close pairs with normal motion and five with system Reduce Motion: **20 samples**. Public control coordinates were prepared before `gfxinfo reset`; each measured interval contained one ordinary Android tap and 1800ms settling, without instrumentation or UI-tree collection. Only numeric target-app frame CSV was retained, with a monotonic reset boundary and window ordinals instead of window names. Metro and ADB reverse remained absent. Original motion scales were restored. [Full receipt](evidence/account-two-phones-2026-10-05/account-profile-framestats-1791231478858.json), [validated pooled summary](evidence/account-two-phones-2026-10-05/account-profile-framestats-summary-1791231646400.json).

| Configuration / path | Retained ordinary rows | Raw total p95, ms | HWUI sync-wait-adjusted total p95 / max, ms |
| --- | --- | --- | --- |
| Normal / profile open | 209 | 12.747 | 10.619 / 29.734 |
| Normal / grip close | 136 | 17.060 | 17.013 / 35.269 |
| Reduce Motion / profile open | 23 | 30.593 | 30.362 / 34.008 |
| Reduce Motion / grip close | 5 | 21.600 | 21.513 / 21.513 |

Quantiles pool completed `Flags=0` rows from the five samples per path, across numeric window ordinals. Flagged rows are retained separately in the receipt; aggregate `gfxinfo` frame/jank counts have a different population and are not equated to these quantiles. The adjusted interval subtracts positive `SyncStart−SyncQueued` from `IntendedVsync→FrameCompleted`, following [Android 16 HWUI FrameInfo](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/android16-s1-release/libs/hwui/FrameInfo.h). GPU timing from these fields is approximate, not a GPU-profiler measurement.

The most expensive normal opening row spent 19.110ms between issuing draw commands and swap; a closing row spent 24.621ms there. Other closing rows also had input-start delay. Reduced opening's longest rows had 26–30ms input-start delay; reduced closing had 12–16ms in the animation interval, while traversal remained short. These are different expensive intervals, **not an identified JS function or proof that RenderEffect caused the tail**. Reduce Motion removes the multi-frame transition, so its much smaller population is not a comparable sustained-FPS benchmark or evidence of a regression. This narrows the investigation without an application optimization or before/after claim. No blur, sheet semantics, release manifest or privacy boundary was changed.

The [first helper attempt](evidence/account-two-phones-2026-10-05/account-profile-framestats-1791231334062.json) collected zero samples because its readiness check expected a badge absent from the actual ready empty directory. The helper was corrected to the existing public Search/profile controls; the app was unchanged. Both attempts restored original motion. The next investigation requires a permitted content-safe causal trace or diagnostic boundary; the existing tail remains unresolved rather than being attributed to blur from aggregate timing alone.

## Resource stress and isolated shared-flow follow-up

**VERIFIED ON DEVICE, bounded account memory observation:** SM-S911B completed 40 ordinary profile-open/grip-close cycles, split into two rounds. Only `dumpsys meminfo` aggregate numeric counters were retained; no heap dump, app storage, forced GC or message inspection. [First 20 cycles](evidence/account-two-phones-2026-10-05/account-memory-phone-a-1791228676937.json), [next 20 cycles](evidence/account-two-phones-2026-10-05/account-memory-phone-a-1791228851661.json).

| Observation | First round | Second round |
| --- | --- | --- |
| Idle total PSS after round, KiB | 275058 | 275615 |
| Graphics PSS after round, KiB | 152712 | 152592 |
| View roots during immediate samples → idle | 11 → 1 | 11 → 1 |
| Views baseline → idle | 142 → 142 | 186 → 186 |

The first warm-up raised graphics/PSS; the second round roughly plateaued rather than adding the same amount again. View roots and view counts returned to each round's baseline after idle. Binder counters varied and were not treated as proof of a leak or of its absence. This narrow probe does not establish listener/timer counts, JS retained-object ownership, long-history/media behavior or an hours-long memory guarantee. No source change or performance improvement is claimed.

**DEMO ONLY / VERIFIED ON DEVICE:** the exact final isolated preview APK was updated on SM-S948B and its installed SHA matched `2d4f51f…`; [installed receipt](evidence/account-two-phones-2026-10-05/second-preview-install-final.json). Synthetic http/https links with terminal punctuation were activated through long-press actions. Both produced explicit recorder feedback and did not launch a browser. Search found the new fixture message, selected it and dismissed the sheet; a missing query showed zero matches. Switching Max → Sofia → Max kept the query in the correct chat and restored it. On SM-S911B, demo-profile Cancel rejected the draft; Save applied it and it survived panel reopening. [Assertions](evidence/preview-product-2026-10-06/design12-product-assertions.json) link the complete raw fixture receipts. Initial over-extra Back/legacy swipe-plan failures remain separate historical helper receipts.

On SM-S911B the real Samsung TalkBack service also exercised the shared message custom accessibility actions: focus message → open-link action → recorder feedback; accessible message actions → Reply → focus/Cancel Reply; search input → result focus/selection → message focus. All 18 operations completed with a bound service and touch exploration; original accessibility settings were restored. [Accessibility assertions](evidence/preview-product-2026-10-06/design12-product-accessibility-assertions.json) reference the complete raw receipt. This remains an offline shared-presentation probe, not authenticated native message/reply support or a human spoken audit.

A separate **32-step offline shared-media/Copy TalkBack follow-up** also completed on the same final preview build: custom message action → Copy → generic `Текст скопирован` feedback and focus returned to that message; attachment picker contained accessibility focus and hid the composer; choose/remove an attachment restored the composer state; send a built-in demo image → viewer → grip activation/Back returned focus to the image trigger. All requested focus states were observed. Three repeated focus requests returned false because the requested node was already accessibility-focused; assertions check the resulting focus state rather than misclassifying that return value as failure. [Device receipt](evidence/preview-product-2026-10-06/design12-product-first-talkback-media-r2.json), [32-step assertions](evidence/preview-product-2026-10-06/design12-product-talkback-media-assertions.json).

The first helper plan requested the wrong custom-action label for a plain-text message; its [partial failed receipt](evidence/preview-product-2026-10-06/design12-product-first-talkback-media.json) is retained. The plan was corrected to the actual `Действия сообщения` action and rerun after a preview-only process restart. No app source was changed, no account history or clipboard was read, and only explicit synthetic text was copied. The offline demo attachment is not native upload/receipt evidence. Original TalkBack settings were restored and the temporary probe removed; [final SM-S911B cleanup](evidence/account-two-phones-2026-10-05/account-cleanup-phone-a-1791230853277.json).

Eight cold-start fixture captures were recorded and visually inspected on SM-S911B: Home, Direct/long-text history, available-history search, message actions, reply composer, profile, Settings and Appearance. [Capture/operation receipt](evidence/preview-product-2026-10-06/design12-product-first-baselines.json); PNGs are adjacent. They use deterministic fixture contents and fixed message timestamps; system bars are incidental and are not pixel-perfect assertions. Scrollable body copy is not mistaken for clipping. These baselines neither replace protected account captures nor establish native Direct exchange.

A further preview TalkBack attempt on SM-S948B was interrupted by USB disappearance and is **NOT VERIFIED**. The device subsequently reported Android keyguard showing / Dozing; no lock was bypassed and its additional baseline attempt did not complete. Its original absent TalkBack service/disabled accessibility settings were explicitly restored after reconnection; [restoration receipt](evidence/account-two-phones-2026-10-05/account-accessibility-restoration-1791228778175.json). The already-completed account checks above remain valid for their earlier times; they do not prove the interrupted later attempt.

## Automatic/source evidence and remaining gates

**VERIFIED AUTOMATICALLY, exact unchanged source:** 441 Jest tests / 70 suites; 95 protected-recovery JVM tests / 9 suites in both debug and release; TypeScript, ESLint, localization/isolation/boundary/cycle/public-FFI guards, production JS verifier, 63 tester-verifier tests and both standalone Android builds. See [approved implementation](mobile-onboarding-approved-implementation-2026-10-05.md) and its immutable build receipts. Existing warnings are retained. No new app source patch means no new test-count or build-success claim from this documentation-only continuation.

**VERIFIED BY SOURCE INSPECTION:** native authority/capture/private-input/generation boundaries remain intact; session close is native lock; unavailable features remain capability-gated; no new status, transport, FFI export, core/server change or hidden external fetch was introduced.

**USER VERIFIED:** historical ordinary desktop ↔ mobile text and approved 12.1/onboarding references. No current-build full compatibility or owner visual acceptance is inferred.

**BLOCKED / NOT VERIFIED:**

- Fresh I3 Direct requires explicitly designated synthetic peers/exact usernames and desktop/Node build/version evidence. Existing phone contacts were not assumed to be test contacts. Account authentication works on both; this is not a blanket credential/connectivity blocker.
- Physical contact result/create Direct, conversation/history/search/link-browser return, composer, message actions and switching remain open. Privacy clearing after external handoff must be respected.
- Protected create/restore requires an authorized fresh installation and local owner secret handling. Both enrolled identities were retained. No bypass, account deletion or recovery/PIN collection was used.
- Full spoken TalkBack, native secret-screen fonts, remaining system-layout/configuration recreation and app-content visual account baselines are not established by public tree probes. The first phone's public three-button/IME/Back subset is verified above; native conversation insets, second-phone three-button navigation and predictive gesture behavior remain open.
- Theme/language/dim/blur cold-start control restoration is verified; custom wallpaper replacement/restoration and first-frame theme flash have not been visually verified on this account artifact.
- `VEIL-SYNC-001` reconnect tail needs a bounded native/core diagnostic investigation under the existing change-approval boundary; an additional manual reconnect succeeding does not erase the finding.
- C01–C13 missing-contract/product decisions and same-account device semantics remain in the [single parity matrix](mobile-desktop-parity-2026-10-05.md). M7 Spaces remains gated; no production spaces capability was invented.

External probe helpers read only whitelisted public account labels/codes and discard transient UI XML. Full fixture trees/captures are permitted only in the separate offline preview. Failed helper receipts remain distinguishable from final passes. They are not edited into successes.

## Safe-work boundary checkpoint

**BLOCKED / PARTIAL, not complete:** after the successful three-button public pass, three consecutive continuation turns revalidated the same missing designated desktop peer/exact username/build provenance and separately required contract/product approvals. There was no meaningful independent permitted implementation; repeated environment checks are not counted as progress. The exact-name Windows process check found no running `veil` process. Desktop source version `0.2.0` was read from the existing Cargo/npm manifests, but is not evidence of an installed/running build, authenticated test role or Node deployment.

The final [first-phone check](evidence/account-two-phones-2026-10-05/account-cleanup-phone-a-1791234533150.json) confirms awake/no system keyguard, original settings, both product packages and no own probes. The [second-phone check](evidence/account-two-phones-2026-10-05/account-cleanup-phone-b-1791234532782.json) confirms original settings/packages/probe cleanup and Dozing/system keyguard. No locks, private conversations or protected enrollment inputs were inspected or bypassed. Working phone enrollment is distinguished from missing designated test-peer/version inputs.

The next meaningful action is the already prepared fresh native Direct/contact-result/history-search/browser-return pass once the designated desktop test role/build is supplied. Owner-local protected ceremony input and C01–C13/version-scope approval are independent remaining gates. Native reconnect root cause and profile/sheet causal profiling remain unresolved under the existing diagnostic/capture/manifest constraints. No extra green tests, fixture variation, redesign, new transport or premature Spaces implementation is used to turn this partial checkpoint into either completion result.

## Cleanup and next action

Own temporary instrumentation packages `io.veil.accountprobe` and `io.veil.designprobe` were removed from both phones; both product APKs remain installed and enrolled account data was not removed. [SM-S911B cleanup](evidence/account-two-phones-2026-10-05/account-cleanup-phone-a-1791229212287.json) preserves the owner's existing non-TalkBack accessibility service. [SM-S948B cleanup](evidence/account-two-phones-2026-10-05/account-cleanup-phone-b-1791229211518.json) confirms absent TalkBack/disabled accessibility. Both have original 1.0 font/motion and enabled original radios. System keyguard on SM-S948B was left intact.

The next physical gate is designated synthetic peer setup and fresh native Direct/contact-result/search/browser-return verification with exact desktop/mobile/Node provenance. Protected enrollment remains a separate local-secret gate. The next deeper technical investigation is the observed native reconnect failure and profile/sheet tail, using approved bounded diagnostics without relaxing the strict release manifest. Existing C01–C13 contract proposals require owner agreement before implementation. No further redesign, speculative transport repair, Spaces start or fake completion is justified by the current evidence.

After the frame-phase follow-up, fresh public cleanup checks again confirmed both probe packages absent, both product packages installed, original font/motion/accessibility and radios preserved: [SM-S911B](evidence/account-two-phones-2026-10-05/account-cleanup-phone-a-1791231690841.json), [SM-S948B](evidence/account-two-phones-2026-10-05/account-cleanup-phone-b-1791231690407.json). The first phone was awake with no system keyguard; the second remained Dozing with system keyguard showing. Its keyguard was not bypassed. These checks record cleanup, not another Direct or lifecycle pass.
