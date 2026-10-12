package io.veil.mobile.recovery

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.StateListDrawable
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.ViewTreeObserver
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.CheckBox
import android.widget.CompoundButton
import android.widget.Button
import android.widget.GridLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.Space
import android.widget.TextView
import io.veil.mobile.MainApplication
import io.veil.mobile.R
import io.veil.mobile.crypto.NativeIdentityVault
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Screenshot-proof native recovery ceremony with durable non-secret correlation.
 *
 * Only a non-secret create/restore mode and process lease enter this Activity,
 * and only a non-secret terminal outcome plus lease correlation leaves it. Recovery words never
 * cross Intent, Bundle, React Native, clipboard, autofill, accessibility, or the system IME.
 */
internal class RecoveryActivity : Activity(), NativeIdentitySetupCoordinator.Ceremony {
  private val terminal = AtomicBoolean(false)
  private val commitStarted = AtomicBoolean(false)
  private val foregroundGate = RecoveryForegroundGate()
  private val setupActionGuard = RecoverySetupActionGuard(ADVANCING_ACTION_DEBOUNCE_MS)
  private var pendingMode: RecoveryMode? = null
  private var controller: RecoveryFlowController? = null
  private var dictionary: RecoveryWordDictionary? = null
  private var provisioner: NativeIdentityProvisioner? = null
  private var sensitiveRoot: ViewGroup? = null
  private var secureScroll: ScrollView? = null
  private var stageFooter: LinearLayout? = null
  private var cancelPrompt = false
  private var reviewAcknowledged = false
  private var wordsVisible = true
  private var detailsVisible = false
  private var renderedStage: RecoveryStage? = null
  private var activeRenderGeneration = 0L
  private var backCallback: Any? = null
  private var setupLease: NativeIdentitySetupCoordinator.Lease? = null
  private var setupJournal: NativeIdentitySetupJournal? = null
  private var setupRecord: NativeIdentitySetupJournalRecord? = null
  private var coordinatorAttached = false
  private var transactionUi = TransactionUi.SETUP
  private var resumed = false
  private var windowFocused = false
  private var interactive = false

  override fun onCreate(savedInstanceState: Bundle?) {
    protectWindowBeforeContent()
    super.onCreate(null)
    RecoveryContentCapture.disableForActivity(this)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      setRecentsScreenshotEnabled(false)
    }
    title = getString(R.string.recovery_activity_label)

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      val callback = Api33Back.register(this) { handleBack() }
      backCallback = callback
    }

    val launch = readLaunchCorrelation(intent)
    val journal = try {
      (application as? MainApplication)?.identitySetupJournal
    } catch (_: Throwable) {
      null
    }
    if (
      launch == null ||
        journal == null ||
        launch.processIncarnationId != journal.processIncarnationId
    ) {
      finishWithoutCorrelatedResult()
      return
    }
    val mode = launch.mode
    val leaseId = launch.leaseId
    val attemptId = launch.attemptId
    val processIncarnationId = launch.processIncarnationId
    setupJournal = journal
    val record = try {
      journal.readOrNull()
    } catch (_: Throwable) {
      null
    }
    if (
      record == null ||
        record.attemptId != attemptId ||
        record.processIncarnationId != processIncarnationId ||
        record.mode != mode.toJournalMode()
    ) {
      finishWithoutCorrelatedResult()
      return
    }
    setupRecord = record

    // A recreated setup UI must never materialize a second phrase. The native
    // draft is intentionally not persisted. A commit worker, however, remains
    // process-owned and may safely receive a new observer.
    if (
      savedInstanceState != null &&
        record.phase != NativeIdentitySetupJournalPhase.COMMITTING
    ) {
      ensureJournalTerminal(NativeIdentitySetupJournalOutcome.INTERRUPTED)
      finishWithoutCorrelatedResult()
      return
    }
    if (record.phase == NativeIdentitySetupJournalPhase.TERMINAL) {
      finishWithoutCorrelatedResult()
      return
    }

    val lease = NativeIdentitySetupCoordinator.Lease(
      leaseId,
      attemptId,
      processIncarnationId,
    )
    setupLease = lease
    when (NativeIdentitySetupCoordinator.attachOrAdopt(lease, this)) {
      NativeIdentitySetupCoordinator.Attachment.OWNER -> {
        coordinatorAttached = true
        if (record.phase != NativeIdentitySetupJournalPhase.PREPARED) {
          ensureJournalTerminal(NativeIdentitySetupJournalOutcome.INTERRUPTED)
          finishWithoutCorrelatedResult()
          return
        }
      }
      NativeIdentitySetupCoordinator.Attachment.COMMITTING -> {
        coordinatorAttached = true
        if (record.phase != NativeIdentitySetupJournalPhase.COMMITTING) {
          finishWithoutCorrelatedResult()
          return
        }
        commitStarted.set(true)
        transactionUi = TransactionUi.COMMITTING
        return
      }
      NativeIdentitySetupCoordinator.Attachment.COMMITTED -> {
        coordinatorAttached = true
        finishCommitted(NativeIdentitySetupJournalOutcome.COMMITTED)
        return
      }
      NativeIdentitySetupCoordinator.Attachment.FAILED -> {
        coordinatorAttached = true
        commitStarted.set(true)
        finishAfterSettledFailure()
        return
      }
      NativeIdentitySetupCoordinator.Attachment.REJECTED -> {
        NativeIdentitySetupCoordinator.discardRejected(lease)
        finishWithoutCorrelatedResult()
        return
      }
    }

    try {
      val identityVault = NativeIdentityVault(applicationContext)
      if (identityVault.hasIdentity()) {
        finishAlreadyProvisioned()
        return
      }
      // Secret draft creation is delayed until this Activity is both resumed
      // and window-focused. onCreate alone never materializes recovery words.
      pendingMode = mode
    } catch (_: Throwable) {
      // Do not reflect crypto, word-list, or storage diagnostics into another
      // Activity. The bridge receives only the interrupted terminal status.
      finishInterrupted()
    }
  }

  override fun onResume() {
    super.onResume()
    resumed = true
    reconcileInteractive(cancelOnLoss = false)
  }

  override fun onPause() {
    resumed = false
    reconcileInteractive(cancelOnLoss = true)
    super.onPause()
  }

  override fun onStop() {
    reconcileInteractive(cancelOnLoss = true)
    super.onStop()
  }

  override fun onDestroy() {
    foregroundGate.markBackground()
    if (!terminal.get() && transactionUi != TransactionUi.COMMITTING) {
      // A same-process Activity loss has no surviving draft/worker. Publish a
      // best-effort interruption so reconciliation need not wait for process
      // death to distinguish it from a live ceremony.
      ensureJournalTerminal(NativeIdentitySetupJournalOutcome.INTERRUPTED)
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      backCallback?.let { Api33Back.unregister(this, it) }
    }
    backCallback = null
    clearSensitiveViews()
    controller?.close()
    controller = null
    dictionary = null
    provisioner = null
    pendingMode = null
    if (coordinatorAttached) {
      setupLease?.let { lease -> NativeIdentitySetupCoordinator.detach(lease, this) }
    }
    coordinatorAttached = false
    setupLease = null
    setupRecord = null
    setupJournal = null
    super.onDestroy()
  }

  override fun onConfigurationChanged(newConfig: Configuration) {
    super.onConfigurationChanged(newConfig)
    // RecoveryActivity handles rotation itself, so the native draft and fixed
    // mutable arrays live only in this process and never enter saved state.
    if (interactive) renderCurrentUi()
  }

  override fun onSaveInstanceState(outState: Bundle) {
    // Let Activity satisfy its lifecycle contract, then erase the hierarchy
    // state it collected. Recreation starts a fresh native draft.
    super.onSaveInstanceState(outState)
    outState.clear()
  }

  override fun onWindowFocusChanged(hasFocus: Boolean) {
    super.onWindowFocusChanged(hasFocus)
    windowFocused = hasFocus
    reconcileInteractive(cancelOnLoss = !hasFocus && interactive)
  }

  override fun onCoordinatorEvent(event: NativeIdentitySetupCoordinator.CoordinatorEvent) {
    runOnUiThread {
      if (isDestroyed || terminal.get()) return@runOnUiThread
      when (event) {
        NativeIdentitySetupCoordinator.CoordinatorEvent.REVOKED -> {
          if (transactionUi == TransactionUi.COMMITTING) {
            handleVisibilityLoss()
          } else {
            finishInterrupted()
          }
        }
        NativeIdentitySetupCoordinator.CoordinatorEvent.COMMITTED ->
          finishCommitted(NativeIdentitySetupJournalOutcome.COMMITTED)
        NativeIdentitySetupCoordinator.CoordinatorEvent.FAILED -> finishAfterSettledFailure()
      }
    }
  }

  @Deprecated("Handled for Android 12 and lower; API 33+ uses OnBackInvokedCallback")
  override fun onBackPressed() {
    handleBack()
  }

  override fun dispatchTouchEvent(event: MotionEvent): Boolean {
    val obscured = event.flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED != 0
    val partiallyObscured =
      Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
        event.flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED != 0
    if (obscured || partiallyObscured) return false
    return super.dispatchTouchEvent(event)
  }

  private fun protectWindowBeforeContent() {
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      window.setHideOverlayWindows(true)
    }
    window.decorView.filterTouchesWhenObscured = true
  }

  private fun renderCurrentUi() {
    if (!interactive || terminal.get()) return
    when (transactionUi) {
      TransactionUi.SETUP -> renderSetup()
      TransactionUi.COMMITTING -> renderTransactionUi(::renderCommitting)
      TransactionUi.FAILED -> renderTransactionUi(::renderFailed)
    }
  }

  private fun renderTransactionUi(render: (LinearLayout) -> Unit) {
    renderedStage = null
    val root = beginSecureRoot()
    root.addView(brandHeader())
    root.addView(space(20))
    val island = newStageIsland()
    root.addView(island, islandLayout())
    render(island)
    installSecureRoot(root)
  }

  private fun renderSetup() {
    if (!ensureSetupInitialized()) return
    if (!resumed || !windowFocused || !window.decorView.hasWindowFocus()) {
      interactive = false
      windowFocused = false
      handleVisibilityLoss()
      return
    }
    val flow = controller ?: return
    val words = dictionary ?: return
    val stage = flow.stage
    val stageChanged = renderedStage != stage
    val retainedScrollY = RecoveryUiSafety.retainedScrollY(
      previousStage = renderedStage,
      nextStage = stage,
      currentScrollY = secureScroll?.scrollY ?: 0,
    )
    val root = beginSecureRoot()
    val generation = activeRenderGeneration
    root.addView(brandHeader())
    root.addView(space(20))
    val island = newStageIsland()
    root.addView(island, islandLayout())

    if (cancelPrompt) renderCancelConfirmation(island, generation) else when (stage) {
      RecoveryStage.CREATE_REVIEW -> renderCreateReview(island, flow, words, generation)
      RecoveryStage.CREATE_CHALLENGE -> renderCreateChallenge(island, flow, words, generation)
      RecoveryStage.RESTORE_ENTRY -> renderRestoreEntry(island, flow, words, generation)
      RecoveryStage.READY_TO_COMMIT -> renderReady(island, flow, generation)
      RecoveryStage.COMMITTING -> renderCommitting(island)
      RecoveryStage.CLOSED -> renderFailed(island)
      RecoveryStage.COMMITTED -> Unit
    }

    renderedStage = stage
    installSecureRoot(root, retainedScrollY, animateEntrance = stageChanged)
  }

  private fun ensureSetupInitialized(): Boolean {
    if (controller != null) return true
    val mode = pendingMode ?: return false
    return try {
      val activeRecord = transitionJournalPhase(NativeIdentitySetupJournalPhase.ACTIVE)
        ?: run {
          finishWithoutCorrelatedResult()
          return false
        }
      setupRecord = activeRecord
      val identityVault = NativeIdentityVault(applicationContext)
      if (identityVault.hasIdentity()) {
        finishAlreadyProvisioned()
        false
      } else {
        val loadedDictionary = PinnedBip39EnglishWords(applicationContext)
        dictionary = loadedDictionary
        controller = RecoveryFlowController(
          UniFfiRecoveryDraftFactory.create(mode),
          loadedDictionary,
        )
        provisioner = NativeIdentityProvisioner(
          vault = identityVault,
          foregroundGate = foregroundGate,
        )
        pendingMode = null
        true
      }
    } catch (_: Throwable) {
      finishTerminal(NativeIdentitySetupOutcome.INTERRUPTED)
      false
    }
  }

  private fun newSecureRoot(): LinearLayout = LinearLayout(this).apply {
    id = R.id.recovery_secure_root
    orientation = LinearLayout.VERTICAL
    gravity = Gravity.CENTER_HORIZONTAL
    applyRecoveryInsets()
    setBackgroundColor(color(R.color.recoveryBackground))
    excludeFromAutofill(hideDescendants = true)
    excludeFromContentCapture(hideDescendants = true)
    filterTouchesWhenObscured = true
  }

  /** Registers the root before any secret child or callback can be constructed. */
  private fun beginSecureRoot(): LinearLayout {
    clearSensitiveViews()
    return newSecureRoot().also { root ->
      sensitiveRoot = root
      stageFooter = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(0, dp(12), 0, 0); isSaveEnabled = false }
    }
  }

  @Suppress("DEPRECATION")
  private fun View.applyRecoveryInsets() {
    val baseHorizontal = dp(ROOT_HORIZONTAL_INSET_DP)
    val baseTop = dp(0)
    val baseBottom = dp(8)
    setPadding(baseHorizontal, baseTop, baseHorizontal, baseBottom)
    setOnApplyWindowInsetsListener { view, insets ->
      val left: Int
      val top: Int
      val right: Int
      val bottom: Int
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        val safeInsets = insets.getInsets(
          WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout(),
        )
        left = safeInsets.left
        top = safeInsets.top
        right = safeInsets.right
        bottom = safeInsets.bottom
      } else {
        val cutoutSafe =
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) Api28Cutout.safeInsets(insets) else null
        left = maxOf(insets.systemWindowInsetLeft, cutoutSafe?.left ?: 0)
        top = maxOf(insets.systemWindowInsetTop, cutoutSafe?.top ?: 0)
        right = maxOf(insets.systemWindowInsetRight, cutoutSafe?.right ?: 0)
        bottom = maxOf(insets.systemWindowInsetBottom, cutoutSafe?.bottom ?: 0)
      }
      view.setPadding(
        baseHorizontal + left,
        baseTop + top,
        baseHorizontal + right,
        baseBottom + bottom,
      )
      insets
    }
  }

  private fun newStageIsland(): LinearLayout = RecoveryIslandLayout(
    context = this,
    maxWidthDp = ISLAND_MAX_WIDTH_DP,
  ).apply {
    id = R.id.recovery_stage_island
    orientation = LinearLayout.VERTICAL
    setPadding(0, dp(16), 0, dp(16))
    excludeFromAutofill(hideDescendants = true)
    excludeFromContentCapture(hideDescendants = true)
    filterTouchesWhenObscured = true
  }

  private fun islandLayout(): LinearLayout.LayoutParams = LinearLayout.LayoutParams(
    ViewGroup.LayoutParams.MATCH_PARENT,
    ViewGroup.LayoutParams.WRAP_CONTENT,
  ).apply {
    gravity = Gravity.CENTER_HORIZONTAL
  }

  private fun installSecureRoot(root: LinearLayout, retainedScrollY: Int = 0, animateEntrance: Boolean = true) {
    check(sensitiveRoot === root) { "secure recovery root ownership changed" }
    val body = root.findViewById<LinearLayout>(R.id.recovery_stage_island)
    val bodyIndex = root.indexOfChild(body)
    root.removeView(body)
    val scroll = ScrollView(this).apply {
      id = R.id.recovery_secure_scroll; isFillViewport = true; isSaveEnabled = false
      isVerticalScrollBarEnabled = false; overScrollMode = View.OVER_SCROLL_NEVER
      addView(body, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    }
    secureScroll = scroll
    root.addView(scroll, bodyIndex, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
    stageFooter?.let { root.addView(it, fullWidthCell()) }
    setContentView(root)
    restoreScrollBeforeFirstDraw(scroll, retainedScrollY)
    if (animateEntrance) RecoveryOnboardingMotion.enter(body)
  }

  private fun restoreScrollBeforeFirstDraw(scroll: ScrollView, retainedScrollY: Int) {
    if (retainedScrollY <= 0) return
    scroll.viewTreeObserver.addOnPreDrawListener(
      object : ViewTreeObserver.OnPreDrawListener {
        override fun onPreDraw(): Boolean {
          if (scroll.viewTreeObserver.isAlive) {
            scroll.viewTreeObserver.removeOnPreDrawListener(this)
          }
          if (secureScroll !== scroll || terminal.get()) return true
          val child = scroll.getChildAt(0) ?: return true
          val viewport = (scroll.height - scroll.paddingTop - scroll.paddingBottom).coerceAtLeast(0)
          val maxScrollY = (child.measuredHeight - viewport).coerceAtLeast(0)
          scroll.scrollTo(0, retainedScrollY.coerceIn(0, maxScrollY))
          return true
        }
      },
    )
  }

  private fun renderCreateReview(root: LinearLayout, flow: RecoveryFlowController, words: RecoveryWordDictionary, generation: Long) {
    root.addView(titleText(getString(R.string.recovery_create_title, flow.wordCount())))
    root.addView(bodyText(getString(R.string.recovery_create_intro, flow.wordCount())))
    root.addView(space(16))
    root.addOwnedButton(secondaryButton(getString(if (wordsVisible) R.string.recovery_hide else R.string.recovery_show)) {
      performSetupAction(generation) { wordsVisible = !wordsVisible }
    })
    addRecoveryWordGrid(root, flow, words)
    root.addView(space(12)); root.addView(privacyNotice())
    val continueButton = primaryButton(getString(R.string.recovery_continue)) {
      performAdvancingSetupAction(generation) { if (reviewAcknowledged) flow.continueFromCreateReview() }
    }.apply { isEnabled = reviewAcknowledged; alpha = if (reviewAcknowledged) 1f else 0.45f }
    root.addView(CheckBox(this).apply {
      text = getString(R.string.recovery_acknowledge, flow.wordCount()); textSize = 14f
      setTextColor(color(R.color.recoveryText)); buttonTintList = android.content.res.ColorStateList.valueOf(color(R.color.recoveryAccent))
      minHeight = dp(48); isSaveEnabled = false; filterTouchesWhenObscured = true; isChecked = reviewAcknowledged
      setOnCheckedChangeListener { _, checked ->
        if (!RecoveryUiSafety.isCurrentGeneration(generation, activeRenderGeneration) || !interactive) return@setOnCheckedChangeListener
        reviewAcknowledged = checked; continueButton.isEnabled = checked; continueButton.alpha = if (checked) 1f else 0.45f
      }
    })
    addFooterButton(continueButton)
  }

  private fun renderCreateChallenge(
    root: LinearLayout,
    flow: RecoveryFlowController,
    words: RecoveryWordDictionary,
    generation: Long,
  ) {
    root.addView(titleText(getString(R.string.recovery_challenge_title)))
    val progress = flow.challengeProgress()
    root.addView(eyebrowText(getString(R.string.recovery_challenge_progress, progress.first, progress.second)))
    root.addView(
      waitingIsland(
        getString(R.string.recovery_challenge_prompt, flow.challengePosition() + 1),
      ).apply { minHeight = dp(120); textSize = 28f; setTextColor(color(R.color.recoveryAccent)) },
    )
    if (flow.issue == RecoveryIssue.WRONG_CHALLENGE_WORD) {
      root.addView(issueText(getString(R.string.recovery_wrong_word)))
    }
    root.addView(space(20))
    var selectedChoice: Int? = null
    val renderedChoices = mutableListOf<Pair<Int, RecoveryWordChoiceButton>>()
    val confirm = primaryButton(getString(R.string.recovery_confirm_word)) {
      val selected = selectedChoice ?: return@primaryButton
      performAdvancingSetupAction(generation) { flow.chooseChallengeWord(selected) }
    }.apply { isEnabled = false; alpha = 0.45f }
    val secretChoices = GridLayout(this).apply {
      columnCount = if (isLargeFont()) 1 else 2
      layoutParams = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT,
      )
      importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
      excludeFromAutofill(hideDescendants = true)
      excludeFromContentCapture(hideDescendants = true)
    }
    root.addView(secretChoices)
    val choices = flow.challengeChoices()
    try {
      for (index in choices) {
        val button = secretChoiceButton(words.word(index), index) { chosen ->
          performSetupAction(generation, renderAfterAction = false) {
            selectedChoice = chosen
            renderedChoices.forEach { it.second.isSelected = it.first == chosen }
            confirm.isEnabled = true; confirm.alpha = 1f
          }
        }
        // This scalar is owned by the protected view, never by the bridge or JS.
        renderedChoices.add(index to button)
        try {
          secretChoices.addView(button, gridCell())
        } catch (failure: Throwable) {
          button.wipe()
          throw failure
        }
      }
    } finally {
      choices.fill(-1)
    }
    root.addView(privacyNotice())
    root.addView(space(18))
    addFooterButton(confirm)
    // Cancellation lives in the fixed header.
  }

  private fun renderRestoreEntry(
    root: LinearLayout,
    flow: RecoveryFlowController,
    words: RecoveryWordDictionary,
    generation: Long,
  ) {
    root.addView(titleText(getString(R.string.recovery_restore_title)))
    root.addView(bodyText(getString(R.string.recovery_restore_intro)))
    root.addView(space(4))
    root.addView(
      eyebrowText(
        getString(
          R.string.recovery_word_progress,
          flow.restorePosition() + 1,
          flow.wordCount(),
        ),
      ),
    )
    if (flow.issue == RecoveryIssue.INVALID_PHRASE) {
      root.addView(issueText(getString(R.string.recovery_invalid_phrase)))
    }
    root.addView(space(4))
    addRecoveryWordGrid(root, flow, words)
    root.addView(space(8))

    val secretInput = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      layoutParams = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT,
      )
      setPadding(dp(12), dp(4), dp(12), dp(4))
      background = roundedSurface(R.color.recoverySurfaceLow, 16, R.color.recoveryBorder)
      importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
      excludeFromAutofill(hideDescendants = true)
      excludeFromContentCapture(hideDescendants = true)
    }
    root.addView(secretInput)
    val inputChars = flow.inputCopy()
    val hasInput = inputChars.isNotEmpty()
    try {
      val inputView = RecoveryPrivateInputView(this, inputChars)
      try {
        secretInput.addView(
          inputView,
          LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
          ),
        )
      } catch (failure: Throwable) {
        inputView.wipe()
        throw failure
      }
    } finally {
      inputChars.fill('\u0000')
    }

    val suggestionRow = GridLayout(this).apply {
      columnCount = if (isLargeFont()) 1 else SUGGESTION_COLUMN_COUNT
      layoutParams = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT,
      )
      importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
      excludeFromAutofill(hideDescendants = true)
      excludeFromContentCapture(hideDescendants = true)
    }
    root.addView(suggestionRow)
    val suggestions = flow.suggestions(SUGGESTION_SLOT_COUNT)
    try {
      if (suggestions.isEmpty()) {
        suggestionRow.visibility = View.GONE
        root.addView(bodyText(getString(if (hasInput) R.string.recovery_suggestions_empty else R.string.recovery_suggestions_hint)).apply { gravity = Gravity.CENTER })
      }
      for (index in suggestions) {
        addSecretChoiceCell(
          suggestionRow,
          secretChoiceButton(words.word(index), index) { chosen ->
            performAdvancingSetupAction(generation) { flow.chooseImportWord(chosen) }
          },
        )
      }
      repeat(
        RecoveryUiSafety.placeholderCount(
          actualSuggestions = suggestions.size,
          reservedSlots = SUGGESTION_SLOT_COUNT,
        ),
      ) {
        addSecretChoiceCell(suggestionRow, secretChoicePlaceholder())
      }
    } finally {
      suggestions.fill(-1)
    }
    root.addView(privacyNotice())
    stageFooter?.let { footer ->
      footer.addView(eyebrowText(getString(R.string.recovery_keyboard)).apply { gravity = Gravity.CENTER; setPadding(0, 0, 0, dp(4)) })
      addAlphabetKeyboard(footer, flow, generation)
    }
  }

  private fun renderReady(root: LinearLayout, flow: RecoveryFlowController, generation: Long) {
    root.addView(eyebrowText(getString(R.string.recovery_final_step)))
    root.addView(space(16))
    root.addView(titleText(getString(if (flow.mode == RecoveryMode.CREATE) R.string.recovery_ready_title else R.string.recovery_ready_restore_title)))
    root.addView(bodyText(getString(if (flow.mode == RecoveryMode.CREATE) R.string.recovery_ready_intro_create else R.string.recovery_ready_intro_restore)))
    root.addView(space(24))
    val summary = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(16), dp(16), dp(16))
      background = roundedSurface(R.color.recoverySurface, 16, R.color.recoveryBorder)
    }
    root.addView(summary)
    summary.addView(bodyText(getString(if (flow.mode == RecoveryMode.CREATE) R.string.recovery_verified else R.string.recovery_selected, flow.wordCount())))
    summary.addView(space(16)); summary.addView(bodyText(getString(R.string.recovery_storage_next)))
    summary.addView(space(16)); summary.addView(bodyText(getString(R.string.recovery_keep_backup)))
    root.addView(space(16))
    root.addOwnedButton(secondaryButton(getString(R.string.recovery_details)) {
      performSetupAction(generation) { detailsVisible = !detailsVisible }
    })
    if (detailsVisible) root.addView(bodyText(getString(if (flow.mode == RecoveryMode.CREATE) R.string.recovery_ready_body_create else R.string.recovery_ready_body_restore)))
    addFooterButton(primaryButton(getString(if (flow.mode == RecoveryMode.CREATE) R.string.recovery_commit_create else R.string.recovery_commit_restore)) {
      performAdvancingSetupAction(generation, renderAfterAction = false) { beginCommit() }
    })
  }

  private fun renderCommitting(root: LinearLayout) {
    root.gravity = Gravity.CENTER
    root.addView(RecoveryPendingMarkView(this), LinearLayout.LayoutParams(dp(96), dp(96)).apply { gravity = Gravity.CENTER_HORIZONTAL })
    root.addView(space(32))
    root.addView(titleText(getString(R.string.recovery_committing_title)).apply { gravity = Gravity.CENTER })
    root.addView(bodyText(getString(R.string.recovery_committing_body)).apply { gravity = Gravity.CENTER })
    root.addView(space(32))
    root.addView(waitingIsland(getString(R.string.recovery_waiting)))
  }

  private fun renderFailed(root: LinearLayout) {
    root.gravity = Gravity.CENTER
    root.addView(titleText("!").apply {
      gravity = Gravity.CENTER; importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
      setTextColor(color(R.color.recoveryDanger)); background = roundedSurface(R.color.recoverySurface, 16)
    }, LinearLayout.LayoutParams(dp(64), dp(64)).apply { gravity = Gravity.CENTER_HORIZONTAL })
    root.addView(space(24))
    root.addView(eyebrowText(getString(R.string.recovery_setup_header)).apply { gravity = Gravity.CENTER; setTextColor(color(R.color.recoveryDanger)) })
    root.addView(space(12))
    root.addView(titleText(getString(R.string.recovery_failed_title)).apply { gravity = Gravity.CENTER })
    root.addView(bodyText(getString(R.string.recovery_failed_body)).apply { gravity = Gravity.CENTER })
    root.addView(space(28))
    root.addView(waitingIsland(getString(R.string.recovery_failure_keep)))
    addFooterButton(primaryButton(getString(R.string.recovery_close)) { finishInterrupted() })
  }

  private fun renderCancelConfirmation(root: LinearLayout, generation: Long) {
    root.gravity = Gravity.CENTER
    root.addView(titleText(getString(R.string.recovery_cancel_title)).apply { gravity = Gravity.CENTER })
    root.addView(bodyText(getString(R.string.recovery_cancel_body)).apply { gravity = Gravity.CENTER })
    addFooterButton(primaryButton(getString(R.string.recovery_cancel)) {
      performSetupAction(generation, renderAfterAction = false) { finishUserCancelled() }
    })
    addFooterButton(secondaryButton(getString(R.string.recovery_keep_setup)) {
      performSetupAction(generation) { cancelPrompt = false }
    })
  }

  private fun waitingIsland(value: String): TextView = bodyText(value).apply {
    textSize = 16f; gravity = Gravity.CENTER; minHeight = dp(64)
    setPadding(dp(16), dp(16), dp(16), dp(16))
    background = roundedSurface(R.color.recoverySurface, 16)
    layoutParams = fullWidthCell()
  }

  private fun addFooterButton(button: Button) {
    stageFooter?.let { footer -> footer.addOwnedButton(button); footer.addView(space(8)) }
  }

  private fun beginCommit() {
    val flow = controller ?: return
    val words = dictionary ?: return
    val identityProvisioner = provisioner ?: return
    val lease = setupLease ?: return
    if (!coordinatorAttached || !commitStarted.compareAndSet(false, true)) return

    var indices: IntArray? = null
    var work: NativeRecoveryCommitWork? = null
    try {
      indices = flow.copyIndicesForCommit()
      transactionUi = TransactionUi.COMMITTING
      renderCurrentUi()
      val ownedIndices = requireNotNull(indices)
      work = NativeRecoveryCommitWork(
        flow = flow,
        ownedIndices = ownedIndices,
        runner = NativeRecoveryCommitRunner(words, identityProvisioner),
      )
      // Keep the fallback reference until the owner object exists. If any
      // allocation above fails, the catch path still overwrites the copy.
      indices = null
      val committingRecord = transitionJournalPhase(
        NativeIdentitySetupJournalPhase.COMMITTING,
      )
      if (committingRecord == null) {
        work.close()
        work = null
        ensureJournalTerminal(NativeIdentitySetupJournalOutcome.INTERRUPTED)
        controller = null
        dictionary = null
        provisioner = null
        transactionUi = TransactionUi.FAILED
        renderCurrentUi()
        return
      }
      setupRecord = committingRecord
      if (!NativeIdentitySetupCoordinator.beginCommit(lease, this, work)) {
        work.close()
        work = null
        ensureJournalTerminal(NativeIdentitySetupJournalOutcome.INTERRUPTED)
        controller = null
        dictionary = null
        provisioner = null
        transactionUi = TransactionUi.FAILED
        renderCurrentUi()
        return
      }
      // From this point the process coordinator is the sole owner of the
      // native draft, copied indices, and provisioning transaction.
      work = null
      controller = null
      dictionary = null
      provisioner = null
    } catch (_: Throwable) {
      indices?.fill(-1)
      work?.close()
      try {
        flow.markSetupFailed()
      } catch (_: Throwable) {
        // The work may already have closed the native draft.
      }
      controller = null
      dictionary = null
      provisioner = null
      transactionUi = TransactionUi.FAILED
      if (setupRecord?.phase == NativeIdentitySetupJournalPhase.COMMITTING) {
        ensureJournalTerminal(NativeIdentitySetupJournalOutcome.INTERRUPTED)
      }
      clearSensitiveViews()
      renderCurrentUi()
    }
  }

  private fun handleBack() {
    if (cancelPrompt) { cancelPrompt = false; renderCurrentUi(); return }
    if (transactionUi == TransactionUi.COMMITTING) return
    if (transactionUi == TransactionUi.FAILED) {
      finishInterrupted()
      return
    }
    val flow = controller
    if (flow == null) {
      finishInterrupted()
      return
    }
    performSetupAction(activeRenderGeneration) {
      when (flow.handleBack()) {
        RecoveryBackResult.UPDATED -> Unit
        RecoveryBackResult.CANCEL -> { cancelPrompt = true }
        RecoveryBackResult.BLOCKED -> Unit
      }
    }
  }

  private fun performSetupAction(
    expectedGeneration: Long,
    renderAfterAction: Boolean = true,
    action: () -> Unit,
  ) {
    setupActionGuard.perform(
      expectedGeneration = expectedGeneration,
      currentGeneration = activeRenderGeneration,
      setupEnabled = !terminal.get() && transactionUi == TransactionUi.SETUP,
      advancing = false,
      nowMs = 0L,
      action = action,
      render = { if (renderAfterAction) renderCurrentUi() },
      failClosed = ::failSetupUi,
    )
  }

  private fun performAdvancingSetupAction(
    expectedGeneration: Long,
    renderAfterAction: Boolean = true,
    action: () -> Unit,
  ) {
    setupActionGuard.perform(
      expectedGeneration = expectedGeneration,
      currentGeneration = activeRenderGeneration,
      setupEnabled = !terminal.get() && transactionUi == TransactionUi.SETUP,
      advancing = true,
      nowMs = SystemClock.elapsedRealtime(),
      action = action,
      render = { if (renderAfterAction) renderCurrentUi() },
      failClosed = ::failSetupUi,
    )
  }

  private fun failSetupUi() {
    if (terminal.get() || transactionUi == TransactionUi.COMMITTING) return
    try {
      val failedController = controller
      controller = null
      dictionary = null
      provisioner = null
      transactionUi = TransactionUi.FAILED
      try {
        failedController?.markSetupFailed()
      } catch (_: Throwable) {
        try {
          failedController?.close()
        } catch (_: Throwable) {
          // The generic terminal UI still must not expose the native failure.
        }
      }
      clearSensitiveViews()
      if (interactive) {
        try {
          renderCurrentUi()
        } catch (_: Throwable) {
          forceFinishCancelledAfterUiFailure()
        }
      }
    } catch (_: Throwable) {
      forceFinishCancelledAfterUiFailure()
    }
  }

  /** Last-resort no-throw terminal path used only when even generic failure UI cannot render. */
  private fun forceFinishCancelledAfterUiFailure() {
    val journalTerminal = ensureJournalTerminal(
      NativeIdentitySetupJournalOutcome.INTERRUPTED,
    )
    terminal.set(true)
    try {
      foregroundGate.markBackground()
    } catch (_: Throwable) {
      // Continue removing every remaining reference.
    }
    try {
      clearSensitiveViews()
    } catch (_: Throwable) {
      // clearSensitiveViews is no-throw by construction; retain the outer guard.
    }
    val abandonedController = controller
    controller = null
    dictionary = null
    provisioner = null
    pendingMode = null
    try {
      abandonedController?.close()
    } catch (_: Throwable) {
      // Native cleanup failure must not re-enter the main loop.
    }
    if (journalTerminal) {
      try {
        setTerminalResult(NativeIdentitySetupOutcome.INTERRUPTED)
      } catch (_: Throwable) {
        // A malformed/missing explicit result remains only a reconciliation wake.
      }
    }
    try {
      finish()
    } catch (_: Throwable) {
      // No recovery material or diagnostic is reflected outside this Activity.
    }
  }

  private fun finishInterrupted() {
    if (transactionUi == TransactionUi.COMMITTING) {
      handleVisibilityLoss()
      return
    }
    finishTerminal(NativeIdentitySetupOutcome.INTERRUPTED)
  }

  private fun finishUserCancelled() {
    if (transactionUi == TransactionUi.COMMITTING) return
    finishTerminal(NativeIdentitySetupOutcome.USER_CANCELLED)
  }

  private fun finishTerminal(outcome: NativeIdentitySetupOutcome) {
    check(outcome != NativeIdentitySetupOutcome.COMMITTED)
    val durableOutcome = when (outcome) {
      NativeIdentitySetupOutcome.USER_CANCELLED ->
        NativeIdentitySetupJournalOutcome.USER_CANCELLED
      NativeIdentitySetupOutcome.INTERRUPTED ->
        NativeIdentitySetupJournalOutcome.INTERRUPTED
      NativeIdentitySetupOutcome.COMMITTED -> error("committed outcome is handled separately")
    }
    if (!ensureJournalTerminal(durableOutcome)) {
      finishWithoutCorrelatedResult()
      return
    }
    if (!terminal.compareAndSet(false, true)) return
    foregroundGate.markBackground()
    clearSensitiveViews()
    controller?.close()
    controller = null
    setTerminalResult(outcome)
    finish()
  }

  private fun finishAlreadyProvisioned() {
    // The pre-existing vault is authoritative, while PREPARED/ACTIVE can only
    // persist an interrupted tombstone. Reconciliation upgrades it to
    // committed after the strict vault read.
    finishCommitted(NativeIdentitySetupJournalOutcome.INTERRUPTED)
  }

  private fun finishCommitted(durableOutcome: NativeIdentitySetupJournalOutcome) {
    if (!ensureJournalTerminal(durableOutcome)) {
      finishWithoutCorrelatedResult()
      return
    }
    if (!terminal.compareAndSet(false, true)) return
    foregroundGate.markBackground()
    clearSensitiveViews()
    setTerminalResult(NativeIdentitySetupOutcome.COMMITTED)
    finish()
  }

  private fun finishAfterSettledFailure() {
    val vaultPresent = try {
      NativeIdentityVault(applicationContext).hasIdentity()
    } catch (_: Throwable) {
      null
    }
    if (vaultPresent == true) {
      finishCommitted(NativeIdentitySetupJournalOutcome.COMMITTED)
      return
    }
    if (vaultPresent == false) {
      ensureJournalTerminal(NativeIdentitySetupJournalOutcome.INTERRUPTED)
    }
    transactionUi = TransactionUi.FAILED
    clearSensitiveViews()
    if (interactive) renderCurrentUi()
  }

  private fun setTerminalResult(outcome: NativeIdentitySetupOutcome) {
    val record = setupRecord ?: return
    val lease = setupLease ?: return
    if (
      record.phase != NativeIdentitySetupJournalPhase.TERMINAL ||
        record.attemptId != lease.attemptId ||
        record.processIncarnationId != lease.ownerProcessIncarnationId
    ) return
    val resultCode =
      if (outcome == NativeIdentitySetupOutcome.COMMITTED) RESULT_OK else RESULT_CANCELED
    val result = Intent().putExtra(EXTRA_RESULT_OUTCOME, outcome.bridgeValue)
    result.putExtra(EXTRA_RESULT_LEASE_ID, lease.id)
    result.putExtra(EXTRA_RESULT_ATTEMPT_ID, lease.attemptId.toString())
    result.putExtra(
      EXTRA_RESULT_PROCESS_INCARNATION_ID,
      lease.ownerProcessIncarnationId.toString(),
    )
    setResult(resultCode, result)
  }

  private fun transitionJournalPhase(
    nextPhase: NativeIdentitySetupJournalPhase,
  ): NativeIdentitySetupJournalRecord? {
    val durableJournal = setupJournal ?: return null
    repeat(2) {
      val expected = setupRecord ?: return null
      if (expected.phase == nextPhase) return expected
      try {
        return durableJournal.transition(expected, nextPhase)
          .also { setupRecord = it }
      } catch (_: Throwable) {
        val current = readExactAttemptOrNull() ?: return null
        if (current == expected) return null
        if (!expected.isAllowedSuccessor(current)) return null
        setupRecord = current
      }
    }
    return null
  }

  private fun ensureJournalTerminal(
    outcome: NativeIdentitySetupJournalOutcome,
  ): Boolean {
    val durableJournal = setupJournal ?: return false
    repeat(3) {
      val expected = setupRecord ?: return false
      if (expected.phase == NativeIdentitySetupJournalPhase.TERMINAL) {
        return expected.outcome == outcome
      }
      try {
        val terminalRecord = durableJournal.transition(
          expected = expected,
          nextPhase = NativeIdentitySetupJournalPhase.TERMINAL,
          outcome = outcome,
        )
        setupRecord = terminalRecord
        return true
      } catch (_: Throwable) {
        val current = readExactAttemptOrNull() ?: return false
        if (current == expected) return false
        if (!expected.isAllowedSuccessor(current)) return false
        setupRecord = current
      }
    }
    return false
  }

  private fun readExactAttemptOrNull(): NativeIdentitySetupJournalRecord? {
    val expected = setupRecord ?: return null
    val current = try {
      setupJournal?.readOrNull()
    } catch (_: Throwable) {
      null
    } ?: return null
    return current.takeIf { record ->
      record.attemptId == expected.attemptId &&
        record.processIncarnationId == expected.processIncarnationId &&
        record.mode == expected.mode
    }
  }

  private fun finishWithoutCorrelatedResult() {
    if (!terminal.compareAndSet(false, true)) return
    try {
      foregroundGate.markBackground()
    } catch (_: Throwable) {
      // Continue wiping and closing the Activity without an explicit result.
    }
    clearSensitiveViews()
    try {
      controller?.close()
    } catch (_: Throwable) {
      // No diagnostic crosses the Activity boundary.
    }
    controller = null
    dictionary = null
    provisioner = null
    pendingMode = null
    finish()
  }

  private fun handleVisibilityLoss() {
    foregroundGate.markBackground()
    clearSensitiveViews()
    if (transactionUi == TransactionUi.COMMITTING) return
    if (!isChangingConfigurations && !isFinishing && !terminal.get()) {
      finishTerminal(NativeIdentitySetupOutcome.INTERRUPTED)
    }
  }

  private fun reconcileInteractive(cancelOnLoss: Boolean) {
    val shouldBeInteractive = resumed && windowFocused && !terminal.get()
    if (shouldBeInteractive) {
      interactive = true
      foregroundGate.markForeground()
      if (sensitiveRoot == null) renderCurrentUi()
      return
    }

    val lostInteractiveSession = interactive
    interactive = false
    if (lostInteractiveSession || cancelOnLoss) handleVisibilityLoss()
  }

  private fun brandHeader(): View {
    val row = LinearLayout(this).apply {
      orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
      layoutParams = fullWidthCell(); minimumHeight = dp(56)
    }
    val generation = activeRenderGeneration
    val stage = controller?.stage
    val canNavigate = transactionUi == TransactionUi.SETUP
    if (canNavigate) row.addOwnedButton(secondaryButton("‹") {
      performSetupAction(generation, renderAfterAction = false) { handleBack() }
    }.apply {
      contentDescription = getString(R.string.recovery_back)
    }, LinearLayout.LayoutParams(dp(48), ViewGroup.LayoutParams.WRAP_CONTENT))
    row.addView(bodyText(getString(when {
      transactionUi == TransactionUi.FAILED -> R.string.recovery_setup_header
      controller?.mode == RecoveryMode.RESTORE -> R.string.recovery_restore_header
      stage == RecoveryStage.CREATE_REVIEW -> R.string.recovery_phrase_header
      stage == RecoveryStage.CREATE_CHALLENGE -> R.string.recovery_check_header
      else -> R.string.recovery_create_header
    })).apply { gravity = Gravity.CENTER; setPadding(0, 0, 0, 0) }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
    if (canNavigate) row.addOwnedButton(secondaryButton(getString(R.string.recovery_cancel_short)) {
      performSetupAction(generation) { cancelPrompt = true }
    }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    return LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL; addView(row)
      if (transactionUi != TransactionUi.FAILED && !cancelPrompt) {
        addView(ProgressBar(this@RecoveryActivity, null, android.R.attr.progressBarStyleHorizontal).apply {
          isIndeterminate = false; max = 3
          progress = when (stage) { RecoveryStage.CREATE_REVIEW, RecoveryStage.RESTORE_ENTRY -> 1; RecoveryStage.CREATE_CHALLENGE -> 2; else -> 3 }
          progressTintList = android.content.res.ColorStateList.valueOf(color(R.color.recoveryAccent))
          importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(2)))
      }
    }
  }

  private fun addRecoveryWordGrid(
    parent: ViewGroup,
    flow: RecoveryFlowController,
    words: RecoveryWordDictionary,
  ) {
    val ownedIndices = IntArray(flow.wordCount()) { position -> flow.wordIndex(position) }
    var grid: RecoveryPhraseGridView? = null
    var ownershipTransferred = false
    try {
      grid = RecoveryPhraseGridView(
        context = this,
        dictionary = words,
        ownedIndices = ownedIndices,
      ).apply {
        setPadding(0, 0, 0, 0)
        if (flow.mode == RecoveryMode.CREATE && !wordsVisible) visibility = View.INVISIBLE
        layoutParams = LinearLayout.LayoutParams(
          ViewGroup.LayoutParams.MATCH_PARENT,
          ViewGroup.LayoutParams.WRAP_CONTENT,
        )
        tag = SECRET_VIEW_TAG
      }
      parent.addView(grid)
      ownershipTransferred = true
    } catch (failure: Throwable) {
      grid?.wipe()
      throw failure
    } finally {
      if (!ownershipTransferred) ownedIndices.fill(-1)
    }
  }

  private fun addAlphabetKeyboard(
    parent: ViewGroup,
    flow: RecoveryFlowController,
    generation: Long,
  ) {
    val grid = GridLayout(this).apply {
      columnCount = RecoveryUiSafety.alphabetColumns(
        screenWidthDp = resources.configuration.screenWidthDp,
        fontScale = resources.configuration.fontScale,
      )
      alignmentMode = GridLayout.ALIGN_BOUNDS
      useDefaultMargins = false
      layoutParams = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT,
      )
    }
    parent.addView(grid)
    fun addKey(button: Button) {
      try {
        grid.addView(button, GridLayout.LayoutParams().apply {
          width = 0; height = ViewGroup.LayoutParams.WRAP_CONTENT
          columnSpec = GridLayout.spec(GridLayout.UNDEFINED, 1f)
          setMargins(0, dp(2), 0, dp(2))
        })
      } catch (failure: Throwable) { button.setOnClickListener(null); throw failure }
    }
    for (letter in "QWERTYUIOPASDFGHJKLZXCVBNM") {
      val button = compactButton(letter.toString()) {
        performSetupAction(generation) { flow.appendInput(letter.lowercaseChar()) }
      }
      addKey(button)
    }
    addKey(compactButton("⌫") { performSetupAction(generation) { flow.eraseInput() } }.apply { contentDescription = getString(R.string.recovery_erase) })
    addKey(compactButton("×") { performSetupAction(generation) { while (flow.eraseInput()) Unit } }.apply { contentDescription = getString(R.string.recovery_clear) })
  }

  private fun titleText(value: String): TextView = TextView(this).apply {
    text = value
    setTextColor(color(R.color.recoveryText))
    textSize = 28f
    typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
    setLineSpacing(0f, 1.08f)
  }

  private fun bodyText(value: String): TextView = TextView(this).apply {
    text = value
    setTextColor(color(R.color.recoveryTextMuted))
    textSize = 15f
    setLineSpacing(0f, 1.25f)
    setPadding(0, dp(10), 0, 0)
  }

  private fun eyebrowText(value: String): TextView = TextView(this).apply {
    text = value
    setTextColor(color(R.color.recoveryAccent))
    textSize = 12f
    typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
    letterSpacing = 0.08f
  }

  private fun privacyNotice(): TextView = bodyText(
    getString(R.string.recovery_accessibility_notice),
  ).apply {
    textSize = 13f
    setCompoundDrawablesWithIntrinsicBounds(android.R.drawable.ic_lock_lock, 0, 0, 0)
    compoundDrawablePadding = dp(8)
  }

  private fun issueText(value: String): TextView = bodyText(value).apply {
    setTextColor(color(R.color.recoveryDanger))
    announceForAccessibility(value)
  }

  private fun primaryButton(value: String, action: () -> Unit): Button =
    actionButton(
      value,
      R.color.recoveryPrimary,
      R.color.recoveryPrimaryPressed,
      R.color.recoveryPrimaryText,
      action,
    )

  private fun secondaryButton(value: String, action: () -> Unit): Button =
    actionButton(
      value,
      R.color.recoveryBackground,
      R.color.recoverySurfaceFocused,
      R.color.recoveryTextMuted,
      action,
    )

  private fun secretChoiceButton(
    value: String,
    wordIndex: Int,
    action: (Int) -> Unit,
  ): RecoveryWordChoiceButton = RecoveryWordChoiceButton(this, value, wordIndex, action).apply {
    layoutParams = LinearLayout.LayoutParams(
      ViewGroup.LayoutParams.MATCH_PARENT,
      ViewGroup.LayoutParams.WRAP_CONTENT,
    )
    tag = SECRET_VIEW_TAG
  }

  private fun secretChoicePlaceholder(): RecoveryWordChoiceButton =
    RecoveryWordChoiceButton(this, "", -1, null).apply {
      layoutParams = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT,
      )
      visibility = View.INVISIBLE
      isClickable = false
      isFocusable = false
      setOnClickListener(null)
      tag = SECRET_VIEW_TAG
    }

  private fun addSecretChoiceCell(
    parent: GridLayout,
    button: RecoveryWordChoiceButton,
  ) {
    try {
      parent.addView(button, gridCell())
    } catch (failure: Throwable) {
      button.wipe()
      throw failure
    }
  }

  private fun compactButton(value: String, action: () -> Unit): Button =
    actionButton(
      value,
      R.color.recoverySurfaceRaised,
      R.color.recoverySurfaceFocused,
      R.color.recoveryText,
      action,
    ).apply {
      minWidth = dp(48)
      minHeight = dp(48); minimumHeight = dp(48)
      setPadding(dp(4), 0, dp(4), 0)
    }

  private fun actionButton(
    value: String,
    backgroundColor: Int,
    activeBackgroundColor: Int,
    textColor: Int,
    action: () -> Unit,
  ): Button = Button(this).apply {
    text = value
    isAllCaps = false
    textSize = 16f
    setTextColor(color(textColor))
    background = statefulRoundedSurface(
      restingColorResource = backgroundColor,
      activeColorResource = activeBackgroundColor,
      radiusDp = 16,
      strokeColorResource = R.color.recoveryBorder,
    )
    layoutParams = LinearLayout.LayoutParams(
      ViewGroup.LayoutParams.MATCH_PARENT,
      ViewGroup.LayoutParams.WRAP_CONTENT,
    )
    minHeight = dp(52)
    minimumHeight = dp(52)
    filterTouchesWhenObscured = true
    isSaveEnabled = false
    setOnClickListener { action() }
  }

  private fun ViewGroup.addOwnedButton(
    button: Button,
    params: ViewGroup.LayoutParams? = null,
  ) {
    try {
      if (params == null) addView(button) else addView(button, params)
    } catch (failure: Throwable) {
      button.setOnClickListener(null)
      throw failure
    }
  }

  private fun roundedSurface(
    colorResource: Int,
    radiusDp: Int,
    strokeColorResource: Int? = null,
    strokeWidthDp: Int = 1,
  ): GradientDrawable =
    GradientDrawable().apply {
      shape = GradientDrawable.RECTANGLE
      cornerRadius = dp(radiusDp).toFloat()
      setColor(color(colorResource))
      if (strokeColorResource != null) setStroke(dp(strokeWidthDp), color(strokeColorResource))
    }

  private fun statefulRoundedSurface(
    restingColorResource: Int,
    activeColorResource: Int,
    radiusDp: Int,
    strokeColorResource: Int,
  ): StateListDrawable = StateListDrawable().apply {
    val active = roundedSurface(
      activeColorResource,
      radiusDp,
      R.color.recoveryPrimaryText,
      ACTIVE_OUTLINE_WIDTH_DP,
    )
    addState(intArrayOf(android.R.attr.state_pressed), active)
    addState(
      intArrayOf(android.R.attr.state_focused),
      roundedSurface(
        activeColorResource,
        radiusDp,
        R.color.recoveryPrimaryText,
        ACTIVE_OUTLINE_WIDTH_DP,
      ),
    )
    addState(
      intArrayOf(android.R.attr.state_hovered),
      roundedSurface(
        activeColorResource,
        radiusDp,
        R.color.recoveryPrimaryText,
        ACTIVE_OUTLINE_WIDTH_DP,
      ),
    )
    addState(
      intArrayOf(),
      roundedSurface(restingColorResource, radiusDp, strokeColorResource),
    )
  }

  private fun clearSensitiveViews() {
    activeRenderGeneration =
      if (activeRenderGeneration == Long.MAX_VALUE) 1L else activeRenderGeneration + 1L
    val root = sensitiveRoot
    sensitiveRoot = null
    secureScroll = null
    stageFooter = null

    fun clear(view: View) {
      try {
        view.animate().cancel()
        if (view is CompoundButton) view.setOnCheckedChangeListener(null)
        if (view is Button) view.setOnClickListener(null)
        if (view is RecoveryPhraseGridView) view.wipe()
        if (view is RecoveryPrivateInputView) view.wipe()
        if (view is RecoveryWordChoiceButton) view.wipe()
        if (view.tag === SECRET_VIEW_TAG && view is TextView) view.text = ""
      } catch (_: Throwable) {
        // Continue wiping the rest of the owned tree.
      }
      if (view is ViewGroup) {
        val childCount = try {
          view.childCount
        } catch (_: Throwable) {
          0
        }
        for (index in 0 until childCount) {
          try {
            clear(view.getChildAt(index))
          } catch (_: Throwable) {
            // One malformed child must not prevent cleanup of its siblings.
          }
        }
      }
    }
    if (root != null) {
      clear(root)
      try {
        root.removeAllViews()
      } catch (_: Throwable) {
        // References above are already invalidated and callbacks were cleared.
      }
    }
  }

  private fun weightedCell(): LinearLayout.LayoutParams =
    LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)

  private fun fullWidthCell(): LinearLayout.LayoutParams =
    LinearLayout.LayoutParams(
      ViewGroup.LayoutParams.MATCH_PARENT,
      ViewGroup.LayoutParams.WRAP_CONTENT,
    )

  private fun gridCell(): GridLayout.LayoutParams =
    GridLayout.LayoutParams().apply {
      width = 0
      height = ViewGroup.LayoutParams.WRAP_CONTENT
      columnSpec = GridLayout.spec(GridLayout.UNDEFINED, 1f)
      setMargins(dp(4), dp(4), dp(4), dp(4))
    }

  private fun space(sizeDp: Int): Space = Space(this).apply {
    layoutParams = LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp))
  }

  private fun color(resource: Int): Int = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
    getColor(resource)
  } else {
    @Suppress("DEPRECATION")
    resources.getColor(resource)
  }

  private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

  private fun isLargeFont(): Boolean =
    resources.configuration.fontScale >= LARGE_FONT_SCALE

  private fun View.excludeFromAutofill(hideDescendants: Boolean = false) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      importantForAutofill =
        if (hideDescendants) {
          View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        } else {
          View.IMPORTANT_FOR_AUTOFILL_NO
        }
    }
  }

  private fun View.excludeFromContentCapture(hideDescendants: Boolean = false) {
    RecoveryContentCapture.exclude(this, hideDescendants)
  }

  companion object {
    private const val EXTRA_MODE = "io.veil.mobile.recovery.MODE"
    private const val EXTRA_LEASE_ID = "io.veil.mobile.recovery.LEASE_ID"
    private const val EXTRA_ATTEMPT_ID = "io.veil.mobile.recovery.ATTEMPT_ID"
    private const val EXTRA_PROCESS_INCARNATION_ID =
      "io.veil.mobile.recovery.PROCESS_INCARNATION_ID"
    private const val EXTRA_RESULT_LEASE_ID = "io.veil.mobile.recovery.RESULT_LEASE_ID"
    private const val EXTRA_RESULT_ATTEMPT_ID = "io.veil.mobile.recovery.RESULT_ATTEMPT_ID"
    private const val EXTRA_RESULT_PROCESS_INCARNATION_ID =
      "io.veil.mobile.recovery.RESULT_PROCESS_INCARNATION_ID"
    private const val EXTRA_RESULT_OUTCOME = "io.veil.mobile.recovery.RESULT_OUTCOME"
    private const val INVALID_LEASE_ID = -1L
    private const val ROOT_HORIZONTAL_INSET_DP = 24
    private const val ISLAND_MAX_WIDTH_DP = 520
    private const val ADVANCING_ACTION_DEBOUNCE_MS = 400L
    private const val SUGGESTION_COLUMN_COUNT = 2
    private const val SUGGESTION_SLOT_COUNT = 4
    private const val LARGE_FONT_SCALE = 1.5f
    private const val ACTIVE_OUTLINE_WIDTH_DP = 2
    private val SECRET_VIEW_TAG = Any()
    private val CANONICAL_UUID_V4 = Regex(
      "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    )

    fun intent(
      context: Context,
      mode: RecoveryMode,
      lease: NativeIdentitySetupCoordinator.Lease,
    ): Intent =
      Intent(context, RecoveryActivity::class.java).apply {
        putExtra(EXTRA_MODE, mode.toBridge())
        putExtra(EXTRA_LEASE_ID, lease.id)
        putExtra(EXTRA_ATTEMPT_ID, lease.attemptId.toString())
        putExtra(
          EXTRA_PROCESS_INCARNATION_ID,
          lease.ownerProcessIncarnationId.toString(),
        )
        addFlags(Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS)
      }

    fun resultLeaseId(data: Intent?): Long? {
      if (data == null) return null
      return try {
        if (!data.hasExtra(EXTRA_RESULT_LEASE_ID)) return null
        data.getLongExtra(EXTRA_RESULT_LEASE_ID, INVALID_LEASE_ID).takeIf { it > 0L }
      } catch (_: Throwable) {
        null
      }
    }

    fun resultOutcome(data: Intent?): NativeIdentitySetupOutcome? {
      if (data == null) return null
      return try {
        if (!data.hasExtra(EXTRA_RESULT_OUTCOME)) return null
        NativeIdentitySetupOutcome.fromBridge(data.getStringExtra(EXTRA_RESULT_OUTCOME))
      } catch (_: Throwable) {
        null
      }
    }

    fun resultAttemptId(data: Intent?): UUID? =
      resultUuid(data, EXTRA_RESULT_ATTEMPT_ID)

    fun resultProcessIncarnationId(data: Intent?): UUID? =
      resultUuid(data, EXTRA_RESULT_PROCESS_INCARNATION_ID)

    private fun resultUuid(data: Intent?, key: String): UUID? {
      if (data == null) return null
      return try {
        if (!data.hasExtra(key)) return null
        parseCanonicalUuid(data.getStringExtra(key))
      } catch (_: Throwable) {
        null
      }
    }

    private fun parseCanonicalUuid(value: String?): UUID? {
      if (value == null || !CANONICAL_UUID_V4.matches(value)) return null
      return try {
        UUID.fromString(value).takeIf { uuid -> uuid.version() == 4 && uuid.variant() == 2 }
      } catch (_: IllegalArgumentException) {
        null
      }
    }

    private fun readLaunchCorrelation(data: Intent?): RecoveryLaunchCorrelation? {
      if (data == null) return null
      return try {
        if (
          !data.hasExtra(EXTRA_MODE) ||
            !data.hasExtra(EXTRA_LEASE_ID) ||
            !data.hasExtra(EXTRA_ATTEMPT_ID) ||
            !data.hasExtra(EXTRA_PROCESS_INCARNATION_ID)
        ) return null
        val mode = data.getStringExtra(EXTRA_MODE)?.let(RecoveryMode::fromBridge) ?: return null
        val leaseId = data.getLongExtra(EXTRA_LEASE_ID, INVALID_LEASE_ID)
        val attemptId = parseCanonicalUuid(data.getStringExtra(EXTRA_ATTEMPT_ID)) ?: return null
        val processIncarnationId =
          parseCanonicalUuid(data.getStringExtra(EXTRA_PROCESS_INCARNATION_ID)) ?: return null
        if (leaseId <= 0L || attemptId == processIncarnationId) return null
        RecoveryLaunchCorrelation(mode, leaseId, attemptId, processIncarnationId)
      } catch (_: Throwable) {
        null
      }
    }
  }
}

private class RecoveryLaunchCorrelation(
  val mode: RecoveryMode,
  val leaseId: Long,
  val attemptId: UUID,
  val processIncarnationId: UUID,
) {
  override fun toString(): String = "RecoveryLaunchCorrelation(redacted)"
}

private enum class TransactionUi {
  SETUP,
  COMMITTING,
  FAILED,
}

internal enum class NativeIdentitySetupOutcome(val bridgeValue: String) {
  COMMITTED("committed"),
  USER_CANCELLED("user_cancelled"),
  INTERRUPTED("interrupted");

  companion object {
    fun fromBridge(value: String?): NativeIdentitySetupOutcome? =
      entries.firstOrNull { outcome -> outcome.bridgeValue == value }
  }
}

@android.annotation.SuppressLint("ViewConstructor")
private class RecoveryIslandLayout(
  context: Context,
  maxWidthDp: Int,
) : LinearLayout(context) {
  private val maxWidthPx = (maxWidthDp * resources.displayMetrics.density).toInt()

  override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
    val widthMode = View.MeasureSpec.getMode(widthMeasureSpec)
    val widthSize = View.MeasureSpec.getSize(widthMeasureSpec)
    val cappedWidth = minOf(widthSize, maxWidthPx)
    val cappedWidthSpec = when (widthMode) {
      View.MeasureSpec.EXACTLY -> View.MeasureSpec.makeMeasureSpec(cappedWidth, View.MeasureSpec.EXACTLY)
      View.MeasureSpec.AT_MOST -> View.MeasureSpec.makeMeasureSpec(cappedWidth, View.MeasureSpec.AT_MOST)
      else -> View.MeasureSpec.makeMeasureSpec(maxWidthPx, View.MeasureSpec.AT_MOST)
    }
    super.onMeasure(cappedWidthSpec, heightMeasureSpec)
  }
}

private data class RecoverySafeInsets(
  val left: Int,
  val top: Int,
  val right: Int,
  val bottom: Int,
)

@android.annotation.TargetApi(Build.VERSION_CODES.P)
private object Api28Cutout {
  fun safeInsets(insets: WindowInsets): RecoverySafeInsets {
    val cutout = insets.displayCutout
    return RecoverySafeInsets(
      left = cutout?.safeInsetLeft ?: 0,
      top = cutout?.safeInsetTop ?: 0,
      right = cutout?.safeInsetRight ?: 0,
      bottom = cutout?.safeInsetBottom ?: 0,
    )
  }
}

@android.annotation.TargetApi(Build.VERSION_CODES.TIRAMISU)
private object Api33Back {
  fun register(activity: RecoveryActivity, action: () -> Unit): Any {
    val callback = android.window.OnBackInvokedCallback { action() }
    activity.onBackInvokedDispatcher.registerOnBackInvokedCallback(
      android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT,
      callback,
    )
    return callback
  }

  fun unregister(activity: RecoveryActivity, callback: Any) {
    activity.onBackInvokedDispatcher.unregisterOnBackInvokedCallback(
      callback as android.window.OnBackInvokedCallback,
    )
  }
}
