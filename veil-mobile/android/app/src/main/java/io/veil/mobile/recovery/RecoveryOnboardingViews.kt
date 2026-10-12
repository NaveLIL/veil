package io.veil.mobile.recovery

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.os.Build
import android.provider.Settings
import android.view.View
import android.view.animation.PathInterpolator
import android.widget.FrameLayout
import io.veil.mobile.R

/** Non-secret presentation policy only; no recovery/runtime authority. */
internal object RecoveryOnboardingMotion {
  fun enabled(context: Context): Boolean = try {
    if (Build.VERSION.SDK_INT >= 26) ValueAnimator.areAnimatorsEnabled()
    else Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) > 0f
  } catch (_: Throwable) { false }

  fun enter(view: View, reverse: Boolean = false) {
    view.animate().cancel()
    if (!enabled(view.context)) { view.alpha = 1f; view.translationX = 0f; return }
    view.alpha = 0f
    view.translationX = (if (reverse) -24f else 24f) * view.resources.displayMetrics.density
    view.animate().alpha(1f).translationX(0f).setDuration(260)
      .setInterpolator(PathInterpolator(0.22f, 1f, 0.36f, 1f)).start()
  }
}

/** One indeterminate arc around the canonical brand. Stops on detach. */
internal class RecoveryPendingMarkView(context: Context) : FrameLayout(context) {
  private val arc = PendingArc(context)
  init {
    importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
    isSaveEnabled = false
    addView(arc, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT))
    val size = (56 * resources.displayMetrics.density).toInt()
    addView(PhaseShiftMarkView(context), LayoutParams(size, size, android.view.Gravity.CENTER))
  }
  private class PendingArc(context: Context) : View(context) {
    private val track = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = context.getColor(R.color.recoveryBorder); style = Paint.Style.STROKE; strokeWidth = 2 * resources.displayMetrics.density }
    private val accent = Paint(track).apply { color = context.getColor(R.color.recoveryAccent); strokeCap = Paint.Cap.ROUND }
    private var turn = 0f
    private var animator: ValueAnimator? = null
    override fun onAttachedToWindow() {
      super.onAttachedToWindow()
      if (RecoveryOnboardingMotion.enabled(context)) {
        animator = ValueAnimator.ofFloat(0f, 360f).apply {
          duration = 1400; repeatCount = ValueAnimator.INFINITE
          interpolator = android.view.animation.LinearInterpolator()
          addUpdateListener { turn = it.animatedValue as Float; invalidate() }; start()
        }
      }
    }
    override fun onDraw(canvas: Canvas) {
      val inset = 3 * resources.displayMetrics.density
      canvas.drawOval(inset, inset, width - inset, height - inset, track)
      canvas.drawArc(inset, inset, width - inset, height - inset, -130f + turn, 100f, false, accent)
    }
    override fun onDetachedFromWindow() {
      animator?.cancel(); animator?.removeAllUpdateListeners(); animator = null
      super.onDetachedFromWindow()
    }
  }
}
