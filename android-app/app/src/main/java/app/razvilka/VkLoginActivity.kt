// SPDX-FileCopyrightText: 2026 amurcanov
// Логика двухфазной авторизации VK перенесена из CSQTT v2.5.0 (VkAuthWebViewManager.kt).
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package app.razvilka

import android.annotation.SuppressLint
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.TypedValue
import android.view.Gravity
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.net.URLDecoder

/**
 * Вход в аккаунт VK для режима «Авто ВК» (auto_js), по схеме upstream CSQTT:
 * 1. Фаза LOGIN: открываем https://vk.ru/, пользователь входит в аккаунт.
 * 2. Фаза TOKEN: как только появилась сессия (cookie remixsid или /feed),
 *    пробуем автоматически забрать access_token через VkTokenScraper;
 *    если не вышло — открываем OAuth (display=page) в WebView и ловим
 *    #access_token=… (с автоповтором при silent_token и неперманентном токене).
 */
class VkLoginActivity : ComponentActivity() {

    private enum class Phase { LOGIN, TOKEN }

    companion object {
        const val EXTRA_TOKEN = "token"
        const val EXTRA_ERROR = "error"

        private const val VK_LOGIN_URL = "https://vk.ru/"
        private const val VK_OAUTH_AUTH_URL_RU =
            "https://oauth.vk.ru/authorize" +
                "?client_id=7793118" +
                "&scope=1073737727" +
                "&redirect_uri=https%3A%2F%2Foauth.vk.ru%2Fblank.html" +
                "&display=page" +
                "&response_type=token" +
                "&revoke=1" +
                "&v=5.199"
        private const val VK_OAUTH_AUTH_URL_COM =
            "https://oauth.vk.com/authorize" +
                "?client_id=7793118" +
                "&scope=1073737727" +
                "&redirect_uri=https%3A%2F%2Foauth.vk.ru%2Fblank.html" +
                "&display=page" +
                "&response_type=token" +
                "&revoke=1" +
                "&v=5.199"

        private const val AUTH_TIMEOUT_MS = 300_000L
        private const val AUTH_MONITOR_INTERVAL_MS = 200L
        private const val AUTH_SILENT_RETRY_DELAY_MS = 1_500L

        private val VK_COOKIE_DOMAINS = listOf(
            "https://vk.com/",
            "https://vk.ru/",
            "https://id.vk.com/",
            "https://id.vk.ru/",
            "https://login.vk.com/",
            "https://login.vk.ru/",
            "https://m.vk.com/",
            "https://m.vk.ru/",
            "https://oauth.vk.com/",
            "https://oauth.vk.ru/",
        )

        private val FEED_HOSTS = setOf("vk.ru", "m.vk.ru", "vk.com", "m.vk.com")

        private val TOKEN_WAITING_HTML = """
            <!DOCTYPE html>
            <html>
            <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width,initial-scale=1">
                <style>
                    html, body {
                        width: 100%;
                        height: 100%;
                        margin: 0;
                        background: #1c1b1f;
                        color: #e6e1e5;
                        font-family: sans-serif;
                    }
                    body {
                        display: flex;
                        flex-direction: column;
                        align-items: center;
                        justify-content: center;
                        gap: 16px;
                    }
                    .title {
                        color: #70a9ff;
                        font-size: 20px;
                        font-weight: 600;
                    }
                    .sub {
                        color: #a0a0a8;
                        font-size: 14px;
                    }
                </style>
            </head>
            <body>
                <div class="title">Получение токена…</div>
                <div class="sub">Подождите несколько секунд</div>
            </body>
            </html>
        """.trimIndent()

        /** access_token из ссылки blank.html#access_token=… или сам токен. */
        fun extractToken(text: String): String? {
            val t = text.trim()
            val i = t.indexOf("access_token=")
            if (i < 0) return null
            val raw = t.substring(i + "access_token=".length)
                .substringBefore('&')
                .substringBefore('#')
            val decoded = runCatching { URLDecoder.decode(raw, "UTF-8") }.getOrDefault(raw)
            return decoded.ifBlank { null }
        }

        fun clearCookies() {
            runCatching {
                CookieManager.getInstance().apply {
                    removeAllCookies(null)
                    flush()
                }
            }
        }
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private var webView: WebView? = null
    private var statusView: TextView? = null
    private var activeJob: Job? = null

    private var phase = Phase.LOGIN
    private var done = false
    private var paused = false
    private var startedAt = 0L
    private var pausedAt = 0L
    private var lastUrl: String? = null
    private var silentRetryCount = 0
    private var feedRetryCount = 0
    private var nonPermanentRetried = false
    private var pendingAuthorizationUrl: String? = null
    private var scraperInFlight = false

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        startedAt = System.currentTimeMillis()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            fitsSystemWindows = true
            setBackgroundColor(Color.parseColor("#1c1b1f"))
        }

        val padH = dp(12)
        val padV = dp(8)
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(padH, padV, padH, padV)
            setBackgroundColor(Color.parseColor("#252429"))
        }

        val title = TextView(this).apply {
            text = "Войдите в аккаунт VK"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        }
        statusView = title

        val resetBtn = Button(this).apply { text = "Сброс" }
        val cancelBtn = Button(this).apply { text = getString(R.string.action_cancel) }

        topBar.addView(
            title,
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f),
        )
        topBar.addView(resetBtn)
        topBar.addView(cancelBtn)

        val web = WebView(this).apply {
            settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                javaScriptCanOpenWindowsAutomatically = true
                useWideViewPort = true
                loadWithOverviewMode = true
                setSupportZoom(false)
                builtInZoomControls = false
            }
            webChromeClient = WebChromeClient()
        }
        runCatching {
            CookieManager.getInstance().setAcceptCookie(true)
            CookieManager.getInstance().setAcceptThirdPartyCookies(web, true)
        }
        webView = web

        web.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(
                view: WebView?,
                request: WebResourceRequest?,
            ): Boolean {
                val uri = request?.url ?: return false
                val scheme = uri.scheme?.lowercase().orEmpty()
                // Не пускаем deep-link'и (vk://, vkid://, intent://), чтобы не выкидывало из WebView.
                if (scheme != "http" && scheme != "https" && scheme != "about") {
                    return true
                }
                if (phase == Phase.LOGIN && view != null) {
                    val host = uri.host?.lowercase().orEmpty()
                    val path = uri.path.orEmpty()
                    if ((host in FEED_HOSTS && path.startsWith("/feed")) || isVkLoggedIn()) {
                        switchToTokenPhase(view)
                        return true
                    }
                }
                return false
            }

            override fun shouldInterceptRequest(
                view: WebView?,
                request: WebResourceRequest?,
            ): WebResourceResponse? {
                if (request?.url?.lastPathSegment == "blank.html") {
                    return WebResourceResponse(
                        "text/html",
                        "utf-8",
                        200,
                        "OK",
                        mapOf("Cache-Control" to "no-store"),
                        ByteArrayInputStream(TOKEN_WAITING_HTML.toByteArray(Charsets.UTF_8)),
                    )
                }
                return null
            }

            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                if (phase == Phase.TOKEN && !scraperInFlight && !url.isNullOrBlank()) {
                    checkUrl(url)
                }
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                if (phase == Phase.TOKEN && !scraperInFlight && !url.isNullOrBlank()) {
                    checkUrl(url)
                }
            }

            override fun onReceivedError(
                view: WebView?,
                request: WebResourceRequest?,
                error: WebResourceError?,
            ) {
                if (request?.isForMainFrame != true || done || scraperInFlight) return
                val code = error?.errorCode ?: return
                val isNetworkError = code == ERROR_HOST_LOOKUP ||
                    code == ERROR_CONNECT ||
                    code == ERROR_TIMEOUT ||
                    code == ERROR_IO ||
                    code == ERROR_FAILED_SSL_HANDSHAKE
                if (isNetworkError) {
                    finishWith(null, "Не удалось открыть страницу VK — проверьте интернет")
                }
            }
        }

        cancelBtn.setOnClickListener { finishWith(null, null) }
        resetBtn.setOnClickListener { resetAndReload(web) }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                val w = webView
                if (phase == Phase.LOGIN && w != null && w.canGoBack()) {
                    w.goBack()
                } else {
                    finishWith(null, null)
                }
            }
        })

        root.addView(
            topBar,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ),
        )
        root.addView(
            web,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
        setContentView(root)

        if (isVkLoggedIn()) {
            switchToTokenPhase(web)
        } else {
            phase = Phase.LOGIN
            web.loadUrl(VK_LOGIN_URL)
        }
        scheduleMonitor()
    }

    override fun onPause() {
        super.onPause()
        if (!done && !paused) {
            paused = true
            pausedAt = System.currentTimeMillis()
            mainHandler.removeCallbacks(monitorTick)
            webView?.onPause()
        }
    }

    override fun onResume() {
        super.onResume()
        if (!done && paused) {
            val now = System.currentTimeMillis()
            if (pausedAt != 0L) {
                startedAt += (now - pausedAt).coerceAtLeast(0L)
                pausedAt = 0L
            }
            paused = false
            webView?.onResume()
            pendingAuthorizationUrl?.let { url ->
                pendingAuthorizationUrl = null
                repeatAuthorization(url)
            }
            scheduleMonitor()
        }
    }

    override fun onDestroy() {
        done = true
        activeJob?.cancel()
        activeJob = null
        mainHandler.removeCallbacksAndMessages(null)
        webView?.let { v ->
            runCatching { CookieManager.getInstance().flush() }
            runCatching {
                (v.parent as? ViewGroup)?.removeView(v)
                v.stopLoading()
                v.webViewClient = WebViewClient()
                v.loadUrl("about:blank")
                v.clearHistory()
                v.destroy()
            }
        }
        webView = null
        statusView = null
        super.onDestroy()
    }

    private fun resetAndReload(web: WebView) {
        activeJob?.cancel()
        activeJob = null
        mainHandler.removeCallbacksAndMessages(null)
        clearCookies()
        phase = Phase.LOGIN
        lastUrl = null
        silentRetryCount = 0
        feedRetryCount = 0
        nonPermanentRetried = false
        pendingAuthorizationUrl = null
        scraperInFlight = false
        startedAt = System.currentTimeMillis()
        statusView?.text = "Войдите в аккаунт VK"
        web.stopLoading()
        web.clearHistory()
        web.loadUrl(VK_LOGIN_URL)
        scheduleMonitor()
    }

    private fun scheduleMonitor() {
        mainHandler.removeCallbacks(monitorTick)
        if (!done && !paused) {
            mainHandler.postDelayed(monitorTick, AUTH_MONITOR_INTERVAL_MS)
        }
    }

    private val monitorTick = object : Runnable {
        override fun run() {
            if (done || paused) return
            val view = webView ?: return
            if (System.currentTimeMillis() - startedAt > AUTH_TIMEOUT_MS) {
                finishWith(null, "Тайм-аут ожидания токена VK")
                return
            }

            when (phase) {
                Phase.LOGIN -> {
                    if (isVkLoggedIn()) {
                        switchToTokenPhase(view)
                    } else {
                        val currentUrl = view.url.orEmpty()
                        val uri = runCatching { Uri.parse(currentUrl) }.getOrNull()
                        val host = uri?.host?.lowercase().orEmpty()
                        val path = uri?.path.orEmpty()
                        if (host in FEED_HOSTS && (path.startsWith("/feed") || path.startsWith("/im"))) {
                            switchToTokenPhase(view)
                        } else if (host in FEED_HOSTS) {
                            view.evaluateJavascript(
                                "(function() {" +
                                    "if (!document.body) return false;" +
                                    "if (document.querySelector('input[type=\"password\"], input[name=\"login\"], input[name=\"email\"]')) return false;" +
                                    "var t = document.body.innerText || '';" +
                                    "return t.indexOf('Мессенджер') !== -1 || t.indexOf('Лента') !== -1;" +
                                    "})();",
                            ) { result ->
                                if (result == "true" && !done && phase == Phase.LOGIN) {
                                    switchToTokenPhase(view)
                                }
                            }
                        }
                    }
                }
                Phase.TOKEN -> {
                    if (!scraperInFlight) {
                        val url = view.url.orEmpty()
                        if (url.isNotBlank()) {
                            checkUrl(url)
                            val uri = runCatching { Uri.parse(url) }.getOrNull()
                            val host = uri?.host?.lowercase().orEmpty()
                            val path = uri?.path.orEmpty()
                            if (!done && feedRetryCount < 2 &&
                                host in FEED_HOSTS && (path.startsWith("/feed") || path.startsWith("/im"))
                            ) {
                                feedRetryCount++
                                view.stopLoading()
                                view.loadDataWithBaseURL(null, TOKEN_WAITING_HTML, "text/html", "UTF-8", null)
                                runTokenScraper(view, fallbackUrl = VK_OAUTH_AUTH_URL_RU)
                            }
                        }
                    }
                }
            }

            scheduleMonitor()
        }
    }

    private fun switchToTokenPhase(view: WebView) {
        if (done || phase == Phase.TOKEN) return
        phase = Phase.TOKEN
        statusView?.text = "Получение токена…"
        lastUrl = null
        scraperInFlight = true
        view.stopLoading()
        view.loadDataWithBaseURL(null, TOKEN_WAITING_HTML, "text/html", "UTF-8", null)
        runTokenScraper(view, fallbackUrl = VK_OAUTH_AUTH_URL_RU)
    }

    private fun runTokenScraper(view: WebView, fallbackUrl: String) {
        scraperInFlight = true
        val cookieString = collectVkCookies()
        val userAgent = view.settings.userAgentString
            ?: "Mozilla/5.0 (Linux; Android 13; Mobile)"

        activeJob?.cancel()
        activeJob = CoroutineScope(Dispatchers.IO).launch {
            if (done) return@launch
            val result = VkTokenScraper.scrape(cookieString, userAgent)
            mainHandler.post {
                scraperInFlight = false
                if (done) return@post
                result.fold(
                    onSuccess = { payload -> finishWith(payload.token, null) },
                    onFailure = { repeatAuthorization(fallbackUrl) },
                )
            }
        }
    }

    private fun repeatAuthorization(url: String) {
        if (done) return
        if (paused) {
            pendingAuthorizationUrl = url
            return
        }
        val view = webView ?: return
        lastUrl = null
        view.loadUrl(url)
    }

    private fun checkUrl(url: String) {
        if (done || url == lastUrl) return
        lastUrl = url
        handleUrl(url)
    }

    private fun handleUrl(url: String) {
        val uri = runCatching { Uri.parse(url) }.getOrNull() ?: return
        val fragment = uri.encodedFragment ?: uri.fragment ?: return
        when {
            fragment.contains("access_token=") -> handleAccessToken(fragment)
            fragment.startsWith("payload=") -> {
                val host = uri.host?.lowercase().orEmpty()
                if (host == "oauth.vk.com" || host == "oauth.vk.ru" || host == "vkhost.github.io") {
                    handleSilentPayload(fragment)
                }
            }
            fragment.contains("error=") -> handleOAuthError(fragment)
        }
    }

    private fun handleAccessToken(fragment: String) {
        val params = parseFragmentParams(fragment)
        val token = params["access_token"]
        if (token.isNullOrBlank()) {
            finishWith(null, "Не удалось извлечь access_token из ответа VK")
            return
        }
        val expiresIn = params["expires_in"]?.toLongOrNull() ?: 0L
        if (expiresIn == 0L || nonPermanentRetried) {
            finishWith(token, null)
        } else {
            nonPermanentRetried = true
            repeatAuthorization(VK_OAUTH_AUTH_URL_RU)
        }
    }

    private fun handleSilentPayload(fragment: String) {
        val rawPayload = fragment.removePrefix("payload=").substringBefore('&')
        val payload = runCatching {
            JSONObject(URLDecoder.decode(rawPayload, "UTF-8"))
        }.getOrNull() ?: return
        if (payload.optString("type") != "silent_token") return
        if (payload.optString("token").isBlank()) return

        silentRetryCount++
        when (silentRetryCount) {
            1 -> mainHandler.postDelayed({
                if (!done) repeatAuthorization(VK_OAUTH_AUTH_URL_RU)
            }, AUTH_SILENT_RETRY_DELAY_MS)
            2 -> mainHandler.postDelayed({
                val view = webView
                if (!done && view != null) {
                    runTokenScraper(view, fallbackUrl = VK_OAUTH_AUTH_URL_COM)
                }
            }, AUTH_SILENT_RETRY_DELAY_MS)
            else -> finishWith(
                null,
                "VK вернул silent_token вместо access_token. Нажмите «Сброс» и войдите заново.",
            )
        }
    }

    private fun handleOAuthError(fragment: String) {
        val params = parseFragmentParams(fragment)
        val message = params["error_description"] ?: params["error"] ?: "Ошибка авторизации VK"
        finishWith(null, "VK не выдал токен: $message")
    }

    private fun parseFragmentParams(fragment: String): Map<String, String> {
        val result = HashMap<String, String>()
        fragment.split('&').forEach { part ->
            val eq = part.indexOf('=')
            if (eq <= 0) return@forEach
            val key = part.substring(0, eq)
            val raw = part.substring(eq + 1)
            val value = runCatching { URLDecoder.decode(raw, "UTF-8") }.getOrDefault(raw)
            result[key] = value
        }
        return result
    }

    private fun isVkLoggedIn(): Boolean {
        val manager = CookieManager.getInstance()
        return VK_COOKIE_DOMAINS.any { domain ->
            hasValidRemixSid(runCatching { manager.getCookie(domain) }.getOrNull())
        }
    }

    private fun hasValidRemixSid(cookieHeader: String?): Boolean {
        if (cookieHeader.isNullOrBlank()) return false
        return cookieHeader.split(';').any { pair ->
            val eq = pair.indexOf('=')
            if (eq <= 0) return@any false
            val name = pair.substring(0, eq).trim()
            val value = pair.substring(eq + 1).trim()
            (name == "remixsid" || name == "remixsid6") &&
                value.length > 8 &&
                !value.equals("DELETED", ignoreCase = true)
        }
    }

    private fun collectVkCookies(): String {
        val manager = CookieManager.getInstance()
        runCatching { manager.flush() }
        val merged = LinkedHashMap<String, String>()
        VK_COOKIE_DOMAINS.forEach { domain ->
            val raw = runCatching { manager.getCookie(domain) }.getOrNull().orEmpty()
            raw.split(';').forEach { part ->
                val eq = part.indexOf('=')
                if (eq <= 0) return@forEach
                val name = part.substring(0, eq).trim()
                val value = part.substring(eq + 1).trim()
                if (name.isEmpty()) return@forEach
                val isDeleted = value.isEmpty() || value.equals("DELETED", ignoreCase = true)
                if (!isDeleted || !merged.containsKey(name)) {
                    merged[name] = value
                }
            }
        }
        return merged.entries.joinToString("; ") { (k, v) -> "$k=$v" }
    }

    private fun finishWith(token: String?, error: String?) {
        if (done) return
        done = true
        activeJob?.cancel()
        activeJob = null
        mainHandler.removeCallbacksAndMessages(null)
        runCatching { CookieManager.getInstance().flush() }
        val data = Intent().putExtra(EXTRA_TOKEN, token).putExtra(EXTRA_ERROR, error)
        setResult(if (!token.isNullOrBlank()) RESULT_OK else RESULT_CANCELED, data)
        finish()
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics,
        ).toInt()
}
