// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
package app.razvilka

import android.annotation.SuppressLint
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.os.Bundle
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import androidx.activity.ComponentActivity

/**
 * Вход в аккаунт VK для режима «Авто ВК» (auto_js). Классический implicit
 * OAuth: после входа и подтверждения VK перенаправляет на blank.html с
 * #access_token=… во фрагменте — его и возвращаем. Приложение и scope —
 * как в upstream csqtt (VkAutoHash.VK_OAUTH_AUTH_URL).
 */
class VkLoginActivity : ComponentActivity() {

    companion object {
        const val EXTRA_TOKEN = "token"
        const val EXTRA_ERROR = "error"
        private const val AUTH_URL =
            "https://oauth.vk.ru/authorize" +
                "?client_id=7793118" +
                "&scope=1073737727" +
                "&redirect_uri=https%3A%2F%2Foauth.vk.ru%2Fblank.html" +
                "&display=mobile" +
                "&response_type=token" +
                "&revoke=1" +
                "&v=5.199"

        /** access_token из ссылки blank.html#access_token=… или сам токен. */
        fun extractToken(text: String): String? {
            val t = text.trim()
            val i = t.indexOf("access_token=")
            if (i < 0) return null
            return t.substring(i + "access_token=".length).substringBefore('&').ifBlank { null }
        }

        fun clearCookies() {
            CookieManager.getInstance().apply { removeAllCookies(null); flush() }
        }
    }

    private var done = false

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val web = WebView(this)
        val cancel = Button(this).apply { text = getString(R.string.action_cancel) }

        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        CookieManager.getInstance().setAcceptCookie(true)
        web.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean =
                handle(request?.url?.toString())
            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                handle(url)
            }
        }
        web.loadUrl(AUTH_URL)

        cancel.setOnClickListener { finishWith(null, null) }
        root.addView(cancel)
        root.addView(web, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.MATCH_PARENT))
        setContentView(root)
    }

    /** true — URL перехвачен (это редирект с токеном или ошибкой). */
    private fun handle(url: String?): Boolean {
        if (url.isNullOrBlank() || done) return false
        val uri = try { Uri.parse(url) } catch (e: Exception) { return false }
        if (uri.path?.endsWith("/blank.html") != true) return false
        val fragment = uri.fragment.orEmpty()
        val token = extractToken(fragment)
        if (token != null) {
            finishWith(token, null)
        } else {
            val desc = Uri.parse("x://x?$fragment").getQueryParameter("error_description")
            finishWith(null, "VK не выдал токен: ${desc ?: fragment.ifBlank { "нет ответа" }}")
        }
        return true
    }

    private fun finishWith(token: String?, error: String?) {
        if (done) return
        done = true
        CookieManager.getInstance().flush()
        val data = Intent().putExtra(EXTRA_TOKEN, token).putExtra(EXTRA_ERROR, error)
        setResult(if (token != null) RESULT_OK else RESULT_CANCELED, data)
        finish()
    }
}
