// SPDX-FileCopyrightText: 2026 amurcanov
// Перенесено из CSQTT v2.5.0 (app/src/main/java/com/csqtt/client/VkTokenScraper.kt) с доработками.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package app.razvilka

import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLDecoder

internal data class VkAuthPayload(
    val token: String,
    val userId: String,
    val expiresIn: Long,
)

internal object VkTokenScraper {
    private const val MAX_OAUTH_HOPS = 15
    private const val OAUTH_URL_COM =
        "https://oauth.vk.com/authorize?client_id=7793118&display=mobile" +
            "&redirect_uri=https%3A%2F%2Foauth.vk.ru%2Fblank.html" +
            "&response_type=token&scope=1073737727&v=5.199&revoke=1"
    private const val OAUTH_URL_RU =
        "https://oauth.vk.ru/authorize?client_id=7793118&display=mobile" +
            "&redirect_uri=https%3A%2F%2Foauth.vk.ru%2Fblank.html" +
            "&response_type=token&scope=1073737727&v=5.199&revoke=1"

    private val jsLocationRegex =
        Regex("(?:location\\.href\\s*=|location\\.replace\\s*\\()\\s*[\"']([^\"']+)[\"']")
    private val oauthGrantRegex =
        Regex("(https://login\\.vk\\.(?:com|ru)/\\?act=grant_access[^\"'\\s<]+)")

    suspend fun scrape(cookies: String, userAgent: String): Result<VkAuthPayload> =
        withContext(Dispatchers.IO) {
            val first = scrapeFrom(OAUTH_URL_COM, cookies, userAgent)
            if (first.isSuccess) return@withContext first
            val second = scrapeFrom(OAUTH_URL_RU, cookies, userAgent)
            if (second.isSuccess) return@withContext second
            first
        }

    private fun scrapeFrom(
        startUrl: String,
        initialCookies: String,
        userAgent: String,
    ): Result<VkAuthPayload> {
        var endpoint = startUrl
        val cookieMap = LinkedHashMap<String, String>()
        mergeCookieHeader(cookieMap, initialCookies)
        var hopsRemaining = MAX_OAUTH_HOPS

        return try {
            while (hopsRemaining-- > 0) {
                val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    requestMethod = "GET"
                    setRequestProperty("Cookie", buildCookieHeader(cookieMap))
                    setRequestProperty("User-Agent", userAgent)
                    setRequestProperty(
                        "Accept",
                        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    )
                    connectTimeout = 15_000
                    readTimeout = 15_000
                }
                try {
                    val code = connection.responseCode
                    mergeSetCookies(cookieMap, connection)

                    if (code == HttpURLConnection.HTTP_MOVED_TEMP ||
                        code == HttpURLConnection.HTTP_MOVED_PERM ||
                        code == HttpURLConnection.HTTP_SEE_OTHER ||
                        code == 307 ||
                        code == 308
                    ) {
                        val rawLocation = connection.getHeaderField("Location") ?: break
                        val nextLocation = resolveUrl(endpoint, rawLocation)
                        val payload = parseFragment(nextLocation)
                        if (payload != null) return Result.success(payload)
                        endpoint = nextLocation
                        continue
                    }

                    if (code == HttpURLConnection.HTTP_OK) {
                        val htmlContent = connection.inputStream.bufferedReader().use { it.readText() }

                        val matchJs = jsLocationRegex.find(htmlContent)
                        if (matchJs != null) {
                            val scriptTarget = resolveUrl(
                                endpoint,
                                matchJs.groupValues[1].replace("&amp;", "&"),
                            )
                            val payload = parseFragment(scriptTarget)
                            if (payload != null) return Result.success(payload)
                            endpoint = scriptTarget
                            continue
                        }

                        val matchGrant = oauthGrantRegex.find(htmlContent)
                        if (matchGrant != null) {
                            endpoint = matchGrant.groupValues[1].replace("&amp;", "&")
                            continue
                        }

                        return Result.failure(IllegalStateException("No redirection found in HTML output"))
                    }

                    return Result.failure(IllegalStateException("HTTP $code from OAuth endpoint"))
                } finally {
                    runCatching { connection.disconnect() }
                }
            }
            Result.failure(IllegalStateException("Too many redirects: max hops exceeded"))
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    private fun resolveUrl(base: String, target: String): String =
        runCatching { URL(URL(base), target).toString() }.getOrDefault(target)

    private fun mergeCookieHeader(map: MutableMap<String, String>, header: String) {
        header.split(';').forEach { part ->
            val eq = part.indexOf('=')
            if (eq <= 0) return@forEach
            val name = part.substring(0, eq).trim()
            val value = part.substring(eq + 1).trim()
            if (name.isNotEmpty()) map[name] = value
        }
    }

    private fun mergeSetCookies(
        map: MutableMap<String, String>,
        connection: HttpURLConnection,
    ) {
        val headers = connection.headerFields ?: return
        for ((key, values) in headers) {
            if (key != null && key.equals("Set-Cookie", ignoreCase = true) && values != null) {
                for (setCookie in values) {
                    if (setCookie.isNullOrBlank()) continue
                    val pair = setCookie.substringBefore(';')
                    val eq = pair.indexOf('=')
                    if (eq > 0) {
                        val name = pair.substring(0, eq).trim()
                        val value = pair.substring(eq + 1).trim()
                        if (name.isNotEmpty() && !value.equals("DELETED", ignoreCase = true)) {
                            map[name] = value
                        }
                    }
                }
            }
        }
    }

    private fun buildCookieHeader(map: Map<String, String>): String =
        map.entries.joinToString("; ") { (k, v) -> "$k=$v" }

    internal fun parseFragment(urlStr: String): VkAuthPayload? {
        if (!urlStr.contains("access_token=")) return null

        val fragmentPart = try {
            Uri.parse(urlStr).encodedFragment
                ?: urlStr.substringAfter("#", "").ifEmpty { urlStr.substringAfter("?", "") }
        } catch (_: Exception) {
            urlStr.substringAfter("#", "").ifEmpty { urlStr.substringAfter("?", "") }
        }

        val params = LinkedHashMap<String, String>()
        fragmentPart.split('&').forEach { part ->
            val eq = part.indexOf('=')
            if (eq <= 0) return@forEach
            val key = part.substring(0, eq)
            val rawVal = part.substring(eq + 1)
            val decoded = runCatching { URLDecoder.decode(rawVal, "UTF-8") }.getOrDefault(rawVal)
            params[key] = decoded
        }

        val tokenVal = params["access_token"]
        if (!tokenVal.isNullOrBlank()) {
            return VkAuthPayload(
                token = tokenVal,
                userId = params["user_id"].orEmpty(),
                expiresIn = params["expires_in"]?.toLongOrNull() ?: 0L,
            )
        }
        return null
    }
}
