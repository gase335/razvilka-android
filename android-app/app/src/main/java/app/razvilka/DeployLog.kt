// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
package app.razvilka

import kotlinx.coroutines.flow.MutableStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Журнал установки сервера на VPS (вместо deploy-логов TunnelManager из CSQTT). */
object DeployLog {
    private const val MAX_CHARS = 60_000
    private val buf = StringBuilder()
    val text = MutableStateFlow("")

    @Synchronized
    private fun add(mark: String, msg: String) {
        val ts = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
        buf.append(ts).append(' ').append(mark).append(' ').append(msg).append('\n')
        if (buf.length > MAX_CHARS) buf.delete(0, buf.length - MAX_CHARS)
        text.value = buf.toString()
    }

    @Synchronized
    fun clearLogs() {
        buf.setLength(0)
        text.value = ""
    }

    fun beginDeployLog(msg: String) = add("►", msg)
    fun addDeployInfoLog(msg: String) = add("·", msg)
    fun addDeploySuccessLog(msg: String) = add("✓", msg)
    fun addDeployWarningLog(msg: String) = add("!", msg)
    fun addDeployErrorLog(msg: String) = add("✗", msg)
}
