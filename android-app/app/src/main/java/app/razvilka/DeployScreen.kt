// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
package app.razvilka

import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.security.SecureRandom

/** Настройки установки сервера (без секретов SSH — они живут только в памяти). */
class DeployForm {
    var host by mutableStateOf("")
    var sshPort by mutableStateOf("22")
    var sshUser by mutableStateOf("root")
    var sshPassword by mutableStateOf("")
    var useKey by mutableStateOf(false)
    var sshKey by mutableStateOf("")
    var keyPassphrase by mutableStateOf("")
    var mainPass by mutableStateOf("")
    var webUser by mutableStateOf("admin")
    var webPass by mutableStateOf("")
    var peerPort by mutableStateOf("46000")
    var webPort by mutableStateOf("46002")
    var docker by mutableStateOf(false)

    fun load(ctx: Context) {
        val raw = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, null) ?: return
        val o = try { JSONObject(raw) } catch (e: Exception) { return }
        host = o.optString("host", host); sshPort = o.optString("sshPort", sshPort)
        sshUser = o.optString("sshUser", sshUser); useKey = o.optBoolean("useKey", useKey)
        mainPass = o.optString("mainPass", mainPass); webUser = o.optString("webUser", webUser)
        webPass = o.optString("webPass", webPass); peerPort = o.optString("peerPort", peerPort)
        webPort = o.optString("webPort", webPort); docker = o.optBoolean("docker", docker)
    }

    fun save(ctx: Context) {
        val o = JSONObject().put("host", host).put("sshPort", sshPort).put("sshUser", sshUser)
            .put("useKey", useKey).put("mainPass", mainPass).put("webUser", webUser)
            .put("webPass", webPass).put("peerPort", peerPort).put("webPort", webPort)
            .put("docker", docker)
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY, o.toString()).apply()
    }

    companion object {
        private const val PREFS = "razvilka"
        private const val KEY = "deploy"

        fun randomSecret(len: Int = 16): String {
            val abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
            val rnd = SecureRandom()
            return (1..len).map { abc[rnd.nextInt(abc.length)] }.joinToString("")
        }
    }
}

private fun port(s: String, def: Int) = s.toIntOrNull()?.takeIf { it in 1..65535 } ?: def

@Composable
fun DeployScreen(vm: RazvilkaViewModel) {
    val ctx = LocalContext.current
    val f = vm.deploy
    val deploying by DeployManager.isDeploying.collectAsState()
    val progress by DeployManager.deployProgress.collectAsState()
    val step by DeployManager.currentStep.collectAsState()
    val log by DeployLog.text.collectAsState()
    var confirmUninstall by remember { mutableStateOf(false) }

    val canRun = !deploying && f.host.isNotBlank() && f.sshUser.isNotBlank() &&
        (if (f.useKey) f.sshKey.isNotBlank() else f.sshPassword.isNotEmpty())

    fun runDeploy() {
        if (f.mainPass.isBlank()) f.mainPass = DeployForm.randomSecret()
        if (f.webPass.isBlank()) f.webPass = DeployForm.randomSecret(12)
        f.save(ctx)
        DeployManager.startDeploy()
        DeployManager.scope.launch {
            val ok = performDeploy(
                context = ctx.applicationContext,
                host = f.host.trim(),
                user = f.sshUser.trim(),
                pass = if (f.useKey) "" else sanitizeSshPassword(f.sshPassword),
                port = port(f.sshPort, 22),
                mainPass = f.mainPass,
                webLogin = f.webUser.trim(),
                webPass = f.webPass,
                peerPort = port(f.peerPort, 46000),
                webPort = port(f.webPort, 46002),
                onProgress = DeployManager::updateProgress,
                privateKey = if (f.useKey) f.sshKey.trim() else "",
                keyPassphrase = if (f.useKey) f.keyPassphrase else "",
                installInDocker = f.docker,
            )
            if (ok) withContext(Dispatchers.Main) {
                vm.applyDeployedServer(f.host.trim(), port(f.peerPort, 46000), f.mainPass)
                DeployLog.addDeploySuccessLog(
                    "Сервер записан на страницу «Сервер». Веб-панель: https://${f.host.trim()}:${port(f.webPort, 46002)}",
                )
            }
        }
    }

    fun runUninstall() {
        f.save(ctx)
        DeployManager.startDeploy()
        DeployManager.scope.launch {
            performUninstall(
                context = ctx.applicationContext,
                host = f.host.trim(),
                user = f.sshUser.trim(),
                pass = if (f.useKey) "" else sanitizeSshPassword(f.sshPassword),
                port = port(f.sshPort, 22),
                peerPort = port(f.peerPort, 46000),
                onProgress = DeployManager::updateProgress,
                privateKey = if (f.useKey) f.sshKey.trim() else "",
                keyPassphrase = if (f.useKey) f.keyPassphrase else "",
            )
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Установка сервера на VPS", style = MaterialTheme.typography.titleLarge)
        Text("Ставит сервер CSQTT 2.1.9 (совместим с ядром Развилки) на ваш VPS по SSH: " +
            "Linux x86_64 / ARM64 / ARM32, нужен root или sudo. После установки адрес, порт " +
            "и пароль подставятся на странице «Сервер».",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)

        DField("IP или домен VPS", f.host, enabled = !deploying) { f.host = it }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            DField("Логин SSH", f.sshUser, Modifier.weight(1f), enabled = !deploying) { f.sshUser = it }
            DField("Порт SSH", f.sshPort, Modifier.width(110.dp), number = true, enabled = !deploying) {
                f.sshPort = it.filter(Char::isDigit).take(5)
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Вход по SSH-ключу")
            Switch(checked = f.useKey, onCheckedChange = { f.useKey = it }, enabled = !deploying)
        }
        if (f.useKey) {
            OutlinedTextField(f.sshKey, { f.sshKey = it }, label = { Text("Приватный ключ (-----BEGIN …)") },
                modifier = Modifier.fillMaxWidth().heightIn(min = 90.dp), enabled = !deploying)
            DField("Пароль ключа (если есть)", f.keyPassphrase, secret = true, enabled = !deploying) { f.keyPassphrase = it }
        } else {
            DField("Пароль SSH", f.sshPassword, secret = true, enabled = !deploying) { f.sshPassword = it }
        }

        Text("Сервер", style = MaterialTheme.typography.titleMedium)
        DField("Пароль подключения (пусто = сгенерировать)", f.mainPass, enabled = !deploying) { f.mainPass = it }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            DField("Порт csqtt (UDP)", f.peerPort, Modifier.weight(1f), number = true, enabled = !deploying) {
                f.peerPort = it.filter(Char::isDigit).take(5)
            }
            DField("Порт веб-панели", f.webPort, Modifier.weight(1f), number = true, enabled = !deploying) {
                f.webPort = it.filter(Char::isDigit).take(5)
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            DField("Логин панели", f.webUser, Modifier.weight(1f), enabled = !deploying) { f.webUser = it }
            DField("Пароль панели", f.webPass, Modifier.weight(1f), enabled = !deploying) { f.webPass = it }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Установить в Docker")
            Switch(checked = f.docker, onCheckedChange = { f.docker = it }, enabled = !deploying)
        }

        if (deploying) {
            LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth())
            Text(step, style = MaterialTheme.typography.bodyMedium)
            Text("Не закрывайте приложение до конца установки (обычно 2–5 минут).",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            OutlinedButton(onClick = { DeployManager.stopDeploy("Установка отменена") }) { Text("Отменить") }
        } else {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(enabled = canRun, onClick = ::runDeploy) { Text("Установить") }
                OutlinedButton(enabled = canRun, onClick = { confirmUninstall = true }) { Text("Удалить с VPS") }
            }
            val result by DeployManager.lastResult.collectAsState()
            if (result.isNotBlank()) {
                Text(if (result == "success") "Готово ✓" else result,
                    color = if (result == "success") MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error)
            }
        }

        if (log.isNotBlank()) {
            Text("Журнал установки", style = MaterialTheme.typography.titleMedium)
            Text(log, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
        }
        Spacer(Modifier.height(24.dp))
    }

    if (confirmUninstall) {
        AlertDialog(
            onDismissRequest = { confirmUninstall = false },
            title = { Text("Удалить сервер с VPS?") },
            text = { Text("Служба CSQTT, её настройки и правила файрвола будут удалены с ${f.host}.") },
            confirmButton = { TextButton(onClick = { confirmUninstall = false; runUninstall() }) { Text("Удалить") } },
            dismissButton = { TextButton(onClick = { confirmUninstall = false }) { Text("Отмена") } },
        )
    }
}

@Composable
private fun DField(
    label: String, value: String, modifier: Modifier = Modifier.fillMaxWidth(),
    number: Boolean = false, secret: Boolean = false, enabled: Boolean = true, onChange: (String) -> Unit,
) {
    OutlinedTextField(
        value, onChange, label = { Text(label) }, modifier = modifier, singleLine = true, enabled = enabled,
        keyboardOptions = if (number) KeyboardOptions(keyboardType = KeyboardType.Number) else KeyboardOptions.Default,
        visualTransformation = if (secret) PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None,
    )
}
