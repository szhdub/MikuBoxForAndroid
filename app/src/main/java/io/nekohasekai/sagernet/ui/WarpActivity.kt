package io.nekohasekai.sagernet.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.widget.Toast
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import io.nekohasekai.sagernet.R
import io.nekohasekai.sagernet.ktx.readableMessage
import io.nekohasekai.sagernet.ktx.runOnDefaultDispatcher
import io.nekohasekai.sagernet.ktx.runOnMainDispatcher
import top.nkbe.mikubox.ui.component.setMikuContent
import top.nkbe.mikubox.ui.page.tools.WarpScreen
import top.nkbe.mikubox.ui.page.tools.WarpUiState
import top.nkbe.mikubox.warp.WarpApi
import top.nkbe.mikubox.warp.WarpEndpointFinder

class WarpActivity : ThemedActivity() {

    private var uiState by mutableStateOf(WarpUiState())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        uiState = uiState.copy(
            ipList = WarpEndpointFinder.DEFAULT_RANGES.joinToString("\n"),
            portList = WarpEndpointFinder.DEFAULT_PORTS.joinToString(", "),
        )
        setMikuContent {
            WarpScreen(
                state = uiState,
                onSelectTab = { tab -> uiState = uiState.copy(tab = tab) },
                onIpListChange = { ipList -> uiState = uiState.copy(ipList = ipList) },
                onPortListChange = { portList -> uiState = uiState.copy(portList = portList) },
                onGenerate = { generateIdentity() },
                onCopyConfig = { copy(it) },
                onFind = { findEndpoints() },
                onStopFind = { WarpEndpointFinder.stop() },
                onCopyEndpoint = { copy(it) },
                onDismissError = { uiState = uiState.copy(errorMessage = null) },
                onBack = { finish() },
            )
        }
    }

    override fun onDestroy() {
        WarpEndpointFinder.stop()
        super.onDestroy()
    }

    private fun copy(text: String) {
        val manager = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        manager.setPrimaryClip(ClipData.newPlainText("WARP", text))
        Toast.makeText(this, R.string.warp_copied, Toast.LENGTH_SHORT).show()
    }

    private fun generateIdentity() {
        if (uiState.isGenerating) return
        uiState = uiState.copy(isGenerating = true, logText = "", configText = "", errorMessage = null)
        runOnDefaultDispatcher {
            val result = runCatching {
                WarpApi.generateIdentity { line ->
                    runOnMainDispatcher { uiState = uiState.copy(logText = uiState.logText + line + "\n") }
                }
            }
            runOnMainDispatcher {
                result.onSuccess { identity ->
                    uiState = uiState.copy(isGenerating = false, configText = identity.toWireGuardConfig())
                }.onFailure { err ->
                    uiState = uiState.copy(isGenerating = false, errorMessage = err.readableMessage)
                }
            }
        }
    }

    private fun findEndpoints() {
        if (uiState.isFinding) return
        val ipList = WarpEndpointFinder.parseIpList(uiState.ipList)
        val ports = uiState.portList.split(',', ' ', '\n')
            .mapNotNull { it.trim().toIntOrNull() }
            .filter { it in 1..65535 }
            .distinct()
        if (ipList.isEmpty() || ports.isEmpty()) {
            uiState = uiState.copy(errorMessage = getString(R.string.warp_invalid_input))
            return
        }
        uiState = uiState.copy(
            isFinding = true,
            endpoints = emptyList(),
            progressText = "",
            errorMessage = null,
        )
        runOnDefaultDispatcher {
            val result = runCatching {
                WarpEndpointFinder.find(
                    ipList = ipList,
                    ports = ports,
                    onLog = { line ->
                        runOnMainDispatcher { uiState = uiState.copy(progressText = line) }
                    },
                    onProgress = { tested, total, found ->
                        runOnMainDispatcher {
                            uiState = uiState.copy(
                                progressText = getString(R.string.warp_progress, tested, total, found),
                            )
                        }
                    },
                    onFound = { endpoint ->
                        runOnMainDispatcher {
                            uiState = uiState.copy(endpoints = (uiState.endpoints + endpoint).sortedWith(
                                compareBy<top.nkbe.mikubox.warp.WarpEndpoint> { it.lossPercent }.thenBy { it.latencyMs }
                            ))
                        }
                    },
                )
            }
            runOnMainDispatcher {
                uiState = uiState.copy(isFinding = false)
                result.onFailure { err ->
                    uiState = uiState.copy(errorMessage = err.readableMessage)
                }
            }
        }
    }
}
