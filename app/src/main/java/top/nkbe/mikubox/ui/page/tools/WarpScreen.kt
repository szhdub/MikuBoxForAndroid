package top.nkbe.mikubox.ui.page.tools

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.nekohasekai.sagernet.R
import top.nkbe.mikubox.ui.component.MikuHeroGlassPill
import top.nkbe.mikubox.ui.component.MikuSegmentedTabs
import top.nkbe.mikubox.ui.component.MikuSettingIconBadge
import top.nkbe.mikubox.ui.component.MikuSoftCard
import top.nkbe.mikubox.ui.component.MikuSoftPanelHero
import top.nkbe.mikubox.ui.theme.mikuContrastColor
import top.nkbe.mikubox.warp.WarpEndpoint

@Immutable
data class WarpUiState(
    val tab: Int = 0,
    val isGenerating: Boolean = false,
    val configText: String = "",
    val logText: String = "",
    val ipList: String = "",
    val portList: String = "",
    val isFinding: Boolean = false,
    val progressText: String = "",
    val endpoints: List<WarpEndpoint> = emptyList(),
    val errorMessage: String? = null,
)

@Composable
fun WarpScreen(
    state: WarpUiState,
    onSelectTab: (Int) -> Unit,
    onIpListChange: (String) -> Unit,
    onPortListChange: (String) -> Unit,
    onGenerate: () -> Unit,
    onCopyConfig: (String) -> Unit,
    onFind: () -> Unit,
    onStopFind: () -> Unit,
    onCopyEndpoint: (String) -> Unit,
    onDismissError: () -> Unit,
    onBack: () -> Unit,
) {
    val primary = MaterialTheme.colorScheme.primary
    val onPrimaryContrast = remember(primary) { mikuContrastColor(primary) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        MikuSoftPanelHero(
            kicker = stringResource(R.string.tools_network),
            title = stringResource(R.string.warp_tool_title),
            subtitle = stringResource(R.string.warp_tool_summary),
            navigationIconRes = R.drawable.baseline_arrow_back_24,
            onOpenMenu = onBack,
            pills = { heroPalette ->
                MikuHeroGlassPill(text = "WireGuard · WARP", heroPalette = heroPalette)
            },
        )

        Surface(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .offset(y = (-20).dp),
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
            color = MaterialTheme.colorScheme.background,
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                MikuSegmentedTabs(
                    tabs = listOf(
                        stringResource(R.string.warp_tab_identity),
                        stringResource(R.string.warp_tab_finder),
                    ),
                    selectedIndex = state.tab,
                    onSelectTab = onSelectTab,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                )

                LazyColumn(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxSize()
                        .navigationBarsPadding(),
                    contentPadding = PaddingValues(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    if (state.tab == 0) {
                        item {
                            MikuSoftCard(shape = RoundedCornerShape(24.dp)) {
                                Column(
                                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                                    verticalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                                    ) {
                                        MikuSettingIconBadge(iconRes = R.drawable.ic_baseline_nat_24)
                                        Text(
                                            text = stringResource(R.string.warp_tab_identity),
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.Bold,
                                        )
                                    }
                                    Text(
                                        text = stringResource(R.string.warp_identity_hint),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    Button(
                                        onClick = onGenerate,
                                        enabled = !state.isGenerating,
                                        shape = CircleShape,
                                        modifier = Modifier.fillMaxWidth(),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = primary,
                                            contentColor = onPrimaryContrast,
                                        ),
                                    ) {
                                        if (state.isGenerating) {
                                            CircularProgressIndicator(
                                                modifier = Modifier.size(18.dp),
                                                strokeWidth = 2.dp,
                                                color = onPrimaryContrast,
                                            )
                                            Spacer(Modifier.width(8.dp))
                                            Text(stringResource(R.string.warp_generating), fontWeight = FontWeight.Bold)
                                        } else {
                                            Text(stringResource(R.string.warp_generate_identity), fontWeight = FontWeight.Bold)
                                        }
                                    }
                                    if (state.logText.isNotBlank()) {
                                        SelectionContainer {
                                            Text(
                                                text = state.logText,
                                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        item {
                            MikuSoftCard(shape = RoundedCornerShape(24.dp)) {
                                Column(
                                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text(
                                            text = stringResource(R.string.warp_config_title),
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.Bold,
                                        )
                                        if (state.configText.isNotBlank()) {
                                            OutlinedButton(
                                                onClick = { onCopyConfig(state.configText) },
                                                shape = CircleShape,
                                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                                            ) {
                                                Text(stringResource(R.string.warp_copy), fontWeight = FontWeight.Bold)
                                            }
                                        }
                                    }
                                    if (state.configText.isBlank()) {
                                        Text(
                                            text = stringResource(R.string.warp_empty),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    } else {
                                        SelectionContainer {
                                            Text(
                                                text = state.configText,
                                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        item {
                            MikuSoftCard(shape = RoundedCornerShape(24.dp)) {
                                Column(
                                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                                    verticalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                                    ) {
                                        MikuSettingIconBadge(iconRes = R.drawable.ic_baseline_nat_24)
                                        Text(
                                            text = stringResource(R.string.warp_finder_hint),
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.Bold,
                                        )
                                    }
                                    OutlinedTextField(
                                        value = state.ipList,
                                        onValueChange = onIpListChange,
                                        enabled = !state.isFinding,
                                        label = { Text(stringResource(R.string.warp_ranges_label)) },
                                        shape = RoundedCornerShape(16.dp),
                                        minLines = 4,
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                    OutlinedTextField(
                                        value = state.portList,
                                        onValueChange = onPortListChange,
                                        enabled = !state.isFinding,
                                        label = { Text(stringResource(R.string.warp_ports_label)) },
                                        shape = RoundedCornerShape(16.dp),
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(
                                            onClick = onFind,
                                            enabled = !state.isFinding && state.ipList.isNotBlank(),
                                            shape = CircleShape,
                                            modifier = Modifier.weight(1f),
                                            colors = ButtonDefaults.buttonColors(
                                                containerColor = primary,
                                                contentColor = onPrimaryContrast,
                                            ),
                                        ) {
                                            Text(stringResource(R.string.warp_find), fontWeight = FontWeight.Bold)
                                        }
                                        if (state.isFinding) {
                                            OutlinedButton(
                                                onClick = onStopFind,
                                                shape = CircleShape,
                                                modifier = Modifier.weight(1f),
                                            ) {
                                                Text(stringResource(R.string.warp_stop), fontWeight = FontWeight.Bold)
                                            }
                                        }
                                    }
                                    if (state.progressText.isNotBlank()) {
                                        Text(
                                            text = state.progressText,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                            }
                        }

                        item {
                            MikuSoftCard(shape = RoundedCornerShape(24.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    MikuSettingIconBadge(iconRes = R.drawable.ic_baseline_security_24)
                                    Text(
                                        text = stringResource(R.string.warp_results_title),
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.Bold,
                                    )
                                }
                            }
                        }

                        if (state.endpoints.isEmpty()) {
                            item {
                                Text(
                                    text = stringResource(R.string.warp_empty),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(horizontal = 8.dp),
                                )
                            }
                        } else {
                            items(state.endpoints, key = { it.display }) { endpoint ->
                                MikuSoftCard(shape = RoundedCornerShape(18.dp)) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 16.dp, vertical = 12.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = endpoint.display,
                                                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                                fontWeight = FontWeight.Bold,
                                            )
                                            Spacer(Modifier.height(2.dp))
                                            Text(
                                                text = "${endpoint.latencyMs}ms · ${stringResource(R.string.warp_loss)} ${endpoint.lossPercent}%",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                        OutlinedButton(
                                            onClick = { onCopyEndpoint(endpoint.display) },
                                            shape = CircleShape,
                                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                        ) {
                                            Text(stringResource(R.string.warp_copy), fontWeight = FontWeight.Bold)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    state.errorMessage?.let { error ->
        AlertDialog(
            onDismissRequest = onDismissError,
            title = { Text(text = stringResource(R.string.error_title), fontWeight = FontWeight.Bold) },
            text = { Text(text = error, style = MaterialTheme.typography.bodyMedium) },
            confirmButton = {
                Button(
                    onClick = onDismissError,
                    colors = ButtonDefaults.buttonColors(containerColor = primary, contentColor = onPrimaryContrast),
                ) {
                    Text(stringResource(android.R.string.ok), fontWeight = FontWeight.Bold)
                }
            },
        )
    }
}
