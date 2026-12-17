package com.example.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.LinkOff
import androidx.compose.material.icons.filled.PersonOff
import androidx.compose.material.icons.filled.PhotoFilter
import androidx.compose.material.icons.filled.ScreenshotMonitor
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.FirewallAction
import com.example.data.FirewallEvent
import com.example.data.FirewallRules
import com.example.data.SecurityScoreBreakdown
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FirewallTabScreen(
    rules: FirewallRules,
    screenShieldEnabled: Boolean,
    score: SecurityScoreBreakdown,
    events: List<FirewallEvent>,
    onUpdateRules: ((FirewallRules) -> FirewallRules) -> Unit,
    onToggleScreenShield: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    var domainInput by remember { mutableStateOf("") }
    var keywordInput by remember { mutableStateOf("") }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SecurityScoreHeroCard(score)
        }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = MaterialTheme.shapes.large
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Active Firewall Rules",
                        style = MaterialTheme.typography.titleMedium
                    )
                    FirewallToggleRow(
                        icon = Icons.Filled.PersonOff,
                        title = "Quarantine Unknown Senders",
                        subtitle = "Block previews & media from contacts not in your trust list",
                        checked = rules.blockUnknownSenders,
                        tag = "fw_toggle_unknown",
                        onCheckedChange = { v -> onUpdateRules { it.copy(blockUnknownSenders = v) } }
                    )
                    FirewallToggleRow(
                        icon = Icons.Filled.LinkOff,
                        title = "Phishing & Unsafe Link Scanner",
                        subtitle = "Inspect decrypted URLs; block HTTP, IP hosts & punycode",
                        checked = rules.linkScannerEnabled,
                        tag = "fw_toggle_links",
                        onCheckedChange = { v -> onUpdateRules { it.copy(linkScannerEnabled = v) } }
                    )
                    FirewallToggleRow(
                        icon = Icons.Filled.LinkOff,
                        title = "Block URL Shorteners",
                        subtitle = "Flag obfuscated short links (bit.ly, tinyurl, etc.)",
                        checked = rules.blockUrlShorteners,
                        tag = "fw_toggle_shorteners",
                        onCheckedChange = { v -> onUpdateRules { it.copy(blockUrlShorteners = v) } }
                    )
                    FirewallToggleRow(
                        icon = Icons.Filled.PhotoFilter,
                        title = "Strip Photo EXIF Metadata",
                        subtitle = "Re-encode images to scrub GPS/camera data before encryption",
                        checked = rules.stripMediaMetadata,
                        tag = "fw_toggle_exif",
                        onCheckedChange = { v -> onUpdateRules { it.copy(stripMediaMetadata = v) } }
                    )
                    FirewallToggleRow(
                        icon = Icons.Filled.ScreenshotMonitor,
                        title = "Screen Capture Shield (FLAG_SECURE)",
                        subtitle = "Block screenshots & screen recording (blanks cast/streaming views)",
                        checked = screenShieldEnabled,
                        tag = "fw_toggle_screen_shield",
                        onCheckedChange = onToggleScreenShield
                    )
                }
            }
        }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = MaterialTheme.shapes.large
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Domain Blocklist & Keyword Filter",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = domainInput,
                            onValueChange = { domainInput = it },
                            label = { Text("Block domain (e.g. spam.xyz)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        IconButton(
                            onClick = {
                                val clean = domainInput.trim().lowercase()
                                if (clean.isNotEmpty() && clean !in rules.blockedDomains) {
                                    onUpdateRules { it.copy(blockedDomains = it.blockedDomains + clean) }
                                    domainInput = ""
                                }
                            },
                            modifier = Modifier.testTag("add_blocked_domain_button")
                        ) {
                            Icon(Icons.Filled.Add, contentDescription = "Add blocked domain")
                        }
                    }

                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        rules.blockedDomains.forEach { domain ->
                            InputChip(
                                selected = false,
                                onClick = {
                                    onUpdateRules { it.copy(blockedDomains = it.blockedDomains - domain) }
                                },
                                label = { Text(domain) },
                                trailingIcon = {
                                    Icon(
                                        Icons.Filled.Close,
                                        contentDescription = "Remove $domain",
                                        modifier = Modifier.size(16.dp)
                                    )
                                },
                                modifier = Modifier.heightIn(min = 48.dp)
                            )
                        }
                    }

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = keywordInput,
                            onValueChange = { keywordInput = it },
                            label = { Text("Filter spam keyword") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        IconButton(
                            onClick = {
                                val clean = keywordInput.trim().lowercase()
                                if (clean.isNotEmpty() && clean !in rules.blockedKeywords) {
                                    onUpdateRules { it.copy(blockedKeywords = it.blockedKeywords + clean) }
                                    keywordInput = ""
                                }
                            },
                            modifier = Modifier.testTag("add_blocked_keyword_button")
                        ) {
                            Icon(Icons.Filled.Add, contentDescription = "Add spam keyword")
                        }
                    }

                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        rules.blockedKeywords.forEach { kw ->
                            InputChip(
                                selected = false,
                                onClick = {
                                    onUpdateRules { it.copy(blockedKeywords = it.blockedKeywords - kw) }
                                },
                                label = { Text(kw) },
                                trailingIcon = {
                                    Icon(
                                        Icons.Filled.Close,
                                        contentDescription = "Remove $kw",
                                        modifier = Modifier.size(16.dp)
                                    )
                                },
                                modifier = Modifier.heightIn(min = 48.dp)
                            )
                        }
                    }
                }
            }
        }

        item {
            Text(
                text = "Live Firewall Audit Log",
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.padding(top = 4.dp)
            )
        }

        if (events.isEmpty()) {
            item {
                Surface(
                    color = MaterialTheme.colorScheme.surface,
                    shape = MaterialTheme.shapes.medium,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Firewall is standing by. Security events appear here in real time.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            }
        } else {
            items(events, key = { it.id }) { event ->
                FirewallEventCard(event)
            }
        }
    }
}

@Composable
private fun SecurityScoreHeroCard(score: SecurityScoreBreakdown) {
    val primary = MaterialTheme.colorScheme.primary
    val track = MaterialTheme.colorScheme.surfaceVariant
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = MaterialTheme.shapes.large,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(18.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            Box(
                modifier = Modifier.size(86.dp),
                contentAlignment = Alignment.Center
            ) {
                Canvas(modifier = Modifier.fillMaxSize()) {
                    val stroke = Stroke(width = 10.dp.toPx(), cap = StrokeCap.Round)
                    drawArc(
                        color = track,
                        startAngle = 0f,
                        sweepAngle = 360f,
                        useCenter = false,
                        style = stroke
                    )
                    drawArc(
                        color = primary,
                        startAngle = -90f,
                        sweepAngle = (score.totalScore / 100f) * 360f,
                        useCenter = false,
                        style = stroke
                    )
                }
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        text = "${score.totalScore}",
                        style = MaterialTheme.typography.headlineSmall,
                        color = primary
                    )
                    Text(
                        text = "SHIELD",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.Shield,
                        contentDescription = null,
                        tint = primary,
                        modifier = Modifier.size(18.dp)
                    )
                    Text(
                        text = if (score.totalScore >= 85) "Fortress Grade Active" else "Hardening Recommended",
                        style = MaterialTheme.typography.titleMedium
                    )
                }
                Text(
                    text = "E2EE: ${if (score.e2eeActive) "ON" else "OFF"} • Screen Shield: ${if (score.screenShieldEnabled) "ON" else "OFF"}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "App Lock: ${if (score.appLockEnabled) "ON" else "OFF"} • 2FA OTP: ${if (score.otp2faEnabled) "ON" else "OFF"} • Cloud Vault: ${if (score.cloudBackupActive) "Backed Up" else "Pending"}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun FirewallToggleRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    checked: Boolean,
    tag: String,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(22.dp)
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, style = MaterialTheme.typography.titleSmall)
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            modifier = Modifier.testTag(tag)
        )
    }
}

@Composable
private fun FirewallEventCard(event: FirewallEvent) {
    val badgeColor = when (event.action) {
        FirewallAction.BLOCKED -> MaterialTheme.colorScheme.errorContainer
        FirewallAction.QUARANTINED -> MaterialTheme.colorScheme.tertiaryContainer
        FirewallAction.ALLOWED -> MaterialTheme.colorScheme.primaryContainer
        FirewallAction.INFO -> MaterialTheme.colorScheme.secondaryContainer
    }
    val badgeTextColor = when (event.action) {
        FirewallAction.BLOCKED -> MaterialTheme.colorScheme.onErrorContainer
        FirewallAction.QUARANTINED -> MaterialTheme.colorScheme.onTertiaryContainer
        FirewallAction.ALLOWED -> MaterialTheme.colorScheme.onPrimaryContainer
        FirewallAction.INFO -> MaterialTheme.colorScheme.onSecondaryContainer
    }
    val timeStr = remember(event.timestampMs) {
        SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(event.timestampMs))
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = MaterialTheme.shapes.medium,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Surface(color = badgeColor, shape = MaterialTheme.shapes.extraSmall) {
                    Text(
                        text = "${event.action.name} • ${event.category}",
                        style = MaterialTheme.typography.labelSmall,
                        color = badgeTextColor,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                    )
                }
                Text(
                    text = timeStr,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Text(text = event.summary, style = MaterialTheme.typography.titleSmall)
            Text(
                text = event.detail,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
