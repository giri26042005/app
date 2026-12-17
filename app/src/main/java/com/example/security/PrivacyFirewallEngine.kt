package com.example.security

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.util.Base64
import com.example.data.FirewallAction
import com.example.data.FirewallEvent
import com.example.data.FirewallRules
import com.example.data.SecurityScoreBreakdown
import java.io.ByteArrayOutputStream
import java.net.URI
import kotlin.math.max

data class LinkInspectionResult(
    val url: String,
    val isAllowed: Boolean,
    val reason: String? = null
)

data class MessageInspectionOutcome(
    val isQuarantined: Boolean,
    val isSpamFlagged: Boolean,
    val matchedKeyword: String? = null,
    val linkInspections: List<LinkInspectionResult> = emptyList(),
    val blockedReasons: List<String> = emptyList()
)

class PrivacyFirewallEngine {

    private val urlRegex = Regex("""https?://[^\s<>"']+""", RegexOption.IGNORE_CASE)
    private val ipHostRegex = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val defaultRiskyDomains = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"
    )

    fun inspectMessageContent(
        text: String,
        senderTrusted: Boolean,
        isSelf: Boolean,
        rules: FirewallRules
    ): MessageInspectionOutcome {
        val reasons = mutableListOf<String>()

        val quarantined = !isSelf && !senderTrusted && rules.blockUnknownSenders
        if (quarantined) {
            reasons.add("Unknown sender quarantined by firewall")
        }

        val lowerText = text.lowercase()
        val matchedKeyword = rules.blockedKeywords
            .map { it.trim().lowercase() }
            .firstOrNull { it.isNotEmpty() && lowerText.contains(it) }
        val isSpam = matchedKeyword != null
        if (isSpam) {
            reasons.add("Blocked keyword matched: \"$matchedKeyword\"")
        }

        val urls = urlRegex.findAll(text).map { it.value }.distinct().toList()
        val linkResults = urls.map { url -> inspectUrl(url, rules) }
        linkResults.filter { !it.isAllowed }.forEach { blocked ->
            blocked.reason?.let { reasons.add(it) }
        }

        return MessageInspectionOutcome(
            isQuarantined = quarantined,
            isSpamFlagged = isSpam,
            matchedKeyword = matchedKeyword,
            linkInspections = linkResults,
            blockedReasons = reasons.distinct()
        )
    }

    fun inspectUrl(rawUrl: String, rules: FirewallRules): LinkInspectionResult {
        if (!rules.linkScannerEnabled) {
            return LinkInspectionResult(url = rawUrl, isAllowed = true)
        }
        val parsed = try {
            URI(rawUrl)
        } catch (_: Exception) {
            return LinkInspectionResult(rawUrl, false, "Malformed URL blocked by firewall")
        }

        val scheme = parsed.scheme?.lowercase() ?: ""
        val host = parsed.host?.lowercase() ?: ""
        if (host.isEmpty()) {
            return LinkInspectionResult(rawUrl, false, "URL missing valid host")
        }

        if (scheme != "https") {
            return LinkInspectionResult(rawUrl, false, "Insecure non-HTTPS link blocked ($host)")
        }

        if (ipHostRegex.matches(host) || host == "localhost") {
            return LinkInspectionResult(rawUrl, false, "Direct IP/local host link blocked ($host)")
        }

        if (host.contains("xn--")) {
            return LinkInspectionResult(rawUrl, false, "Homograph/Punycode domain blocked ($host)")
        }

        if (rules.blockUrlShorteners && defaultRiskyDomains.any { host == it || host.endsWith(".$it") }) {
            return LinkInspectionResult(rawUrl, false, "Obfuscated URL shortener blocked ($host)")
        }

        val customBlocked = rules.blockedDomains
            .map { it.trim().lowercase() }
            .firstOrNull { it.isNotEmpty() && (host == it || host.endsWith(".$it")) }
        if (customBlocked != null) {
            return LinkInspectionResult(rawUrl, false, "Domain blocked by firewall rule ($customBlocked)")
        }

        return LinkInspectionResult(rawUrl, true)
    }

    fun createEvent(
        action: FirewallAction,
        category: String,
        summary: String,
        detail: String
    ): FirewallEvent = FirewallEvent(
        id = "${System.currentTimeMillis()}_${(1000..9999).random()}",
        timestampMs = System.currentTimeMillis(),
        action = action,
        category = category,
        summary = summary,
        detail = detail
    )

    fun computeSecurityScore(
        e2eeActive: Boolean,
        screenShieldEnabled: Boolean,
        blockUnknownSenders: Boolean,
        linkScannerEnabled: Boolean,
        appLockEnabled: Boolean,
        otp2faEnabled: Boolean,
        cloudBackupActive: Boolean
    ): SecurityScoreBreakdown {
        var score = 0
        if (e2eeActive) score += 25
        if (screenShieldEnabled) score += 15
        if (blockUnknownSenders) score += 15
        if (linkScannerEnabled) score += 15
        if (appLockEnabled) score += 10
        if (otp2faEnabled) score += 10
        if (cloudBackupActive) score += 10
        return SecurityScoreBreakdown(
            totalScore = score.coerceIn(0, 100),
            e2eeActive = e2eeActive,
            screenShieldEnabled = screenShieldEnabled,
            blockUnknownSenders = blockUnknownSenders,
            linkScannerEnabled = linkScannerEnabled,
            appLockEnabled = appLockEnabled,
            otp2faEnabled = otp2faEnabled,
            cloudBackupActive = cloudBackupActive
        )
    }

    /**
     * Re-encodes a photo selected via Android Photo Picker into a compact JPEG without EXIF metadata
     * so location/camera metadata never leaks and payload stays compact for E2EE Firestore transport.
     */
    fun stripMetadataAndCompressImage(context: Context, uri: Uri): String? {
        val rawBytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return null
        val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, boundsOpts)

        val maxDim = 720
        val longest = max(boundsOpts.outWidth, boundsOpts.outHeight)
        val sampleSize = if (longest > maxDim) (longest / maxDim).coerceAtLeast(1) else 1

        val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sampleSize }
        val decoded = BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, decodeOpts) ?: return null

        val scale = if (max(decoded.width, decoded.height) > maxDim) {
            maxDim.toFloat() / max(decoded.width, decoded.height).toFloat()
        } else 1f

        val finalBitmap = if (scale < 1f) {
            Bitmap.createScaledBitmap(
                decoded,
                (decoded.width * scale).toInt().coerceAtLeast(1),
                (decoded.height * scale).toInt().coerceAtLeast(1),
                true
            )
        } else decoded

        var quality = 72
        var encoded: ByteArray
        do {
            val out = ByteArrayOutputStream()
            finalBitmap.compress(Bitmap.CompressFormat.JPEG, quality, out)
            encoded = out.toByteArray()
            quality -= 12
        } while (encoded.size > 95_000 && quality >= 30)

        if (finalBitmap !== decoded) finalBitmap.recycle()
        decoded.recycle()

        return Base64.encodeToString(encoded, Base64.NO_WRAP)
    }
}
