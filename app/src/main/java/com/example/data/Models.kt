package com.example.data

import androidx.annotation.Keep
import com.google.firebase.Timestamp
import com.google.firebase.firestore.DocumentId
import com.google.firebase.firestore.IgnoreExtraProperties
import com.google.firebase.firestore.ServerTimestamp

// --- FIRESTORE DATA MODELS (1:1 parity with firestore.rules) ---

@Keep
@IgnoreExtraProperties
data class UserPrivateProfile(
    @DocumentId val id: String = "",
    val userId: String = "",
    val email: String = "",
    val phoneNumber: String = "",
    val phoneVerified: Boolean = false,
    val totpEnabled: Boolean = false,
    val readReceiptsEnabled: Boolean = false,
    val onlineStatusVisible: Boolean = false,
    val screenShieldEnabled: Boolean = true,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class DirectoryEntry(
    @DocumentId val id: String = "",
    val userId: String = "",
    val displayName: String = "",
    val lookupCode: String = "",
    val emailHash: String = "",
    val publicKeyB64: String = "",
    val keyFingerprint: String = "",
    val allowUnknownSenders: Boolean = false,
    val lastActiveHint: String = "HIDDEN",
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class LookupIndex(
    @DocumentId val id: String = "",
    val targetUid: String = "",
    val displayName: String = "",
    val publicKeyB64: String = "",
    val keyFingerprint: String = "",
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class VaultBackup(
    @DocumentId val id: String = "",
    val userId: String = "",
    val encryptedPrivateKeyB64: String = "",
    val saltB64: String = "",
    val ivB64: String = "",
    val iterations: Long = 100_000L,
    val keyFingerprint: String = "",
    val firewallRulesCipherB64: String = "",
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

enum class TrustStatus {
    TRUSTED, VERIFIED, BLOCKED, QUARANTINED;

    companion object {
        fun fromRaw(raw: String?): TrustStatus =
            entries.firstOrNull { it.name == raw } ?: QUARANTINED
    }
}

@Keep
@IgnoreExtraProperties
data class TrustedContact(
    @DocumentId val id: String = "",
    val userId: String = "",
    val peerUid: String = "",
    val peerDisplayName: String = "",
    val peerLookupCode: String = "",
    val peerPublicKeyB64: String = "",
    val peerKeyFingerprint: String = "",
    val trustStatus: String = TrustStatus.TRUSTED.name,
    val disappearingSeconds: Long = 0L,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class Conversation(
    @DocumentId val id: String = "",
    val participantUids: List<String> = emptyList(),
    val createdBy: String = "",
    val lastCiphertext: String = "",
    val lastIv: String = "",
    val lastSenderId: String = "",
    val lastMessageType: String = "TEXT",
    val disappearingSeconds: Long = 0L,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class EncryptedMessage(
    @DocumentId val id: String = "",
    val conversationId: String = "",
    val senderId: String = "",
    val memberUids: List<String> = emptyList(),
    val ciphertext: String = "",
    val iv: String = "",
    val msgType: String = "TEXT",
    val senderFingerprint: String = "",
    val replyToId: String? = null,
    val expiresAtEpochMs: Long = 0L,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

// --- DOMAIN & UI MODELS ---

enum class FirewallAction { ALLOWED, BLOCKED, QUARANTINED, INFO }

data class FirewallEvent(
    val id: String,
    val timestampMs: Long,
    val action: FirewallAction,
    val category: String,
    val summary: String,
    val detail: String
)

data class FirewallRules(
    val blockUnknownSenders: Boolean = true,
    val linkScannerEnabled: Boolean = true,
    val blockUrlShorteners: Boolean = true,
    val stripMediaMetadata: Boolean = true,
    val autoDownloadFromUntrusted: Boolean = false,
    val defaultDisappearingSeconds: Long = 0L,
    val blockedDomains: List<String> = listOf("evil-phish.example", "trackers.bad"),
    val blockedKeywords: List<String> = listOf("free-crypto-claim", "urgent-wire-transfer")
)

data class SecurityScoreBreakdown(
    val totalScore: Int,
    val e2eeActive: Boolean,
    val screenShieldEnabled: Boolean,
    val blockUnknownSenders: Boolean,
    val linkScannerEnabled: Boolean,
    val appLockEnabled: Boolean,
    val otp2faEnabled: Boolean,
    val cloudBackupActive: Boolean
)

data class DecryptedChatMessage(
    val id: String,
    val conversationId: String,
    val senderId: String,
    val isFromMe: Boolean,
    val text: String,
    val replyPreview: String? = null,
    val imageBase64: String? = null,
    val msgType: String,
    val createdAtMs: Long,
    val expiresAtEpochMs: Long,
    val isDecryptionError: Boolean = false,
    val isQuarantined: Boolean = false,
    val isSpamFlagged: Boolean = false,
    val blockedReasons: List<String> = emptyList(),
    val unsafeLinks: List<String> = emptyList()
)

data class ChatPreviewItem(
    val conversationId: String,
    val peerUid: String,
    val displayName: String,
    val lookupCode: String,
    val isSelfVault: Boolean,
    val trustStatus: TrustStatus,
    val peerPublicKeyB64: String,
    val peerFingerprint: String,
    val safetyNumber: String,
    val lastPreviewText: String,
    val lastUpdatedMs: Long,
    val disappearingSeconds: Long,
    val isQuarantined: Boolean
)

sealed interface UiState<out T> {
    data object Loading : UiState<Nothing>
    data class Success<T>(val data: T) : UiState<T>
    data class Error(val message: String) : UiState<Nothing>
}
