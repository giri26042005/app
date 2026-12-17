package com.example.ui

import android.app.Activity
import android.content.Context
import android.net.Uri
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.auth.PhoneOtpManager
import com.example.auth.PhoneOtpStartResult
import com.example.data.ChatPreviewItem
import com.example.data.Conversation
import com.example.data.DecryptedChatMessage
import com.example.data.DirectoryEntry
import com.example.data.FirewallAction
import com.example.data.FirewallEvent
import com.example.data.FirewallRules
import com.example.data.LocalKeyStorage
import com.example.data.LookupIndex
import com.example.data.MessagingRepository
import com.example.data.PreferencesStore
import com.example.data.SecurityScoreBreakdown
import com.example.data.TrustStatus
import com.example.data.TrustedContact
import com.example.data.UiState
import com.example.data.UserPrivateProfile
import com.example.security.E2eeCryptoManager
import com.example.security.PrivacyFirewallEngine
import com.google.firebase.auth.PhoneAuthProvider
import com.google.firebase.firestore.FirebaseFirestoreException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

sealed interface PhoneOtpUiState {
    data object Idle : PhoneOtpUiState
    data object Sending : PhoneOtpUiState
    data class CodeSent(
        val phoneNumber: String,
        val verificationId: String,
        val resendToken: PhoneAuthProvider.ForceResendingToken?
    ) : PhoneOtpUiState
    data class Verifying(val phoneNumber: String) : PhoneOtpUiState
    data class Verified(val phoneNumber: String) : PhoneOtpUiState
    data class Error(val message: String, val requiresConsoleSetup: Boolean = false) : PhoneOtpUiState
}

data class TotpUiState(
    val enabled: Boolean = false,
    val secretBase32: String = "",
    val liveCode: String = "000000",
    val secondsRemaining: Int = 30
)

class MainViewModel(
    private val repository: MessagingRepository,
    private val crypto: E2eeCryptoManager,
    private val firewall: PrivacyFirewallEngine,
    private val prefs: PreferencesStore,
    private val phoneOtpManager: PhoneOtpManager,
    val currentUserId: String,
    val userEmail: String,
    val userDisplayName: String
) : ViewModel() {

    private val _localKeys = MutableStateFlow<LocalKeyStorage?>(null)
    val localKeys: StateFlow<LocalKeyStorage?> = _localKeys.asStateFlow()

    private val _directoryCache = MutableStateFlow<Map<String, DirectoryEntry>>(emptyMap())
    private val _activeConversationId = MutableStateFlow<String?>(null)
    val activeConversationId: StateFlow<String?> = _activeConversationId.asStateFlow()

    private val _searchQuery = MutableStateFlow("")
    val searchQuery: StateFlow<String> = _searchQuery.asStateFlow()

    private val _firewallEvents = MutableStateFlow<List<FirewallEvent>>(emptyList())
    val firewallEvents: StateFlow<List<FirewallEvent>> = _firewallEvents.asStateFlow()

    private val _isLocked = MutableStateFlow(false)
    val isLocked: StateFlow<Boolean> = _isLocked.asStateFlow()

    private val _lockError = MutableStateFlow<String?>(null)
    val lockError: StateFlow<String?> = _lockError.asStateFlow()

    private val _statusBanner = MutableStateFlow<String?>(null)
    val statusBanner: StateFlow<String?> = _statusBanner.asStateFlow()

    private val _phoneOtpState = MutableStateFlow<PhoneOtpUiState>(PhoneOtpUiState.Idle)
    val phoneOtpState: StateFlow<PhoneOtpUiState> = _phoneOtpState.asStateFlow()

    private val _totpState = MutableStateFlow(TotpUiState())
    val totpState: StateFlow<TotpUiState> = _totpState.asStateFlow()

    private val _lookupResult = MutableStateFlow<Result<LookupIndex?>?>(null)
    val lookupResult: StateFlow<Result<LookupIndex?>?> = _lookupResult.asStateFlow()

    private val _isLookingUp = MutableStateFlow(false)
    val isLookingUp: StateFlow<Boolean> = _isLookingUp.asStateFlow()

    val myLookupCode: String = crypto.generateLookupCode(currentUserId)

    val firewallRules: StateFlow<FirewallRules> = prefs.observeFirewallRules(currentUserId)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), FirewallRules())

    val screenShieldEnabled: StateFlow<Boolean> = prefs.observeScreenShield(currentUserId)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), false)

    val pinEnabled: StateFlow<Boolean> = prefs.observePinEnabled(currentUserId)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), false)

    val lastBackupEpochMs: StateFlow<Long> = prefs.observeLastBackupEpoch(currentUserId)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), 0L)

    val privateProfile: StateFlow<UiState<UserPrivateProfile?>> = repository.observePrivateProfile(currentUserId)
        .map<UserPrivateProfile?, UiState<UserPrivateProfile?>> { UiState.Success(it) }
        .catch { error ->
            val firestoreError = generateSequence(error) { it.cause }
                .filterIsInstance<FirebaseFirestoreException>()
                .firstOrNull()
            if (firestoreError == null && error is CancellationException) throw error
            val root = firestoreError ?: error
            Log.w(TAG, "Error observing profile", root)
            emit(UiState.Error(root.message ?: "Failed to load security profile"))
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), UiState.Loading)

    val contacts: StateFlow<List<TrustedContact>> = repository.observeContacts(currentUserId)
        .catch { error ->
            val firestoreError = generateSequence(error) { it.cause }
                .filterIsInstance<FirebaseFirestoreException>()
                .firstOrNull()
            if (firestoreError == null && error is CancellationException) throw error
            Log.w(TAG, "Error observing contacts", firestoreError ?: error)
            emit(emptyList())
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), emptyList())

    private val rawConversationsState: StateFlow<UiState<List<Conversation>>> =
        repository.observeConversations(currentUserId)
            .map<List<Conversation>, UiState<List<Conversation>>> { UiState.Success(it) }
            .catch { error ->
                val firestoreError = generateSequence(error) { it.cause }
                    .filterIsInstance<FirebaseFirestoreException>()
                    .firstOrNull()
                if (firestoreError == null && error is CancellationException) throw error
                val root = firestoreError ?: error
                Log.w(TAG, "Error observing conversations", root)
                emit(UiState.Error(root.message ?: "Failed to observe encrypted chats"))
            }
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), UiState.Loading)

    val chatPreviewsState: StateFlow<UiState<List<ChatPreviewItem>>> = combine(
        rawConversationsState,
        contacts,
        _localKeys,
        _directoryCache,
        combine(firewallRules, _searchQuery) { r, q -> r to q }
    ) { convState, contactList, keys, dirCache, (rules, query) ->
        when (convState) {
            is UiState.Loading -> UiState.Loading
            is UiState.Error -> UiState.Error(convState.message)
            is UiState.Success -> {
                val contactMap = contactList.associateBy { it.peerUid }
                val items = convState.data.map { conv ->
                    val isSelf = conv.participantUids.size == 1 && conv.participantUids.firstOrNull() == currentUserId
                    val peerUid = if (isSelf) currentUserId else conv.participantUids.firstOrNull { it != currentUserId } ?: currentUserId
                    val contact = contactMap[peerUid]
                    val dirEntry = dirCache[peerUid]
                    if (!isSelf && contact == null && dirEntry == null) {
                        fetchAndCacheDirectory(peerUid)
                    }
                    val peerPub = contact?.peerPublicKeyB64 ?: dirEntry?.publicKeyB64 ?: keys?.publicKeyB64.orEmpty()
                    val peerFp = contact?.peerKeyFingerprint ?: dirEntry?.keyFingerprint ?: keys?.fingerprint.orEmpty()
                    val peerName = when {
                        isSelf -> "Encrypted Vault Notes"
                        contact != null -> contact.peerDisplayName
                        dirEntry != null -> dirEntry.displayName
                        else -> "Encrypted Contact"
                    }
                    val peerCode = contact?.peerLookupCode ?: dirEntry?.lookupCode ?: crypto.generateLookupCode(peerUid)
                    val trust = when {
                        isSelf -> TrustStatus.VERIFIED
                        contact != null -> TrustStatus.fromRaw(contact.trustStatus)
                        else -> TrustStatus.QUARANTINED
                    }
                    val isQuarantined = !isSelf && (trust == TrustStatus.BLOCKED ||
                        (trust == TrustStatus.QUARANTINED && rules.blockUnknownSenders))

                    val previewText = when {
                        trust == TrustStatus.BLOCKED -> "Blocked by Firewall"
                        isQuarantined -> "Quarantined unknown sender — tap to review"
                        conv.lastCiphertext.isBlank() || keys == null || peerPub.isBlank() -> "End-to-end encrypted chat ready"
                        else -> decryptPreview(keys, peerPub, conv)
                    }
                    val safetyNumber = if (keys != null && peerPub.isNotBlank()) {
                        crypto.computeSafetyNumber(keys.publicKeyB64, peerPub)
                    } else ""

                    ChatPreviewItem(
                        conversationId = conv.id,
                        peerUid = peerUid,
                        displayName = peerName,
                        lookupCode = peerCode,
                        isSelfVault = isSelf,
                        trustStatus = trust,
                        peerPublicKeyB64 = peerPub,
                        peerFingerprint = peerFp,
                        safetyNumber = safetyNumber,
                        lastPreviewText = previewText,
                        lastUpdatedMs = conv.updatedAt?.toDate()?.time ?: conv.createdAt?.toDate()?.time ?: 0L,
                        disappearingSeconds = conv.disappearingSeconds,
                        isQuarantined = isQuarantined
                    )
                }.filter { item ->
                    query.isBlank() ||
                        item.displayName.contains(query, ignoreCase = true) ||
                        item.lookupCode.contains(query, ignoreCase = true) ||
                        item.lastPreviewText.contains(query, ignoreCase = true)
                }
                UiState.Success(items)
            }
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), UiState.Loading)

    @OptIn(ExperimentalCoroutinesApi::class)
    val activeMessagesState: StateFlow<UiState<List<DecryptedChatMessage>>> = combine(
        _activeConversationId,
        chatPreviewsState,
        _localKeys,
        firewallRules
    ) { convId, previewsState, keys, rules ->
        Quad(convId, previewsState, keys, rules)
    }.flatMapLatest { (convId, previewsState, keys, rules) ->
        if (convId.isNullOrBlank()) {
            flowOf(UiState.Success(emptyList()))
        } else {
            val preview = (previewsState as? UiState.Success)?.data?.firstOrNull { it.conversationId == convId }
            repository.observeMessages(currentUserId, convId)
                .map<List<com.example.data.EncryptedMessage>, UiState<List<DecryptedChatMessage>>> { rawList ->
                    val now = System.currentTimeMillis()
                    val decrypted = rawList.mapNotNull { msg ->
                        if (msg.expiresAtEpochMs in 1..now) {
                            viewModelScope.launch {
                                repository.deleteMessage(currentUserId, convId, msg.id)
                            }
                            return@mapNotNull null
                        }
                        val peerPub = preview?.peerPublicKeyB64 ?: keys?.publicKeyB64.orEmpty()
                        val isFromMe = msg.senderId == currentUserId
                        if (keys == null || peerPub.isBlank()) {
                            DecryptedChatMessage(
                                id = msg.id,
                                conversationId = convId,
                                senderId = msg.senderId,
                                isFromMe = isFromMe,
                                text = "Missing decryption key. Restore from Cloud Vault.",
                                msgType = msg.msgType,
                                createdAtMs = msg.createdAt?.toDate()?.time ?: now,
                                expiresAtEpochMs = msg.expiresAtEpochMs,
                                isDecryptionError = true
                            )
                        } else {
                            try {
                                val rawPlain = crypto.decryptMessage(
                                    uid = currentUserId,
                                    wrappedPrivateKeyB64 = keys.wrappedPrivateKeyB64,
                                    wrappedIvB64 = keys.wrappedIvB64,
                                    peerPublicKeyB64 = peerPub,
                                    conversationId = convId,
                                    senderId = msg.senderId,
                                    ciphertextB64 = msg.ciphertext,
                                    ivB64 = msg.iv
                                )
                                val (text, replyPrev, imgB64) = repository.decodePlainEnvelope(rawPlain)
                                val senderTrusted = preview == null ||
                                    preview.isSelfVault ||
                                    preview.trustStatus == TrustStatus.TRUSTED ||
                                    preview.trustStatus == TrustStatus.VERIFIED
                                val inspection = firewall.inspectMessageContent(
                                    text = text,
                                    senderTrusted = senderTrusted,
                                    isSelf = isFromMe,
                                    rules = rules
                                )
                                val hideImage = !isFromMe && !senderTrusted && !rules.autoDownloadFromUntrusted
                                val blockedLinks = inspection.linkInspections.filter { !it.isAllowed }.map { it.url }

                                DecryptedChatMessage(
                                    id = msg.id,
                                    conversationId = convId,
                                    senderId = msg.senderId,
                                    isFromMe = isFromMe,
                                    text = text,
                                    replyPreview = replyPrev,
                                    imageBase64 = if (hideImage) null else imgB64,
                                    msgType = msg.msgType,
                                    createdAtMs = msg.createdAt?.toDate()?.time ?: now,
                                    expiresAtEpochMs = msg.expiresAtEpochMs,
                                    isQuarantined = inspection.isQuarantined,
                                    isSpamFlagged = inspection.isSpamFlagged,
                                    blockedReasons = inspection.blockedReasons,
                                    unsafeLinks = blockedLinks
                                )
                            } catch (_: Exception) {
                                DecryptedChatMessage(
                                    id = msg.id,
                                    conversationId = convId,
                                    senderId = msg.senderId,
                                    isFromMe = isFromMe,
                                    text = "Encrypted with a rotated key. Verify safety numbers or restore Cloud Vault.",
                                    msgType = msg.msgType,
                                    createdAtMs = msg.createdAt?.toDate()?.time ?: now,
                                    expiresAtEpochMs = msg.expiresAtEpochMs,
                                    isDecryptionError = true
                                )
                            }
                        }
                    }
                    UiState.Success(decrypted)
                }
                .catch { error ->
                    val firestoreError = generateSequence(error) { it.cause }
                        .filterIsInstance<FirebaseFirestoreException>()
                        .firstOrNull()
                    if (firestoreError == null && error is CancellationException) throw error
                    emit(UiState.Error((firestoreError ?: error).message ?: "Failed to load messages"))
                }
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), UiState.Loading)

    val securityScore: StateFlow<SecurityScoreBreakdown> = combine(
        _localKeys,
        screenShieldEnabled,
        firewallRules,
        combine(pinEnabled, _totpState, lastBackupEpochMs) { p, t, b -> Triple(p, t.enabled, b > 0L) }
    ) { keys, shield, rules, (pin, totp, backup) ->
        firewall.computeSecurityScore(
            e2eeActive = keys != null,
            screenShieldEnabled = shield,
            blockUnknownSenders = rules.blockUnknownSenders,
            linkScannerEnabled = rules.linkScannerEnabled,
            appLockEnabled = pin,
            otp2faEnabled = totp,
            cloudBackupActive = backup
        )
    }.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000L),
        firewall.computeSecurityScore(
            e2eeActive = false,
            screenShieldEnabled = false,
            blockUnknownSenders = true,
            linkScannerEnabled = true,
            appLockEnabled = false,
            otp2faEnabled = false,
            cloudBackupActive = false
        )
    )

    init {
        bootstrapSession()
        startTotpTicker()
    }

    private fun bootstrapSession() {
        viewModelScope.launch {
            val pinActive = prefs.getPinHash(currentUserId) != null
            val totpSecret = prefs.getTotpSecret(currentUserId)
            val totpActive = !totpSecret.isNullOrBlank()
            if (pinActive || totpActive) {
                _isLocked.value = true
            }
            if (totpSecret != null) {
                _totpState.value = TotpUiState(
                    enabled = true,
                    secretBase32 = totpSecret,
                    liveCode = crypto.generateTotpCode(totpSecret),
                    secondsRemaining = crypto.totpRemainingSeconds()
                )
            }

            val result = withContext(Dispatchers.IO) {
                repository.ensureUserAndVaultProvisioned(currentUserId, userDisplayName, userEmail)
            }
            result.onSuccess { keys ->
                _localKeys.value = keys
                appendFirewallEvent(
                    FirewallAction.INFO,
                    "E2EE",
                    "ECDH P-256 + Keystore Vault Active",
                    "Fingerprint ${keys.fingerprint.take(17)}... verified locally"
                )
            }.onFailure { err ->
                _statusBanner.value = err.localizedMessage ?: "Cloud initialization failed"
            }
        }
    }

    private fun startTotpTicker() {
        viewModelScope.launch {
            while (true) {
                val secret = _totpState.value.secretBase32
                if (secret.isNotBlank()) {
                    _totpState.value = _totpState.value.copy(
                        liveCode = crypto.generateTotpCode(secret),
                        secondsRemaining = crypto.totpRemainingSeconds()
                    )
                }
                delay(1000L)
            }
        }
    }

    private fun fetchAndCacheDirectory(peerUid: String) {
        if (_directoryCache.value.containsKey(peerUid)) return
        viewModelScope.launch {
            repository.fetchDirectoryEntry(peerUid).onSuccess { entry ->
                if (entry != null) {
                    _directoryCache.value = _directoryCache.value + (peerUid to entry)
                }
            }
        }
    }

    private fun decryptPreview(keys: LocalKeyStorage, peerPub: String, conv: Conversation): String {
        return try {
            val raw = crypto.decryptMessage(
                uid = currentUserId,
                wrappedPrivateKeyB64 = keys.wrappedPrivateKeyB64,
                wrappedIvB64 = keys.wrappedIvB64,
                peerPublicKeyB64 = peerPub,
                conversationId = conv.id,
                senderId = conv.lastSenderId.ifBlank { currentUserId },
                ciphertextB64 = conv.lastCiphertext,
                ivB64 = conv.lastIv
            )
            repository.decodePlainEnvelope(raw).first.ifBlank { "Encrypted message" }
        } catch (_: Exception) {
            "Encrypted message"
        }
    }

    fun setSearchQuery(q: String) {
        _searchQuery.value = q
    }

    fun openConversation(conversationId: String?) {
        _activeConversationId.value = conversationId
    }

    fun clearStatusBanner() {
        _statusBanner.value = null
    }

    fun clearLookupResult() {
        _lookupResult.value = null
    }

    fun lookupContact(query: String) {
        viewModelScope.launch {
            _isLookingUp.value = true
            _lookupResult.value = repository.lookupContactByQuery(query)
            _isLookingUp.value = false
        }
    }

    fun startChatWithLookup(entry: LookupIndex, onOpened: (String) -> Unit) {
        viewModelScope.launch {
            val rules = firewallRules.value
            val result = repository.startOrOpenChatWithPeer(
                uid = currentUserId,
                peerUid = entry.targetUid,
                peerDisplayName = entry.displayName,
                peerPublicKeyB64 = entry.publicKeyB64,
                peerFingerprint = entry.keyFingerprint,
                defaultDisappearingSeconds = rules.defaultDisappearingSeconds
            )
            result.onSuccess { convId ->
                appendFirewallEvent(
                    FirewallAction.ALLOWED,
                    "Handshake",
                    "E2EE Session Established",
                    "Verified ${entry.displayName} (${entry.keyFingerprint.take(14)}...)"
                )
                _activeConversationId.value = convId
                onOpened(convId)
            }.onFailure { err ->
                _statusBanner.value = err.localizedMessage ?: "Failed to start chat"
            }
        }
    }

    fun sendMessage(
        conversationId: String,
        peerUid: String,
        peerPublicKeyB64: String,
        text: String,
        replyPreview: String?,
        replyToId: String?,
        imageUri: Uri?,
        context: Context,
        disappearingSeconds: Long
    ) {
        val cleanText = text.trim()
        if (cleanText.isBlank() && imageUri == null) return

        viewModelScope.launch {
            val rules = firewallRules.value
            val inspection = firewall.inspectMessageContent(
                text = cleanText,
                senderTrusted = true,
                isSelf = true,
                rules = rules
            )
            inspection.linkInspections.filter { !it.isAllowed }.forEach { blocked ->
                appendFirewallEvent(
                    FirewallAction.BLOCKED,
                    "Link Guard",
                    "Flagged outbound unsafe link",
                    blocked.reason ?: blocked.url
                )
            }

            val imgBase64 = if (imageUri != null) {
                withContext(Dispatchers.IO) {
                    firewall.stripMetadataAndCompressImage(context, imageUri)
                }?.also {
                    appendFirewallEvent(
                        FirewallAction.ALLOWED,
                        "Media Shield",
                        "Stripped EXIF metadata before E2EE",
                        "Removed camera/location metadata from encrypted attachment"
                    )
                }
            } else null

            val memberUids = if (peerUid == currentUserId) listOf(currentUserId) else listOf(currentUserId, peerUid).sorted()
            val result = repository.sendEncryptedMessage(
                uid = currentUserId,
                conversationId = conversationId,
                memberUids = memberUids,
                peerPublicKeyB64 = peerPublicKeyB64,
                plaintext = cleanText,
                replyPreview = replyPreview,
                replyToId = replyToId,
                imageBase64 = imgBase64,
                disappearingSeconds = disappearingSeconds
            )
            result.onFailure { err ->
                _statusBanner.value = err.localizedMessage ?: "Failed to send encrypted message"
            }
        }
    }

    fun deleteMessage(conversationId: String, messageId: String) {
        viewModelScope.launch {
            repository.deleteMessage(currentUserId, conversationId, messageId)
                .onFailure { _statusBanner.value = it.localizedMessage ?: "Failed to delete message" }
        }
    }

    fun setDisappearingTimer(conversationId: String, seconds: Long) {
        viewModelScope.launch {
            repository.updateConversationDisappearingTimer(currentUserId, conversationId, seconds)
                .onSuccess {
                    appendFirewallEvent(
                        FirewallAction.INFO,
                        "Ephemeral",
                        "Disappearing timer updated",
                        if (seconds == 0L) "Timer turned off" else "Auto-shred after ${seconds}s"
                    )
                }
                .onFailure { _statusBanner.value = it.localizedMessage ?: "Failed to update timer" }
        }
    }

    fun setContactTrust(
        peerUid: String,
        peerDisplayName: String,
        peerPublicKeyB64: String,
        peerFingerprint: String,
        status: TrustStatus
    ) {
        viewModelScope.launch {
            repository.updateContactTrust(
                uid = currentUserId,
                peerUid = peerUid,
                peerDisplayName = peerDisplayName,
                peerPublicKeyB64 = peerPublicKeyB64,
                peerFingerprint = peerFingerprint,
                trustStatus = status
            ).onSuccess {
                val action = when (status) {
                    TrustStatus.BLOCKED -> FirewallAction.BLOCKED
                    TrustStatus.QUARANTINED -> FirewallAction.QUARANTINED
                    else -> FirewallAction.ALLOWED
                }
                appendFirewallEvent(
                    action,
                    "Contact Rule",
                    "Contact marked ${status.name}",
                    "$peerDisplayName updated in firewall trust list"
                )
            }
        }
    }

    fun updateFirewallRules(transform: (FirewallRules) -> FirewallRules) {
        viewModelScope.launch {
            val updated = transform(firewallRules.value)
            prefs.saveFirewallRules(currentUserId, updated)
            appendFirewallEvent(
                FirewallAction.INFO,
                "Firewall",
                "Firewall policy updated",
                "Unknown block=${updated.blockUnknownSenders}, Link scan=${updated.linkScannerEnabled}"
            )
        }
    }

    fun logBlockedLinkClick(url: String, reason: String) {
        appendFirewallEvent(
            FirewallAction.BLOCKED,
            "Phishing Shield",
            "Blocked navigation to unsafe URL",
            "$reason — $url"
        )
        _statusBanner.value = "Firewall blocked unsafe link: $reason"
    }

    fun setScreenShield(enabled: Boolean) {
        viewModelScope.launch {
            prefs.setScreenShield(currentUserId, enabled)
            repository.updatePrivacySettings(currentUserId, screenShieldEnabled = enabled)
            appendFirewallEvent(
                FirewallAction.INFO,
                "Screen Shield",
                if (enabled) "Screenshot & capture shield active" else "Screen shield relaxed",
                if (enabled) "FLAG_SECURE blocking screenshots & recents preview" else "Screenshots permitted"
            )
        }
    }

    fun updatePrivacyToggles(readReceipts: Boolean? = null, onlineVisible: Boolean? = null) {
        viewModelScope.launch {
            repository.updatePrivacySettings(
                uid = currentUserId,
                readReceiptsEnabled = readReceipts,
                onlineStatusVisible = onlineVisible
            ).onFailure {
                _statusBanner.value = it.localizedMessage ?: "Failed to update privacy setting"
            }
        }
    }

    // --- CLOUD VAULT BACKUP & KEY ROTATION ---

    fun backupToCloudVault(passphrase: String) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                repository.backupVaultToCloud(currentUserId, passphrase, firewallRules.value)
            }
            res.onSuccess {
                appendFirewallEvent(
                    FirewallAction.ALLOWED,
                    "Cloud Vault",
                    "Zero-Knowledge Backup Synced",
                    "Private key encrypted with PBKDF2-SHA256 + AES-GCM before cloud upload"
                )
                _statusBanner.value = "Encrypted E2EE backup saved to Cloud Vault"
            }.onFailure {
                _statusBanner.value = it.localizedMessage ?: "Cloud backup failed"
            }
        }
    }

    fun restoreFromCloudVault(passphrase: String) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                repository.restoreVaultFromCloud(currentUserId, passphrase)
            }
            res.onSuccess { fp ->
                _localKeys.value = prefs.getLocalKeyStorage(currentUserId)
                appendFirewallEvent(
                    FirewallAction.ALLOWED,
                    "Cloud Vault",
                    "Keys Restored from Cloud",
                    "Restored identity fingerprint $fp"
                )
                _statusBanner.value = "Restored E2EE keys & firewall rules from Cloud Vault"
            }.onFailure {
                _statusBanner.value = it.localizedMessage ?: "Incorrect passphrase or backup missing"
            }
        }
    }

    fun rotateKeys() {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                repository.rotateIdentityKeys(currentUserId, userDisplayName, userEmail)
            }
            res.onSuccess { storage ->
                _localKeys.value = storage
                appendFirewallEvent(
                    FirewallAction.INFO,
                    "E2EE",
                    "Identity Keys Rotated",
                    "New ECDH P-256 fingerprint ${storage.fingerprint.take(17)}..."
                )
                _statusBanner.value = "Generated fresh ECDH P-256 keypair in Android Keystore"
            }.onFailure {
                _statusBanner.value = it.localizedMessage ?: "Key rotation failed"
            }
        }
    }

    // --- PIN LOCK & TOTP 2FA OTP & MOBILE OTP ---

    fun setAppPin(pin: String) {
        viewModelScope.launch {
            if (pin.length < 4) {
                _statusBanner.value = "PIN must be at least 4 digits"
                return@launch
            }
            val hash = crypto.sha256Hex("pin:$currentUserId:$pin")
            prefs.setPin(currentUserId, hash, true)
            appendFirewallEvent(FirewallAction.INFO, "App Lock", "Vault PIN Lock enabled", "Local SHA-256 salted lock active")
            _statusBanner.value = "App PIN lock enabled"
        }
    }

    fun disableAppPin() {
        viewModelScope.launch {
            prefs.setPin(currentUserId, null, false)
            _statusBanner.value = "App PIN lock disabled"
        }
    }

    fun enableTotp2fa() {
        viewModelScope.launch {
            val secret = crypto.generateTotpSecretBase32()
            prefs.saveTotpConfig(currentUserId, secret, true)
            repository.updatePrivacySettings(currentUserId, totpEnabled = true)
            _totpState.value = TotpUiState(
                enabled = true,
                secretBase32 = secret,
                liveCode = crypto.generateTotpCode(secret),
                secondsRemaining = crypto.totpRemainingSeconds()
            )
            appendFirewallEvent(FirewallAction.INFO, "2FA OTP", "6-Digit Authenticator OTP enabled", "RFC 6238 HMAC-SHA1 gate active")
            _statusBanner.value = "Authenticator 2FA OTP enabled"
        }
    }

    fun disableTotp2fa() {
        viewModelScope.launch {
            prefs.saveTotpConfig(currentUserId, null, false)
            repository.updatePrivacySettings(currentUserId, totpEnabled = false)
            _totpState.value = TotpUiState()
            _statusBanner.value = "Authenticator 2FA OTP disabled"
        }
    }

    fun lockVaultNow() {
        viewModelScope.launch {
            val hasPin = prefs.getPinHash(currentUserId) != null
            val hasTotp = !prefs.getTotpSecret(currentUserId).isNullOrBlank()
            if (hasPin || hasTotp) {
                _lockError.value = null
                _isLocked.value = true
            } else {
                _statusBanner.value = "Set a Vault PIN or enable 6-digit OTP first"
            }
        }
    }

    fun unlockVault(pinInput: String, otpInput: String) {
        viewModelScope.launch {
            val savedPinHash = prefs.getPinHash(currentUserId)
            val totpSecret = prefs.getTotpSecret(currentUserId)

            if (savedPinHash != null) {
                val candidate = crypto.sha256Hex("pin:$currentUserId:${pinInput.trim()}")
                if (candidate != savedPinHash) {
                    _lockError.value = "Incorrect Vault PIN"
                    return@launch
                }
            }
            if (!totpSecret.isNullOrBlank()) {
                if (!crypto.verifyTotpCode(totpSecret, otpInput)) {
                    _lockError.value = "Invalid 6-digit OTP code"
                    return@launch
                }
            }
            _lockError.value = null
            _isLocked.value = false
        }
    }

    fun sendMobileSmsOtp(activity: Activity, phoneE164: String) {
        _phoneOtpState.value = PhoneOtpUiState.Sending
        val resendToken = (_phoneOtpState.value as? PhoneOtpUiState.CodeSent)?.resendToken
        phoneOtpManager.sendMobileOtp(activity, phoneE164, resendToken) { result ->
            when (result) {
                is PhoneOtpStartResult.CodeSent -> {
                    _phoneOtpState.value = PhoneOtpUiState.CodeSent(
                        phoneNumber = phoneE164.trim(),
                        verificationId = result.verificationId,
                        resendToken = result.resendToken
                    )
                }
                is PhoneOtpStartResult.AutoVerified -> {
                    _phoneOtpState.value = PhoneOtpUiState.Verified(result.phoneNumber)
                    viewModelScope.launch {
                        repository.updatePrivacySettings(
                            uid = currentUserId,
                            phoneNumber = result.phoneNumber,
                            phoneVerified = true
                        )
                    }
                }
                is PhoneOtpStartResult.Failed -> {
                    _phoneOtpState.value = PhoneOtpUiState.Error(
                        message = result.message,
                        requiresConsoleSetup = result.requiresConsoleSetup
                    )
                }
            }
        }
    }

    fun verifyMobileSmsOtp(code: String) {
        val current = _phoneOtpState.value as? PhoneOtpUiState.CodeSent ?: return
        viewModelScope.launch {
            _phoneOtpState.value = PhoneOtpUiState.Verifying(current.phoneNumber)
            val res = phoneOtpManager.verifyAndLinkMobileOtp(current.verificationId, code)
            res.onSuccess {
                repository.updatePrivacySettings(
                    uid = currentUserId,
                    phoneNumber = current.phoneNumber,
                    phoneVerified = true
                )
                _phoneOtpState.value = PhoneOtpUiState.Verified(current.phoneNumber)
                appendFirewallEvent(
                    FirewallAction.ALLOWED,
                    "Mobile OTP",
                    "Mobile Number Verified",
                    "Bound ${current.phoneNumber} to security profile"
                )
            }.onFailure { err ->
                _phoneOtpState.value = PhoneOtpUiState.Error(err.localizedMessage ?: "Invalid SMS OTP code")
            }
        }
    }

    fun resetPhoneOtpFlow() {
        _phoneOtpState.value = PhoneOtpUiState.Idle
    }

    fun panicWipeLocalVault() {
        viewModelScope.launch {
            prefs.wipeLocalSecurityData(currentUserId)
            _localKeys.value = null
            _totpState.value = TotpUiState()
            _firewallEvents.value = emptyList()
            _statusBanner.value = "Local E2EE keys, PIN, and cache wiped from device"
        }
    }

    private fun appendFirewallEvent(
        action: FirewallAction,
        category: String,
        summary: String,
        detail: String
    ) {
        val event = firewall.createEvent(action, category, summary, detail)
        _firewallEvents.value = (listOf(event) + _firewallEvents.value).take(40)
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

    private companion object {
        const val TAG = "MainViewModel"
    }
}
