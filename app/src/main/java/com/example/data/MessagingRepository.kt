package com.example.data

import com.example.security.CloudVaultEncryptedBlob
import com.example.security.E2eeCryptoManager
import com.example.security.E2eeKeyBundle
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.DocumentSnapshot
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.FirebaseFirestore
import com.google.firebase.firestore.FirebaseFirestoreException
import com.google.firebase.firestore.snapshots
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.tasks.await
import org.json.JSONObject

class MessagingRepository(
    private val db: FirebaseFirestore,
    private val crypto: E2eeCryptoManager,
    private val prefs: PreferencesStore,
    private val auth: FirebaseAuth = Firebase.auth
) {

    private fun requireUserId(): String =
        auth.currentUser?.uid
            ?: throw IllegalStateException("User must be signed in with Google before accessing Firestore.")

    suspend fun ensureUserAndVaultProvisioned(
        uid: String,
        displayName: String,
        email: String
    ): Result<LocalKeyStorage> {
        val userPath = "users/$uid"
        return try {
            val currentUid = requireUserId()
            check(currentUid == uid) { "Signed-in user changed; refusing cross-user write." }

            // 1. Ensure local ECDH P-256 keypair exists (or generate & wrap in Android Keystore)
            val existingKeys = prefs.getLocalKeyStorage(uid)
            val keyStorage = if (existingKeys != null) {
                existingKeys
            } else {
                val bundle = crypto.generateIdentityKeyBundle(uid)
                LocalKeyStorage(
                    publicKeyB64 = bundle.publicKeyB64,
                    wrappedPrivateKeyB64 = bundle.wrappedPrivateKeyB64,
                    wrappedIvB64 = bundle.wrappedPrivateKeyIvB64,
                    fingerprint = bundle.fingerprint
                ).also { prefs.saveLocalKeyStorage(uid, it) }
            }

            // 2. Ensure private profile document exists (/users/{uid})
            val userDoc = db.collection("users").document(uid).get().await()
            if (!userDoc.exists()) {
                val profilePayload = mapOf(
                    "userId" to uid,
                    "email" to email.take(256),
                    "phoneNumber" to "",
                    "phoneVerified" to false,
                    "totpEnabled" to false,
                    "readReceiptsEnabled" to false,
                    "onlineStatusVisible" to false,
                    "screenShieldEnabled" to true,
                    "createdAt" to FieldValue.serverTimestamp(),
                    "updatedAt" to FieldValue.serverTimestamp()
                )
                db.collection("users").document(uid).set(profilePayload).await()
            }

            // 3. Ensure public E2EE key directory entry exists (/directory/{uid})
            val safeName = displayName.ifBlank { "Aegis User" }.take(64)
            val lookupCode = crypto.generateLookupCode(uid)
            val emailHash = crypto.sha256Hex(email.trim().lowercase().ifBlank { uid })
            val dirRef = db.collection("directory").document(uid)
            val dirSnap = dirRef.get().await()
            if (!dirSnap.exists()) {
                val dirPayload = mapOf(
                    "userId" to uid,
                    "displayName" to safeName,
                    "lookupCode" to lookupCode,
                    "emailHash" to emailHash,
                    "publicKeyB64" to keyStorage.publicKeyB64,
                    "keyFingerprint" to keyStorage.fingerprint,
                    "allowUnknownSenders" to false,
                    "lastActiveHint" to "HIDDEN",
                    "createdAt" to FieldValue.serverTimestamp(),
                    "updatedAt" to FieldValue.serverTimestamp()
                )
                dirRef.set(dirPayload).await()
            } else if (dirSnap.getString("publicKeyB64") != keyStorage.publicKeyB64) {
                dirRef.update(
                    mapOf(
                        "publicKeyB64" to keyStorage.publicKeyB64,
                        "keyFingerprint" to keyStorage.fingerprint,
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            }

            // 4. Register exact-match lookup documents (/lookup/{lookupCode} and /lookup/{emailHash})
            upsertLookupIndex(lookupCode, uid, safeName, keyStorage.publicKeyB64, keyStorage.fingerprint)
            upsertLookupIndex(emailHash, uid, safeName, keyStorage.publicKeyB64, keyStorage.fingerprint)

            // 5. Ensure personal "Encrypted Vault Notes" conversation exists (self_${uid})
            val selfConvId = "self_$uid"
            val selfConvRef = db.collection("conversations").document(selfConvId)
            val selfConvSnap = selfConvRef.get().await()
            if (!selfConvSnap.exists()) {
                val initialPayload = encodePlainEnvelope(
                    text = "Welcome to your End-to-End Encrypted Vault. Messages here are encrypted on-device with ECDH P-256 + AES-256-GCM before syncing to Cloud Firestore.",
                    replyPreview = null,
                    imageBase64 = null
                )
                val encrypted = crypto.encryptMessage(
                    uid = uid,
                    wrappedPrivateKeyB64 = keyStorage.wrappedPrivateKeyB64,
                    wrappedIvB64 = keyStorage.wrappedIvB64,
                    peerPublicKeyB64 = keyStorage.publicKeyB64,
                    conversationId = selfConvId,
                    senderId = uid,
                    plaintext = initialPayload
                )
                val convPayload = mapOf(
                    "participantUids" to listOf(uid),
                    "createdBy" to uid,
                    "lastCiphertext" to encrypted.ciphertextB64,
                    "lastIv" to encrypted.ivB64,
                    "lastSenderId" to uid,
                    "lastMessageType" to "TEXT",
                    "disappearingSeconds" to 0L,
                    "createdAt" to FieldValue.serverTimestamp(),
                    "updatedAt" to FieldValue.serverTimestamp()
                )
                selfConvRef.set(convPayload).await()

                val msgRef = selfConvRef.collection("messages").document()
                val msgPayload = mapOf(
                    "conversationId" to selfConvId,
                    "senderId" to uid,
                    "memberUids" to listOf(uid),
                    "ciphertext" to encrypted.ciphertextB64,
                    "iv" to encrypted.ivB64,
                    "msgType" to "TEXT",
                    "senderFingerprint" to keyStorage.fingerprint,
                    "expiresAtEpochMs" to 0L,
                    "createdAt" to FieldValue.serverTimestamp(),
                    "updatedAt" to FieldValue.serverTimestamp()
                )
                msgRef.set(msgPayload).await()
            }

            Result.success(keyStorage)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, userPath)
            Result.failure(e)
        }
    }

    private suspend fun upsertLookupIndex(
        lookupId: String,
        uid: String,
        displayName: String,
        publicKeyB64: String,
        fingerprint: String
    ) {
        val ref = db.collection("lookup").document(lookupId)
        val snap = ref.get().await()
        if (!snap.exists()) {
            ref.set(
                mapOf(
                    "targetUid" to uid,
                    "displayName" to displayName,
                    "publicKeyB64" to publicKeyB64,
                    "keyFingerprint" to fingerprint,
                    "createdAt" to FieldValue.serverTimestamp(),
                    "updatedAt" to FieldValue.serverTimestamp()
                )
            ).await()
        } else if (snap.getString("targetUid") == uid) {
            ref.update(
                mapOf(
                    "displayName" to displayName,
                    "publicKeyB64" to publicKeyB64,
                    "keyFingerprint" to fingerprint,
                    "updatedAt" to FieldValue.serverTimestamp()
                )
            ).await()
        }
    }

    fun observePrivateProfile(uid: String): Flow<UserPrivateProfile?> = flow {
        val currentUid = requireUserId()
        check(currentUid == uid)
        val path = "users/$uid"
        emitAll(
            db.collection("users").document(uid)
                .snapshots()
                .map { snap ->
                    snap.toObject(UserPrivateProfile::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                }
                .catch { error ->
                    handleFlowError(error, OperationType.GET, path, uid)
                    throw error
                }
        )
    }

    fun observeContacts(uid: String): Flow<List<TrustedContact>> = flow {
        val currentUid = requireUserId()
        check(currentUid == uid)
        val path = "users/$uid/contacts"
        emitAll(
            db.collection("users").document(uid).collection("contacts")
                .snapshots()
                .map { snap ->
                    snap.toObjects(TrustedContact::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                }
                .catch { error ->
                    handleFlowError(error, OperationType.LIST, path, uid)
                    throw error
                }
        )
    }

    fun observeConversations(uid: String): Flow<List<Conversation>> = flow {
        val currentUid = requireUserId()
        check(currentUid == uid)
        val path = "conversations"
        emitAll(
            db.collection("conversations")
                .whereArrayContains("participantUids", uid)
                .snapshots()
                .map { snap ->
                    snap.toObjects(Conversation::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                        .sortedByDescending { it.updatedAt?.toDate()?.time ?: 0L }
                }
                .catch { error ->
                    handleFlowError(error, OperationType.LIST, path, uid)
                    throw error
                }
        )
    }

    fun observeMessages(uid: String, conversationId: String): Flow<List<EncryptedMessage>> = flow {
        val currentUid = requireUserId()
        check(currentUid == uid)
        val path = "conversations/$conversationId/messages"
        emitAll(
            db.collection("conversations").document(conversationId).collection("messages")
                .whereArrayContains("memberUids", uid)
                .snapshots()
                .map { snap ->
                    snap.toObjects(EncryptedMessage::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                        .sortedBy { it.createdAt?.toDate()?.time ?: Long.MAX_VALUE }
                }
                .catch { error ->
                    handleFlowError(error, OperationType.LIST, path, uid)
                    throw error
                }
        )
    }

    suspend fun fetchDirectoryEntry(peerUid: String): Result<DirectoryEntry?> {
        val path = "directory/$peerUid"
        return try {
            requireUserId()
            val snap = db.collection("directory").document(peerUid).get().await()
            val entry = snap.toObject(DirectoryEntry::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
            Result.success(entry)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.GET, path)
            Result.failure(e)
        }
    }

    suspend fun lookupContactByQuery(rawQuery: String): Result<LookupIndex?> {
        val trimmed = rawQuery.trim()
        if (trimmed.isBlank()) return Result.success(null)
        val lookupId = if (trimmed.contains("@")) {
            crypto.sha256Hex(trimmed.lowercase())
        } else {
            trimmed.uppercase()
        }
        val path = "lookup/$lookupId"
        return try {
            requireUserId()
            val snap = db.collection("lookup").document(lookupId).get().await()
            val entry = snap.toObject(LookupIndex::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
            Result.success(entry)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.GET, path)
            Result.failure(e)
        }
    }

    suspend fun startOrOpenChatWithPeer(
        uid: String,
        peerUid: String,
        peerDisplayName: String,
        peerPublicKeyB64: String,
        peerFingerprint: String,
        defaultDisappearingSeconds: Long
    ): Result<String> {
        val conversationId = if (peerUid == uid) "self_$uid" else listOf(uid, peerUid).sorted().joinToString("_")
        val convPath = "conversations/$conversationId"
        return try {
            val currentUid = requireUserId()
            check(currentUid == uid)

            // Save trusted contact in /users/{uid}/contacts/{peerUid} if peer != self
            if (peerUid != uid) {
                val peerCode = crypto.generateLookupCode(peerUid)
                val contactRef = db.collection("users").document(uid).collection("contacts").document(peerUid)
                val contactSnap = contactRef.get().await()
                if (!contactSnap.exists()) {
                    contactRef.set(
                        mapOf(
                            "userId" to uid,
                            "peerUid" to peerUid,
                            "peerDisplayName" to peerDisplayName.take(64).ifBlank { "Aegis Contact" },
                            "peerLookupCode" to peerCode,
                            "peerPublicKeyB64" to peerPublicKeyB64,
                            "peerKeyFingerprint" to peerFingerprint,
                            "trustStatus" to TrustStatus.TRUSTED.name,
                            "disappearingSeconds" to defaultDisappearingSeconds,
                            "createdAt" to FieldValue.serverTimestamp(),
                            "updatedAt" to FieldValue.serverTimestamp()
                        )
                    ).await()
                }
            }

            // Create conversation doc if missing
            val convRef = db.collection("conversations").document(conversationId)
            val convSnap = convRef.get().await()
            if (!convSnap.exists()) {
                val members = if (peerUid == uid) listOf(uid) else listOf(uid, peerUid).sorted()
                convRef.set(
                    mapOf(
                        "participantUids" to members,
                        "createdBy" to uid,
                        "lastCiphertext" to "",
                        "lastIv" to "",
                        "lastSenderId" to "",
                        "lastMessageType" to "TEXT",
                        "disappearingSeconds" to defaultDisappearingSeconds,
                        "createdAt" to FieldValue.serverTimestamp(),
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            }

            Result.success(conversationId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, convPath)
            Result.failure(e)
        }
    }

    suspend fun sendEncryptedMessage(
        uid: String,
        conversationId: String,
        memberUids: List<String>,
        peerPublicKeyB64: String,
        plaintext: String,
        replyPreview: String?,
        replyToId: String?,
        imageBase64: String?,
        disappearingSeconds: Long
    ): Result<Unit> {
        val msgPath = "conversations/$conversationId/messages"
        return try {
            val currentUid = requireUserId()
            check(currentUid == uid)
            val keyStorage = prefs.getLocalKeyStorage(uid)
                ?: throw IllegalStateException("Local E2EE keys unavailable. Restore from Cloud Vault or rotate keys.")

            val envelope = encodePlainEnvelope(plaintext, replyPreview, imageBase64)
            val encrypted = crypto.encryptMessage(
                uid = uid,
                wrappedPrivateKeyB64 = keyStorage.wrappedPrivateKeyB64,
                wrappedIvB64 = keyStorage.wrappedIvB64,
                peerPublicKeyB64 = peerPublicKeyB64,
                conversationId = conversationId,
                senderId = uid,
                plaintext = envelope
            )
            val msgType = if (!imageBase64.isNullOrBlank()) "IMAGE" else "TEXT"
            val expiresAt = if (disappearingSeconds > 0L) {
                System.currentTimeMillis() + disappearingSeconds * 1000L
            } else 0L

            val msgRef = db.collection("conversations").document(conversationId).collection("messages").document()
            val payload = mapOf(
                "conversationId" to conversationId,
                "senderId" to uid,
                "memberUids" to memberUids,
                "ciphertext" to encrypted.ciphertextB64,
                "iv" to encrypted.ivB64,
                "msgType" to msgType,
                "senderFingerprint" to keyStorage.fingerprint,
                "replyToId" to replyToId?.takeIf { it.isNotBlank() },
                "expiresAtEpochMs" to expiresAt,
                "createdAt" to FieldValue.serverTimestamp(),
                "updatedAt" to FieldValue.serverTimestamp()
            ).filterValues { it != null } as Map<String, Any>

            msgRef.set(payload).await()

            val previewSnippet = if (!imageBase64.isNullOrBlank() && plaintext.isBlank()) {
                "[Encrypted Photo]"
            } else {
                plaintext.take(160)
            }
            val previewEncrypted = crypto.encryptMessage(
                uid = uid,
                wrappedPrivateKeyB64 = keyStorage.wrappedPrivateKeyB64,
                wrappedIvB64 = keyStorage.wrappedIvB64,
                peerPublicKeyB64 = peerPublicKeyB64,
                conversationId = conversationId,
                senderId = uid,
                plaintext = encodePlainEnvelope(previewSnippet, null, null)
            )
            db.collection("conversations").document(conversationId).update(
                mapOf(
                    "lastCiphertext" to previewEncrypted.ciphertextB64.take(4000),
                    "lastIv" to previewEncrypted.ivB64,
                    "lastSenderId" to uid,
                    "lastMessageType" to msgType,
                    "updatedAt" to FieldValue.serverTimestamp()
                )
            ).await()

            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.CREATE, msgPath)
            Result.failure(e)
        }
    }

    suspend fun deleteMessage(uid: String, conversationId: String, messageId: String): Result<Unit> {
        val path = "conversations/$conversationId/messages/$messageId"
        return try {
            val currentUid = requireUserId()
            check(currentUid == uid)
            db.collection("conversations").document(conversationId)
                .collection("messages").document(messageId)
                .delete().await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, path)
            Result.failure(e)
        }
    }

    suspend fun updateConversationDisappearingTimer(
        uid: String,
        conversationId: String,
        seconds: Long
    ): Result<Unit> {
        val path = "conversations/$conversationId"
        return try {
            val currentUid = requireUserId()
            check(currentUid == uid)
            db.collection("conversations").document(conversationId).update(
                mapOf(
                    "disappearingSeconds" to seconds,
                    "updatedAt" to FieldValue.serverTimestamp()
                )
            ).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, path)
            Result.failure(e)
        }
    }

    suspend fun updateContactTrust(
        uid: String,
        peerUid: String,
        peerDisplayName: String,
        peerPublicKeyB64: String,
        peerFingerprint: String,
        trustStatus: TrustStatus
    ): Result<Unit> {
        val path = "users/$uid/contacts/$peerUid"
        return try {
            val currentUid = requireUserId()
            check(currentUid == uid)
            val ref = db.collection("users").document(uid).collection("contacts").document(peerUid)
            val snap = ref.get().await()
            if (!snap.exists()) {
                ref.set(
                    mapOf(
                        "userId" to uid,
                        "peerUid" to peerUid,
                        "peerDisplayName" to peerDisplayName.take(64).ifBlank { "Unknown" },
                        "peerLookupCode" to crypto.generateLookupCode(peerUid),
                        "peerPublicKeyB64" to peerPublicKeyB64,
                        "peerKeyFingerprint" to peerFingerprint,
                        "trustStatus" to trustStatus.name,
                        "disappearingSeconds" to 0L,
                        "createdAt" to FieldValue.serverTimestamp(),
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            } else {
                ref.update(
                    mapOf(
                        "trustStatus" to trustStatus.name,
                        "peerPublicKeyB64" to peerPublicKeyB64,
                        "peerKeyFingerprint" to peerFingerprint,
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            }
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, path)
            Result.failure(e)
        }
    }

    suspend fun updatePrivacySettings(
        uid: String,
        readReceiptsEnabled: Boolean? = null,
        onlineStatusVisible: Boolean? = null,
        screenShieldEnabled: Boolean? = null,
        totpEnabled: Boolean? = null,
        phoneNumber: String? = null,
        phoneVerified: Boolean? = null
    ): Result<Unit> {
        val path = "users/$uid"
        return try {
            val currentUid = requireUserId()
            check(currentUid == uid)
            val updates = mutableMapOf<String, Any>("updatedAt" to FieldValue.serverTimestamp())
            readReceiptsEnabled?.let { updates["readReceiptsEnabled"] = it }
            onlineStatusVisible?.let { updates["onlineStatusVisible"] = it }
            screenShieldEnabled?.let { updates["screenShieldEnabled"] = it }
            totpEnabled?.let { updates["totpEnabled"] = it }
            phoneNumber?.let { updates["phoneNumber"] = it.take(32) }
            phoneVerified?.let { updates["phoneVerified"] = it }

            db.collection("users").document(uid).update(updates).await()
            if (onlineStatusVisible != null) {
                db.collection("directory").document(uid).update(
                    mapOf(
                        "lastActiveHint" to if (onlineStatusVisible) "RECENT" else "HIDDEN",
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            }
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, path)
            Result.failure(e)
        }
    }

    suspend fun backupVaultToCloud(
        uid: String,
        passphrase: String,
        firewallRules: FirewallRules
    ): Result<Unit> {
        val path = "users/$uid/vault/primary"
        return try {
            val currentUid = requireUserId()
            check(currentUid == uid)
            val local = prefs.getLocalKeyStorage(uid)
                ?: throw IllegalStateException("No local E2EE key bundle found to back up.")

            val bundle = E2eeKeyBundle(
                publicKeyB64 = local.publicKeyB64,
                wrappedPrivateKeyB64 = local.wrappedPrivateKeyB64,
                wrappedPrivateKeyIvB64 = local.wrappedIvB64,
                fingerprint = local.fingerprint
            )
            val blob: CloudVaultEncryptedBlob = crypto.encryptBackupWithPassphrase(
                uid = uid,
                bundle = bundle,
                passphrase = passphrase,
                firewallRulesJson = prefs.encodeFirewallRules(firewallRules)
            )
            val vaultRef = db.collection("users").document(uid).collection("vault").document("primary")
            val existing = vaultRef.get().await()
            if (!existing.exists()) {
                vaultRef.set(
                    mapOf(
                        "userId" to uid,
                        "encryptedPrivateKeyB64" to blob.encryptedPrivateKeyB64,
                        "saltB64" to blob.saltB64,
                        "ivB64" to blob.ivB64,
                        "iterations" to blob.iterations,
                        "keyFingerprint" to blob.keyFingerprint,
                        "firewallRulesCipherB64" to blob.firewallRulesCipherB64,
                        "createdAt" to FieldValue.serverTimestamp(),
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            } else {
                vaultRef.update(
                    mapOf(
                        "encryptedPrivateKeyB64" to blob.encryptedPrivateKeyB64,
                        "saltB64" to blob.saltB64,
                        "ivB64" to blob.ivB64,
                        "iterations" to blob.iterations,
                        "keyFingerprint" to blob.keyFingerprint,
                        "firewallRulesCipherB64" to blob.firewallRulesCipherB64,
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            }
            prefs.setLastBackupEpoch(uid, System.currentTimeMillis())
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, path)
            Result.failure(e)
        }
    }

    suspend fun restoreVaultFromCloud(uid: String, passphrase: String): Result<String> {
        val path = "users/$uid/vault/primary"
        return try {
            val currentUid = requireUserId()
            check(currentUid == uid)
            val vaultSnap = db.collection("users").document(uid).collection("vault").document("primary").get().await()
            if (!vaultSnap.exists()) {
                return Result.failure(IllegalStateException("No encrypted cloud backup found for this account."))
            }
            val dirSnap = db.collection("directory").document(uid).get().await()
            val pubB64 = dirSnap.getString("publicKeyB64")
                ?: return Result.failure(IllegalStateException("Public key directory entry missing."))

            val backup = vaultSnap.toObject(VaultBackup::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                ?: return Result.failure(IllegalStateException("Corrupted cloud vault document."))

            val (rawPriv, restoredRulesJson) = crypto.decryptBackupWithPassphrase(
                uid = uid,
                passphrase = passphrase,
                encryptedPrivateKeyB64 = backup.encryptedPrivateKeyB64,
                saltB64 = backup.saltB64,
                ivB64 = backup.ivB64,
                iterations = backup.iterations.toInt(),
                firewallRulesCipherB64 = backup.firewallRulesCipherB64
            )
            val wrappedBundle = crypto.wrapExistingPrivateKey(uid, rawPriv, pubB64)
            rawPriv.fill(0)

            prefs.saveLocalKeyStorage(
                uid,
                LocalKeyStorage(
                    publicKeyB64 = wrappedBundle.publicKeyB64,
                    wrappedPrivateKeyB64 = wrappedBundle.wrappedPrivateKeyB64,
                    wrappedIvB64 = wrappedBundle.wrappedPrivateKeyIvB64,
                    fingerprint = wrappedBundle.fingerprint
                )
            )
            if (!restoredRulesJson.isNullOrBlank()) {
                prefs.saveFirewallRules(uid, prefs.decodeFirewallRules(restoredRulesJson))
            }
            Result.success(wrappedBundle.fingerprint)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.GET, path)
            Result.failure(e)
        }
    }

    suspend fun rotateIdentityKeys(uid: String, displayName: String, email: String): Result<LocalKeyStorage> {
        val path = "directory/$uid"
        return try {
            val currentUid = requireUserId()
            check(currentUid == uid)
            val bundle = crypto.generateIdentityKeyBundle(uid)
            val storage = LocalKeyStorage(
                publicKeyB64 = bundle.publicKeyB64,
                wrappedPrivateKeyB64 = bundle.wrappedPrivateKeyB64,
                wrappedIvB64 = bundle.wrappedPrivateKeyIvB64,
                fingerprint = bundle.fingerprint
            )
            prefs.saveLocalKeyStorage(uid, storage)

            db.collection("directory").document(uid).update(
                mapOf(
                    "publicKeyB64" to storage.publicKeyB64,
                    "keyFingerprint" to storage.fingerprint,
                    "updatedAt" to FieldValue.serverTimestamp()
                )
            ).await()

            val safeName = displayName.ifBlank { "Aegis User" }.take(64)
            val lookupCode = crypto.generateLookupCode(uid)
            val emailHash = crypto.sha256Hex(email.trim().lowercase().ifBlank { uid })
            upsertLookupIndex(lookupCode, uid, safeName, storage.publicKeyB64, storage.fingerprint)
            upsertLookupIndex(emailHash, uid, safeName, storage.publicKeyB64, storage.fingerprint)

            Result.success(storage)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, path)
            Result.failure(e)
        }
    }

    fun encodePlainEnvelope(text: String, replyPreview: String?, imageBase64: String?): String {
        val obj = JSONObject()
        obj.put("t", text)
        if (!replyPreview.isNullOrBlank()) obj.put("r", replyPreview)
        if (!imageBase64.isNullOrBlank()) obj.put("img", imageBase64)
        return obj.toString()
    }

    fun decodePlainEnvelope(raw: String): Triple<String, String?, String?> {
        return try {
            val obj = JSONObject(raw)
            val t = obj.optString("t", "")
            val r = obj.optString("r", "").takeIf { it.isNotBlank() }
            val img = obj.optString("img", "").takeIf { it.isNotBlank() }
            Triple(t, r, img)
        } catch (_: Exception) {
            Triple(raw, null, null)
        }
    }

    private fun handleFlowError(error: Throwable, op: OperationType, path: String, uid: String) {
        val firestoreError = generateSequence(error) { it.cause }
            .filterIsInstance<FirebaseFirestoreException>()
            .firstOrNull()
        if (firestoreError == null && error is CancellationException) throw error
        val exceptionToLog = firestoreError ?: (error as? Exception)
        if (exceptionToLog != null && auth.currentUser?.uid == uid) {
            handleFirestoreError(exceptionToLog, op, path)
        }
    }
}
