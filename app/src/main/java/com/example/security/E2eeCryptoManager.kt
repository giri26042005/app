package com.example.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class E2eeKeyBundle(
    val publicKeyB64: String,
    val wrappedPrivateKeyB64: String,
    val wrappedPrivateKeyIvB64: String,
    val fingerprint: String
)

data class EncryptedPayload(
    val ciphertextB64: String,
    val ivB64: String
)

data class CloudVaultEncryptedBlob(
    val encryptedPrivateKeyB64: String,
    val saltB64: String,
    val ivB64: String,
    val iterations: Int,
    val keyFingerprint: String,
    val firewallRulesCipherB64: String
)

class E2eeCryptoManager {

    private val secureRandom = SecureRandom()

    fun generateIdentityKeyBundle(uid: String): E2eeKeyBundle {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
        val keyPair = kpg.generateKeyPair()

        val pubBytes = keyPair.public.encoded
        val privBytes = keyPair.private.encoded

        val masterKey = getOrCreateMasterKey(uid)
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, masterKey)
        val wrappedPriv = cipher.doFinal(privBytes)

        val pubB64 = Base64.encodeToString(pubBytes, Base64.NO_WRAP)
        return E2eeKeyBundle(
            publicKeyB64 = pubB64,
            wrappedPrivateKeyB64 = Base64.encodeToString(wrappedPriv, Base64.NO_WRAP),
            wrappedPrivateKeyIvB64 = Base64.encodeToString(cipher.iv, Base64.NO_WRAP),
            fingerprint = computeKeyFingerprint(pubBytes)
        )
    }

    fun wrapExistingPrivateKey(uid: String, rawPrivateKeyBytes: ByteArray, publicKeyB64: String): E2eeKeyBundle {
        val masterKey = getOrCreateMasterKey(uid)
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, masterKey)
        val wrappedPriv = cipher.doFinal(rawPrivateKeyBytes)
        val pubBytes = Base64.decode(publicKeyB64, Base64.NO_WRAP)
        return E2eeKeyBundle(
            publicKeyB64 = publicKeyB64,
            wrappedPrivateKeyB64 = Base64.encodeToString(wrappedPriv, Base64.NO_WRAP),
            wrappedPrivateKeyIvB64 = Base64.encodeToString(cipher.iv, Base64.NO_WRAP),
            fingerprint = computeKeyFingerprint(pubBytes)
        )
    }

    fun unwrapPrivateKeyBytes(
        uid: String,
        wrappedPrivateKeyB64: String,
        wrappedIvB64: String
    ): ByteArray {
        val masterKey = getOrCreateMasterKey(uid)
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        val iv = Base64.decode(wrappedIvB64, Base64.NO_WRAP)
        cipher.init(Cipher.DECRYPT_MODE, masterKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        val wrapped = Base64.decode(wrappedPrivateKeyB64, Base64.NO_WRAP)
        return cipher.doFinal(wrapped)
    }

    fun encryptMessage(
        uid: String,
        wrappedPrivateKeyB64: String,
        wrappedIvB64: String,
        peerPublicKeyB64: String,
        conversationId: String,
        senderId: String,
        plaintext: String
    ): EncryptedPayload {
        val conversationKey = deriveConversationAesKey(
            uid = uid,
            wrappedPrivateKeyB64 = wrappedPrivateKeyB64,
            wrappedIvB64 = wrappedIvB64,
            peerPublicKeyB64 = peerPublicKeyB64,
            conversationId = conversationId
        )
        val iv = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, conversationKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD("$conversationId|$senderId".toByteArray(Charsets.UTF_8))
        val encrypted = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return EncryptedPayload(
            ciphertextB64 = Base64.encodeToString(encrypted, Base64.NO_WRAP),
            ivB64 = Base64.encodeToString(iv, Base64.NO_WRAP)
        )
    }

    fun decryptMessage(
        uid: String,
        wrappedPrivateKeyB64: String,
        wrappedIvB64: String,
        peerPublicKeyB64: String,
        conversationId: String,
        senderId: String,
        ciphertextB64: String,
        ivB64: String
    ): String {
        val conversationKey = deriveConversationAesKey(
            uid = uid,
            wrappedPrivateKeyB64 = wrappedPrivateKeyB64,
            wrappedIvB64 = wrappedIvB64,
            peerPublicKeyB64 = peerPublicKeyB64,
            conversationId = conversationId
        )
        val iv = Base64.decode(ivB64, Base64.NO_WRAP)
        val cipherBytes = Base64.decode(ciphertextB64, Base64.NO_WRAP)
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, conversationKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD("$conversationId|$senderId".toByteArray(Charsets.UTF_8))
        return String(cipher.doFinal(cipherBytes), Charsets.UTF_8)
    }

    fun encryptBackupWithPassphrase(
        uid: String,
        bundle: E2eeKeyBundle,
        passphrase: String,
        firewallRulesJson: String
    ): CloudVaultEncryptedBlob {
        require(passphrase.length >= 8) { "Recovery passphrase must be at least 8 characters." }
        val rawPriv = unwrapPrivateKeyBytes(uid, bundle.wrappedPrivateKeyB64, bundle.wrappedPrivateKeyIvB64)
        val salt = ByteArray(16).also { secureRandom.nextBytes(it) }
        val iterations = PBKDF2_ITERATIONS
        val backupKey = derivePassphraseKey(passphrase, salt, iterations)

        val iv = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, backupKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD("aegis-vault-$uid".toByteArray(Charsets.UTF_8))
        val privCipher = cipher.doFinal(rawPriv)
        rawPriv.fill(0)

        // Encrypt firewall rules using a separate IV derived with same key
        val rulesIv = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
        val rulesCipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        rulesCipher.init(Cipher.ENCRYPT_MODE, backupKey, GCMParameterSpec(GCM_TAG_BITS, rulesIv))
        rulesCipher.updateAAD("aegis-firewall-$uid".toByteArray(Charsets.UTF_8))
        val rulesEnc = rulesCipher.doFinal(firewallRulesJson.toByteArray(Charsets.UTF_8))
        val rulesCombined = Base64.encodeToString(rulesIv + rulesEnc, Base64.NO_WRAP)

        return CloudVaultEncryptedBlob(
            encryptedPrivateKeyB64 = Base64.encodeToString(privCipher, Base64.NO_WRAP),
            saltB64 = Base64.encodeToString(salt, Base64.NO_WRAP),
            ivB64 = Base64.encodeToString(iv, Base64.NO_WRAP),
            iterations = iterations,
            keyFingerprint = bundle.fingerprint,
            firewallRulesCipherB64 = rulesCombined
        )
    }

    fun decryptBackupWithPassphrase(
        uid: String,
        passphrase: String,
        encryptedPrivateKeyB64: String,
        saltB64: String,
        ivB64: String,
        iterations: Int,
        firewallRulesCipherB64: String?
    ): Pair<ByteArray, String?> {
        val salt = Base64.decode(saltB64, Base64.NO_WRAP)
        val iv = Base64.decode(ivB64, Base64.NO_WRAP)
        val privCipher = Base64.decode(encryptedPrivateKeyB64, Base64.NO_WRAP)
        val backupKey = derivePassphraseKey(passphrase, salt, iterations)

        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, backupKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD("aegis-vault-$uid".toByteArray(Charsets.UTF_8))
        val rawPriv = cipher.doFinal(privCipher)

        val restoredRules = if (!firewallRulesCipherB64.isNullOrBlank()) {
            try {
                val combined = Base64.decode(firewallRulesCipherB64, Base64.NO_WRAP)
                val rulesIv = combined.copyOfRange(0, GCM_IV_BYTES)
                val rulesBody = combined.copyOfRange(GCM_IV_BYTES, combined.size)
                val rulesCipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                rulesCipher.init(Cipher.DECRYPT_MODE, backupKey, GCMParameterSpec(GCM_TAG_BITS, rulesIv))
                rulesCipher.updateAAD("aegis-firewall-$uid".toByteArray(Charsets.UTF_8))
                String(rulesCipher.doFinal(rulesBody), Charsets.UTF_8)
            } catch (_: Exception) {
                null
            }
        } else null

        return rawPriv to restoredRules
    }

    fun computeSafetyNumber(pubKeyA: String, pubKeyB: String): String {
        val sorted = listOf(pubKeyA, pubKeyB).sorted()
        val digest = MessageDigest.getInstance("SHA-256").apply {
            update(sorted[0].toByteArray(Charsets.UTF_8))
            update("|".toByteArray(Charsets.UTF_8))
            update(sorted[1].toByteArray(Charsets.UTF_8))
        }.digest()
        // Format into 12 groups of 5 digits (60-digit safety number like Signal/WhatsApp)
        val groups = (0 until 12).map { i ->
            val b0 = digest[(i * 2) % digest.size].toInt() and 0xFF
            val b1 = digest[(i * 2 + 1) % digest.size].toInt() and 0xFF
            val b2 = digest[(i + 7) % digest.size].toInt() and 0xFF
            val num = ((b0 shl 16) or (b1 shl 8) or b2) % 100000
            num.toString().padStart(5, '0')
        }
        return groups.chunked(4).joinToString("\n") { it.joinToString("  ") }
    }

    fun computeKeyFingerprint(publicKeyBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(publicKeyBytes)
        return digest.take(16).joinToString(":") { "%02X".format(it) }
    }

    fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun generateLookupCode(uid: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest("aegis-code-$uid".toByteArray(Charsets.UTF_8))
        val alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
        val suffix = (0 until 6).map { idx ->
            alphabet[(digest[idx].toInt() and 0xFF) % alphabet.length]
        }.joinToString("")
        return "AEGIS-$suffix"
    }

    // --- RFC 6238 TOTP (6-digit 30-second HMAC-SHA1 OTP) ---

    fun generateTotpSecretBase32(): String {
        val bytes = ByteArray(20).also { secureRandom.nextBytes(it) }
        return base32Encode(bytes)
    }

    fun generateTotpCode(secretBase32: String, timeMillis: Long = System.currentTimeMillis()): String {
        val keyBytes = base32Decode(secretBase32)
        val counter = timeMillis / 1000L / 30L
        return hotp(keyBytes, counter)
    }

    fun verifyTotpCode(secretBase32: String, code: String, timeMillis: Long = System.currentTimeMillis()): Boolean {
        val cleanCode = code.trim()
        if (cleanCode.length != 6 || !cleanCode.all { it.isDigit() }) return false
        val keyBytes = base32Decode(secretBase32)
        val counter = timeMillis / 1000L / 30L
        for (offset in -1L..1L) {
            if (hotp(keyBytes, counter + offset) == cleanCode) return true
        }
        return false
    }

    fun totpRemainingSeconds(timeMillis: Long = System.currentTimeMillis()): Int {
        val elapsed = ((timeMillis / 1000L) % 30L).toInt()
        return 30 - elapsed
    }

    private fun hotp(keyBytes: ByteArray, counter: Long): String {
        val data = ByteBuffer.allocate(8).putLong(counter).array()
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(keyBytes, "HmacSHA1"))
        val hash = mac.doFinal(data)
        val offset = hash[hash.size - 1].toInt() and 0x0F
        val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
            ((hash[offset + 1].toInt() and 0xFF) shl 16) or
            ((hash[offset + 2].toInt() and 0xFF) shl 8) or
            (hash[offset + 3].toInt() and 0xFF)
        val otp = binary % 1_000_000
        return otp.toString().padStart(6, '0')
    }

    private fun deriveConversationAesKey(
        uid: String,
        wrappedPrivateKeyB64: String,
        wrappedIvB64: String,
        peerPublicKeyB64: String,
        conversationId: String
    ): SecretKey {
        val rawPriv = unwrapPrivateKeyBytes(uid, wrappedPrivateKeyB64, wrappedIvB64)
        val kf = KeyFactory.getInstance("EC")
        val privateKey: PrivateKey = kf.generatePrivate(PKCS8EncodedKeySpec(rawPriv))
        rawPriv.fill(0)

        val pubBytes = Base64.decode(peerPublicKeyB64, Base64.NO_WRAP)
        val publicKey: PublicKey = kf.generatePublic(X509EncodedKeySpec(pubBytes))

        val keyAgreement = KeyAgreement.getInstance("ECDH")
        keyAgreement.init(privateKey)
        keyAgreement.doPhase(publicKey, true)
        val sharedSecret = keyAgreement.generateSecret()

        // HKDF-SHA256 (Extract + Expand)
        val salt = "aegis-e2ee-v1".toByteArray(Charsets.UTF_8)
        val prkMac = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(salt, "HmacSHA256"))
        }
        val prk = prkMac.doFinal(sharedSecret)
        sharedSecret.fill(0)

        val info = "conv:$conversationId".toByteArray(Charsets.UTF_8)
        val expandMac = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(prk, "HmacSHA256"))
        }
        expandMac.update(info)
        expandMac.update(0x01.toByte())
        val okm = expandMac.doFinal().copyOf(32)
        return SecretKeySpec(okm, "AES")
    }

    private fun derivePassphraseKey(passphrase: String, salt: ByteArray, iterations: Int): SecretKey {
        val spec = PBEKeySpec(passphrase.toCharArray(), salt, iterations, 256)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val keyBytes = factory.generateSecret(spec).encoded
        return SecretKeySpec(keyBytes, "AES")
    }

    private fun getOrCreateMasterKey(uid: String): SecretKey {
        val alias = "aegis_master_key_${uid.take(24)}"
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getKey(alias, null) as? SecretKey
        if (existing != null) return existing

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun base32Encode(bytes: ByteArray): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val out = StringBuilder()
        var buffer = 0
        var bitsLeft = 0
        for (b in bytes) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                out.append(alphabet[(buffer shr (bitsLeft - 5)) and 0x1F])
                bitsLeft -= 5
            }
        }
        if (bitsLeft > 0) {
            out.append(alphabet[(buffer shl (5 - bitsLeft)) and 0x1F])
        }
        return out.toString()
    }

    private fun base32Decode(encoded: String): ByteArray {
        val clean = encoded.uppercase().filter { it in 'A'..'Z' || it in '2'..'7' }
        val out = ArrayList<Byte>()
        var buffer = 0
        var bitsLeft = 0
        for (c in clean) {
            val val5 = when (c) {
                in 'A'..'Z' -> c - 'A'
                in '2'..'7' -> c - '2' + 26
                else -> continue
            }
            buffer = (buffer shl 5) or val5
            bitsLeft += 5
            if (bitsLeft >= 8) {
                out.add(((buffer shr (bitsLeft - 8)) and 0xFF).toByte())
                bitsLeft -= 8
            }
        }
        return out.toByteArray()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val GCM_IV_BYTES = 12
        private const val PBKDF2_ITERATIONS = 100_000
    }
}
