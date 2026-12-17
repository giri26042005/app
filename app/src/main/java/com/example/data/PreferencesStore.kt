package com.example.data

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import org.json.JSONArray
import org.json.JSONObject

private val Context.aegisDataStore by preferencesDataStore(name = "aegis_vault_prefs")

data class LocalKeyStorage(
    val publicKeyB64: String,
    val wrappedPrivateKeyB64: String,
    val wrappedIvB64: String,
    val fingerprint: String
)

class PreferencesStore(private val context: Context) {

    private fun pubKeyKey(uid: String) = stringPreferencesKey("e2ee_pub_$uid")
    private fun wrappedPrivKey(uid: String) = stringPreferencesKey("e2ee_wpriv_$uid")
    private fun wrappedIvKey(uid: String) = stringPreferencesKey("e2ee_wiv_$uid")
    private fun fingerprintKey(uid: String) = stringPreferencesKey("e2ee_fp_$uid")

    private fun firewallJsonKey(uid: String) = stringPreferencesKey("fw_rules_$uid")
    private fun pinHashKey(uid: String) = stringPreferencesKey("pin_hash_$uid")
    private fun pinEnabledKey(uid: String) = booleanPreferencesKey("pin_enabled_$uid")
    private fun totpSecretKey(uid: String) = stringPreferencesKey("totp_secret_$uid")
    private fun totpEnabledKey(uid: String) = booleanPreferencesKey("totp_enabled_$uid")
    private fun screenShieldKey(uid: String) = booleanPreferencesKey("screen_shield_$uid")
    private fun lastBackupEpochKey(uid: String) = longPreferencesKey("last_backup_$uid")

    suspend fun getLocalKeyStorage(uid: String): LocalKeyStorage? {
        val prefs = context.aegisDataStore.data.first()
        val pub = prefs[pubKeyKey(uid)] ?: return null
        val wPriv = prefs[wrappedPrivKey(uid)] ?: return null
        val wIv = prefs[wrappedIvKey(uid)] ?: return null
        val fp = prefs[fingerprintKey(uid)] ?: return null
        return LocalKeyStorage(pub, wPriv, wIv, fp)
    }

    suspend fun saveLocalKeyStorage(uid: String, storage: LocalKeyStorage) {
        context.aegisDataStore.edit { prefs ->
            prefs[pubKeyKey(uid)] = storage.publicKeyB64
            prefs[wrappedPrivKey(uid)] = storage.wrappedPrivateKeyB64
            prefs[wrappedIvKey(uid)] = storage.wrappedIvB64
            prefs[fingerprintKey(uid)] = storage.fingerprint
        }
    }

    fun observeFirewallRules(uid: String): Flow<FirewallRules> =
        context.aegisDataStore.data.map { prefs ->
            decodeFirewallRules(prefs[firewallJsonKey(uid)])
        }

    suspend fun saveFirewallRules(uid: String, rules: FirewallRules) {
        val json = encodeFirewallRules(rules)
        context.aegisDataStore.edit { prefs ->
            prefs[firewallJsonKey(uid)] = json
        }
    }

    fun observeScreenShield(uid: String): Flow<Boolean> =
        context.aegisDataStore.data.map { prefs -> prefs[screenShieldKey(uid)] ?: false }

    suspend fun setScreenShield(uid: String, enabled: Boolean) {
        context.aegisDataStore.edit { prefs -> prefs[screenShieldKey(uid)] = enabled }
    }

    fun observePinEnabled(uid: String): Flow<Boolean> =
        context.aegisDataStore.data.map { prefs -> prefs[pinEnabledKey(uid)] ?: false }

    suspend fun getPinHash(uid: String): String? =
        context.aegisDataStore.data.first()[pinHashKey(uid)]

    suspend fun setPin(uid: String, pinHash: String?, enabled: Boolean) {
        context.aegisDataStore.edit { prefs ->
            if (pinHash != null) prefs[pinHashKey(uid)] = pinHash
            else prefs.remove(pinHashKey(uid))
            prefs[pinEnabledKey(uid)] = enabled
        }
    }

    fun observeTotpEnabled(uid: String): Flow<Boolean> =
        context.aegisDataStore.data.map { prefs -> prefs[totpEnabledKey(uid)] ?: false }

    suspend fun getTotpSecret(uid: String): String? =
        context.aegisDataStore.data.first()[totpSecretKey(uid)]

    suspend fun saveTotpConfig(uid: String, secretBase32: String?, enabled: Boolean) {
        context.aegisDataStore.edit { prefs ->
            if (secretBase32 != null) prefs[totpSecretKey(uid)] = secretBase32
            else prefs.remove(totpSecretKey(uid))
            prefs[totpEnabledKey(uid)] = enabled
        }
    }

    fun observeLastBackupEpoch(uid: String): Flow<Long> =
        context.aegisDataStore.data.map { prefs -> prefs[lastBackupEpochKey(uid)] ?: 0L }

    suspend fun setLastBackupEpoch(uid: String, epochMs: Long) {
        context.aegisDataStore.edit { prefs -> prefs[lastBackupEpochKey(uid)] = epochMs }
    }

    suspend fun wipeLocalSecurityData(uid: String) {
        context.aegisDataStore.edit { prefs ->
            prefs.remove(pubKeyKey(uid))
            prefs.remove(wrappedPrivKey(uid))
            prefs.remove(wrappedIvKey(uid))
            prefs.remove(fingerprintKey(uid))
            prefs.remove(pinHashKey(uid))
            prefs.remove(pinEnabledKey(uid))
            prefs.remove(totpSecretKey(uid))
            prefs.remove(totpEnabledKey(uid))
            prefs.remove(firewallJsonKey(uid))
            prefs.remove(lastBackupEpochKey(uid))
        }
    }

    fun encodeFirewallRules(rules: FirewallRules): String {
        val obj = JSONObject()
        obj.put("blockUnknownSenders", rules.blockUnknownSenders)
        obj.put("linkScannerEnabled", rules.linkScannerEnabled)
        obj.put("blockUrlShorteners", rules.blockUrlShorteners)
        obj.put("stripMediaMetadata", rules.stripMediaMetadata)
        obj.put("autoDownloadFromUntrusted", rules.autoDownloadFromUntrusted)
        obj.put("defaultDisappearingSeconds", rules.defaultDisappearingSeconds)
        obj.put("blockedDomains", JSONArray(rules.blockedDomains))
        obj.put("blockedKeywords", JSONArray(rules.blockedKeywords))
        return obj.toString()
    }

    fun decodeFirewallRules(raw: String?): FirewallRules {
        if (raw.isNullOrBlank()) return FirewallRules()
        return try {
            val obj = JSONObject(raw)
            val domainsArr = obj.optJSONArray("blockedDomains")
            val domains = if (domainsArr != null) {
                (0 until domainsArr.length()).mapNotNull { domainsArr.optString(it).takeIf { s -> s.isNotBlank() } }
            } else FirewallRules().blockedDomains

            val keywordsArr = obj.optJSONArray("blockedKeywords")
            val keywords = if (keywordsArr != null) {
                (0 until keywordsArr.length()).mapNotNull { keywordsArr.optString(it).takeIf { s -> s.isNotBlank() } }
            } else FirewallRules().blockedKeywords

            FirewallRules(
                blockUnknownSenders = obj.optBoolean("blockUnknownSenders", true),
                linkScannerEnabled = obj.optBoolean("linkScannerEnabled", true),
                blockUrlShorteners = obj.optBoolean("blockUrlShorteners", true),
                stripMediaMetadata = obj.optBoolean("stripMediaMetadata", true),
                autoDownloadFromUntrusted = obj.optBoolean("autoDownloadFromUntrusted", false),
                defaultDisappearingSeconds = obj.optLong("defaultDisappearingSeconds", 0L),
                blockedDomains = domains,
                blockedKeywords = keywords
            )
        } catch (_: Exception) {
            FirewallRules()
        }
    }
}
