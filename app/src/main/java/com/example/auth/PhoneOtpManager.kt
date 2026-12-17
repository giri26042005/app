package com.example.auth

import android.app.Activity
import com.google.firebase.Firebase
import com.google.firebase.FirebaseException
import com.google.firebase.auth.FirebaseAuthException
import com.google.firebase.auth.PhoneAuthCredential
import com.google.firebase.auth.PhoneAuthOptions
import com.google.firebase.auth.PhoneAuthProvider
import com.google.firebase.auth.auth
import kotlinx.coroutines.tasks.await
import java.util.concurrent.TimeUnit

sealed interface PhoneOtpStartResult {
    data class CodeSent(
        val verificationId: String,
        val resendToken: PhoneAuthProvider.ForceResendingToken?
    ) : PhoneOtpStartResult

    data class AutoVerified(val phoneNumber: String) : PhoneOtpStartResult
    data class Failed(val message: String, val requiresConsoleSetup: Boolean = false) : PhoneOtpStartResult
}

class PhoneOtpManager {

    fun sendMobileOtp(
        activity: Activity,
        phoneNumberE164: String,
        resendToken: PhoneAuthProvider.ForceResendingToken? = null,
        onResult: (PhoneOtpStartResult) -> Unit
    ) {
        val cleanPhone = phoneNumberE164.trim()
        if (!cleanPhone.startsWith("+") || cleanPhone.length < 8) {
            onResult(PhoneOtpStartResult.Failed("Enter a valid international number (e.g. +14155552671)"))
            return
        }

        val callbacks = object : PhoneAuthProvider.OnVerificationStateChangedCallbacks() {
            override fun onVerificationCompleted(credential: PhoneAuthCredential) {
                onResult(PhoneOtpStartResult.AutoVerified(cleanPhone))
            }

            override fun onVerificationFailed(e: FirebaseException) {
                val code = (e as? FirebaseAuthException)?.errorCode.orEmpty()
                val raw = e.localizedMessage ?: "SMS verification failed"
                val consoleHint = code == "ERROR_OPERATION_NOT_ALLOWED" ||
                    raw.contains("OPERATION_NOT_ALLOWED", ignoreCase = true) ||
                    raw.contains("BILLING_NOT_ENABLED", ignoreCase = true) ||
                    raw.contains("missing-client-identifier", ignoreCase = true)
                val friendly = if (consoleHint) {
                    "Live SMS OTP requires enabling Phone Sign-In in your Firebase Console (Authentication -> Sign-in method -> Phone). You can also enable 6-digit Authenticator OTP below immediately."
                } else {
                    raw
                }
                onResult(PhoneOtpStartResult.Failed(friendly, requiresConsoleSetup = consoleHint))
            }

            override fun onCodeSent(
                verificationId: String,
                token: PhoneAuthProvider.ForceResendingToken
            ) {
                onResult(PhoneOtpStartResult.CodeSent(verificationId, token))
            }
        }

        val builder = PhoneAuthOptions.newBuilder(Firebase.auth)
            .setPhoneNumber(cleanPhone)
            .setTimeout(60L, TimeUnit.SECONDS)
            .setActivity(activity)
            .setCallbacks(callbacks)
        if (resendToken != null) {
            builder.setForceResendingToken(resendToken)
        }
        PhoneAuthProvider.verifyPhoneNumber(builder.build())
    }

    suspend fun verifyAndLinkMobileOtp(
        verificationId: String,
        smsCode: String
    ): Result<String> {
        return try {
            val user = Firebase.auth.currentUser
                ?: return Result.failure(IllegalStateException("Sign in with Google first."))
            val cleanCode = smsCode.trim()
            require(cleanCode.length == 6 && cleanCode.all { it.isDigit() }) {
                "Enter the 6-digit SMS OTP code."
            }
            val credential = PhoneAuthProvider.getCredential(verificationId, cleanCode)
            user.linkWithCredential(credential).await()
            Result.success(user.phoneNumber ?: "Verified")
        } catch (e: Exception) {
            val msg = e.localizedMessage ?: "OTP verification failed"
            if (msg.contains("already linked", ignoreCase = true) ||
                msg.contains("credential-already-in-use", ignoreCase = true)
            ) {
                Result.success(Firebase.auth.currentUser?.phoneNumber ?: "Verified")
            } else {
                Result.failure(e)
            }
        }
    }
}
