package com.example

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChatBubble
import androidx.compose.material.icons.filled.CloudDone
import androidx.compose.material.icons.filled.PhonelinkLock
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.outlined.ChatBubbleOutline
import androidx.compose.material.icons.outlined.CloudQueue
import androidx.compose.material.icons.outlined.PhonelinkLock
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.credentials.CredentialManager
import androidx.lifecycle.ViewModelProvider.AndroidViewModelFactory.Companion.APPLICATION_KEY
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.auth.PhoneOtpManager
import com.example.auth.signOut
import com.example.data.MessagingRepository
import com.example.data.PreferencesStore
import com.example.data.UiState
import com.example.security.E2eeCryptoManager
import com.example.security.PrivacyFirewallEngine
import com.example.ui.AuthScreen
import com.example.ui.ChatDetailScreen
import com.example.ui.ChatsTabScreen
import com.example.ui.CloudVaultTabScreen
import com.example.ui.FirewallTabScreen
import com.example.ui.MainViewModel
import com.example.ui.PrivacyAndOtpTabScreen
import com.example.ui.SecurityGateScreen
import com.example.ui.theme.AegisChatTheme
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.FirebaseFirestore

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            AegisChatTheme(darkTheme = true) {
                AegisAppRoot(
                    onUpdateScreenShield = { enabled ->
                        if (enabled) {
                            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        } else {
                            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        }
                    }
                )
            }
        }
    }
}

private enum class BottomNavDest(
    val route: String,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
) {
    CHATS("chats", R.string.nav_chats, Icons.Filled.ChatBubble, Icons.Outlined.ChatBubbleOutline),
    FIREWALL("firewall", R.string.nav_firewall, Icons.Filled.Shield, Icons.Outlined.Shield),
    VAULT("vault", R.string.nav_vault, Icons.Filled.CloudDone, Icons.Outlined.CloudQueue),
    PRIVACY("privacy", R.string.nav_privacy, Icons.Filled.PhonelinkLock, Icons.Outlined.PhonelinkLock)
}

private const val ROUTE_CHAT_DETAIL = "chat_detail"

@Composable
fun AegisAppRoot(
    onUpdateScreenShield: (Boolean) -> Unit
) {
    var currentUser by remember { mutableStateOf(Firebase.auth.currentUser) }

    DisposableEffect(Unit) {
        val listener = FirebaseAuth.AuthStateListener { auth ->
            currentUser = auth.currentUser
        }
        Firebase.auth.addAuthStateListener(listener)
        onDispose { Firebase.auth.removeAuthStateListener(listener) }
    }

    val user = currentUser
    if (user == null) {
        AuthScreen(
            onAuthSuccess = { currentUser = Firebase.auth.currentUser }
        )
    } else {
        val uid = user.uid
        key(uid) {
            AuthenticatedAegisShell(
                currentUserId = uid,
                userEmail = user.email.orEmpty(),
                userDisplayName = user.displayName ?: user.email?.substringBefore("@") ?: "Aegis User",
                onUpdateScreenShield = onUpdateScreenShield
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AuthenticatedAegisShell(
    currentUserId: String,
    userEmail: String,
    userDisplayName: String,
    onUpdateScreenShield: (Boolean) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val credentialManager = remember(context) { CredentialManager.create(context) }

    val viewModel: MainViewModel = viewModel(
        key = currentUserId,
        factory = viewModelFactory {
            initializer {
                val app = checkNotNull(this[APPLICATION_KEY]) {
                    "APPLICATION_KEY missing from CreationExtras"
                }
                val databaseId = app.getString(R.string.firestore_database_id)
                val db = FirebaseFirestore.getInstance(databaseId)
                val crypto = E2eeCryptoManager()
                val prefs = PreferencesStore(app.applicationContext)
                val repo = MessagingRepository(db = db, crypto = crypto, prefs = prefs)
                MainViewModel(
                    repository = repo,
                    crypto = crypto,
                    firewall = PrivacyFirewallEngine(),
                    prefs = prefs,
                    phoneOtpManager = PhoneOtpManager(),
                    currentUserId = currentUserId,
                    userEmail = userEmail,
                    userDisplayName = userDisplayName
                )
            }
        }
    )

    val isLocked by viewModel.isLocked.collectAsStateWithLifecycle()
    val lockError by viewModel.lockError.collectAsStateWithLifecycle()
    val pinEnabled by viewModel.pinEnabled.collectAsStateWithLifecycle()
    val totpState by viewModel.totpState.collectAsStateWithLifecycle()
    val screenShieldEnabled by viewModel.screenShieldEnabled.collectAsStateWithLifecycle()
    val statusBanner by viewModel.statusBanner.collectAsStateWithLifecycle()

    LaunchedEffect(screenShieldEnabled) {
        onUpdateScreenShield(screenShieldEnabled)
    }

    val snackbarHostState = remember { SnackbarHostState() }
    LaunchedEffect(statusBanner) {
        val msg = statusBanner
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearStatusBanner()
        }
    }

    if (isLocked) {
        SecurityGateScreen(
            pinRequired = pinEnabled,
            totpRequired = totpState.enabled,
            errorMessage = lockError,
            onUnlock = { pin, otp -> viewModel.unlockVault(pin, otp) },
            onSignOut = { signOut(credentialManager, scope) }
        )
        return
    }

    val navController = rememberNavController()
    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = navBackStackEntry?.destination?.route ?: BottomNavDest.CHATS.route

    val chatsState by viewModel.chatPreviewsState.collectAsStateWithLifecycle()
    val activeConvId by viewModel.activeConversationId.collectAsStateWithLifecycle()
    val activeMessagesState by viewModel.activeMessagesState.collectAsStateWithLifecycle()
    val searchQuery by viewModel.searchQuery.collectAsStateWithLifecycle()
    val securityScore by viewModel.securityScore.collectAsStateWithLifecycle()
    val firewallRules by viewModel.firewallRules.collectAsStateWithLifecycle()
    val firewallEvents by viewModel.firewallEvents.collectAsStateWithLifecycle()
    val localKeys by viewModel.localKeys.collectAsStateWithLifecycle()
    val lastBackupEpoch by viewModel.lastBackupEpochMs.collectAsStateWithLifecycle()
    val profileState by viewModel.privateProfile.collectAsStateWithLifecycle()
    val phoneOtpState by viewModel.phoneOtpState.collectAsStateWithLifecycle()
    val lookupResult by viewModel.lookupResult.collectAsStateWithLifecycle()
    val isLookingUp by viewModel.isLookingUp.collectAsStateWithLifecycle()

    val isDetailScreen = currentRoute == ROUTE_CHAT_DETAIL

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 600.dp

        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = MaterialTheme.colorScheme.background,
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            topBar = {
                if (!isDetailScreen) {
                    val activeDest = BottomNavDest.entries.firstOrNull { it.route == currentRoute } ?: BottomNavDest.CHATS
                    TopAppBar(
                        colors = TopAppBarDefaults.topAppBarColors(
                            containerColor = MaterialTheme.colorScheme.background
                        ),
                        title = {
                            Text(
                                text = when (activeDest) {
                                    BottomNavDest.CHATS -> stringResource(R.string.app_name)
                                    BottomNavDest.FIREWALL -> "Privacy Firewall"
                                    BottomNavDest.VAULT -> "Encrypted Cloud Vault"
                                    BottomNavDest.PRIVACY -> "Privacy & Mobile OTP"
                                },
                                style = MaterialTheme.typography.headlineSmall
                            )
                        }
                    )
                }
            },
            bottomBar = {
                if (!isDetailScreen && !useRail) {
                    NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                        BottomNavDest.entries.forEach { dest ->
                            val selected = currentRoute == dest.route
                            NavigationBarItem(
                                selected = selected,
                                onClick = {
                                    navController.navigate(dest.route) {
                                        popUpTo(navController.graph.findStartDestination().id) {
                                            saveState = true
                                        }
                                        launchSingleTop = true
                                        restoreState = true
                                    }
                                },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = stringResource(dest.labelRes)
                                    )
                                },
                                label = { Text(stringResource(dest.labelRes)) },
                                modifier = Modifier.testTag("nav_${dest.route}")
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (!isDetailScreen && useRail) {
                    NavigationRail(
                        containerColor = MaterialTheme.colorScheme.surface,
                        modifier = Modifier.fillMaxHeight()
                    ) {
                        BottomNavDest.entries.forEach { dest ->
                            val selected = currentRoute == dest.route
                            NavigationRailItem(
                                selected = selected,
                                onClick = {
                                    navController.navigate(dest.route) {
                                        popUpTo(navController.graph.findStartDestination().id) {
                                            saveState = true
                                        }
                                        launchSingleTop = true
                                        restoreState = true
                                    }
                                },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = stringResource(dest.labelRes)
                                    )
                                },
                                label = { Text(stringResource(dest.labelRes)) },
                                modifier = Modifier.testTag("rail_${dest.route}")
                            )
                        }
                    }
                }

                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                    contentAlignment = Alignment.TopCenter
                ) {
                    NavHost(
                        navController = navController,
                        startDestination = BottomNavDest.CHATS.route,
                        modifier = Modifier
                            .fillMaxSize()
                            .widthIn(max = 760.dp)
                    ) {
                        composable(BottomNavDest.CHATS.route) {
                            ChatsTabScreen(
                                chatsState = chatsState,
                                searchQuery = searchQuery,
                                myLookupCode = viewModel.myLookupCode,
                                securityScore = securityScore,
                                lookupResult = lookupResult,
                                isLookingUp = isLookingUp,
                                onSearchChange = viewModel::setSearchQuery,
                                onChatClick = { item ->
                                    viewModel.openConversation(item.conversationId)
                                    navController.navigate(ROUTE_CHAT_DETAIL)
                                },
                                onLookupContact = viewModel::lookupContact,
                                onStartChatWithLookup = { entry ->
                                    viewModel.startChatWithLookup(entry) {
                                        navController.navigate(ROUTE_CHAT_DETAIL)
                                    }
                                },
                                onClearLookup = viewModel::clearLookupResult,
                                onOpenFirewallTab = {
                                    navController.navigate(BottomNavDest.FIREWALL.route) {
                                        popUpTo(navController.graph.findStartDestination().id) {
                                            saveState = true
                                        }
                                        launchSingleTop = true
                                        restoreState = true
                                    }
                                }
                            )
                        }

                        composable(BottomNavDest.FIREWALL.route) {
                            FirewallTabScreen(
                                rules = firewallRules,
                                screenShieldEnabled = screenShieldEnabled,
                                score = securityScore,
                                events = firewallEvents,
                                onUpdateRules = viewModel::updateFirewallRules,
                                onToggleScreenShield = viewModel::setScreenShield
                            )
                        }

                        composable(BottomNavDest.VAULT.route) {
                            CloudVaultTabScreen(
                                localKeys = localKeys,
                                lastBackupEpochMs = lastBackupEpoch,
                                userEmail = userEmail,
                                myLookupCode = viewModel.myLookupCode,
                                onBackupToCloud = viewModel::backupToCloudVault,
                                onRestoreFromCloud = viewModel::restoreFromCloudVault,
                                onRotateKeys = viewModel::rotateKeys
                            )
                        }

                        composable(BottomNavDest.PRIVACY.route) {
                            PrivacyAndOtpTabScreen(
                                profileState = profileState,
                                phoneOtpState = phoneOtpState,
                                totpState = totpState,
                                pinEnabled = pinEnabled,
                                onSendSmsOtp = viewModel::sendMobileSmsOtp,
                                onVerifySmsOtp = viewModel::verifyMobileSmsOtp,
                                onResetSmsOtp = viewModel::resetPhoneOtpFlow,
                                onEnableTotp = viewModel::enableTotp2fa,
                                onDisableTotp = viewModel::disableTotp2fa,
                                onSetPin = viewModel::setAppPin,
                                onDisablePin = viewModel::disableAppPin,
                                onLockNow = viewModel::lockVaultNow,
                                onUpdatePrivacyToggles = viewModel::updatePrivacyToggles,
                                onPanicWipe = viewModel::panicWipeLocalVault,
                                onSignOut = { signOut(credentialManager, scope) }
                            )
                        }

                        composable(ROUTE_CHAT_DETAIL) {
                            val activeChat = (chatsState as? UiState.Success)?.data
                                ?.firstOrNull { it.conversationId == activeConvId }
                            if (activeChat != null) {
                                ChatDetailScreen(
                                    chat = activeChat,
                                    messagesState = activeMessagesState,
                                    onBack = {
                                        viewModel.openConversation(null)
                                        navController.popBackStack()
                                    },
                                    onSendMessage = { text, replyPrev, replyId, imgUri ->
                                        viewModel.sendMessage(
                                            conversationId = activeChat.conversationId,
                                            peerUid = activeChat.peerUid,
                                            peerPublicKeyB64 = activeChat.peerPublicKeyB64,
                                            text = text,
                                            replyPreview = replyPrev,
                                            replyToId = replyId,
                                            imageUri = imgUri,
                                            context = context,
                                            disappearingSeconds = activeChat.disappearingSeconds
                                        )
                                    },
                                    onDeleteMessage = { msgId ->
                                        viewModel.deleteMessage(activeChat.conversationId, msgId)
                                    },
                                    onSetDisappearingTimer = { secs ->
                                        viewModel.setDisappearingTimer(activeChat.conversationId, secs)
                                    },
                                    onUpdateTrustStatus = { status ->
                                        viewModel.setContactTrust(
                                            peerUid = activeChat.peerUid,
                                            peerDisplayName = activeChat.displayName,
                                            peerPublicKeyB64 = activeChat.peerPublicKeyB64,
                                            peerFingerprint = activeChat.peerFingerprint,
                                            status = status
                                        )
                                    },
                                    onBlockedLinkAttempt = viewModel::logBlockedLinkClick
                                )
                            } else {
                                LaunchedEffect(Unit) {
                                    navController.popBackStack()
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
