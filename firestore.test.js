const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_uid_123";
const BOB_UID = "bob_uid_456";
const EVE_UID = "eve_uid_789";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

const VALID_PUB = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1234567890abcdefghijklmnopqrstuvwxyz";
const VALID_FP = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated user cannot read or write any collection", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).get());
  await assertFails(unauthDb.collection("directory").doc(ALICE_UID).get());
  await assertFails(unauthDb.collection("conversations").get());
  await assertFails(
    unauthDb.collection("users").doc(ALICE_UID).set({
      userId: ALICE_UID,
      phoneVerified: false,
      totpEnabled: false,
      readReceiptsEnabled: false,
      onlineStatusVisible: false,
      screenShieldEnabled: true,
      createdAt: new Date(Date.now() - 1000),
      updatedAt: new Date(Date.now() - 1000),
    })
  );
});

test("PII Isolation: users/{uid}, vault, and contacts reject cross-user reads and writes", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const now = new Date(Date.now() - 1000);

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).set({
      userId: ALICE_UID,
      email: "alice@example.com",
      phoneNumber: "+14155550101",
      phoneVerified: true,
      totpEnabled: true,
      readReceiptsEnabled: false,
      onlineStatusVisible: false,
      screenShieldEnabled: true,
      createdAt: now,
      updatedAt: now,
    })
  );

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).collection("vault").doc("primary").set({
      userId: ALICE_UID,
      encryptedPrivateKeyB64: "ZW5jcnlwdGVkX3ByaXZhdGVfa2V5X2Jsb2I=",
      saltB64: "c2FsdF8xMjM0NTY3OA==",
      ivB64: "aXZfMTIzNDU2Nzg=",
      iterations: 100000,
      keyFingerprint: VALID_FP,
      firewallRulesCipherB64: "cnVsZXNfY2lwaGVy",
      createdAt: now,
      updatedAt: now,
    })
  );

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).collection("contacts").doc(BOB_UID).set({
      userId: ALICE_UID,
      peerUid: BOB_UID,
      peerDisplayName: "Bob",
      peerLookupCode: "AEGIS-BOB123",
      peerPublicKeyB64: VALID_PUB,
      peerKeyFingerprint: VALID_FP,
      trustStatus: "TRUSTED",
      disappearingSeconds: 0,
      createdAt: now,
      updatedAt: now,
    })
  );

  // Cross-user isolation checks
  await assertFails(bobDb.collection("users").doc(ALICE_UID).get());
  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("vault").doc("primary").get());
  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("contacts").get());
  await assertFails(bobDb.collection("users").doc(ALICE_UID).update({ screenShieldEnabled: false }));
});

test("Directory and Lookup enforce single-doc get, reject list scraping, and block spoofing", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const now = new Date(Date.now() - 1000);

  await assertSucceeds(
    aliceDb.collection("directory").doc(ALICE_UID).set({
      userId: ALICE_UID,
      displayName: "Alice",
      lookupCode: "AEGIS-ALICE1",
      emailHash: "0123456789abcdef0123456789abcdef",
      publicKeyB64: VALID_PUB,
      keyFingerprint: VALID_FP,
      allowUnknownSenders: false,
      lastActiveHint: "HIDDEN",
      createdAt: now,
      updatedAt: now,
    })
  );

  await assertSucceeds(
    aliceDb.collection("lookup").doc("AEGIS-ALICE1").set({
      targetUid: ALICE_UID,
      displayName: "Alice",
      publicKeyB64: VALID_PUB,
      keyFingerprint: VALID_FP,
      createdAt: now,
      updatedAt: now,
    })
  );

  // Single-document lookup allowed for signed-in Bob
  await assertSucceeds(bobDb.collection("directory").doc(ALICE_UID).get());
  await assertSucceeds(bobDb.collection("lookup").doc("AEGIS-ALICE1").get());

  // Blanket list queries forbidden
  await assertFails(bobDb.collection("directory").get());
  await assertFails(bobDb.collection("lookup").get());

  // Bob cannot overwrite Alice's lookup entry
  await assertFails(
    bobDb.collection("lookup").doc("AEGIS-ALICE1").update({
      displayName: "Hijacked",
      updatedAt: new Date(Date.now() - 500),
    })
  );
});

test("Conversations & E2EE Messages enforce participant membership, query alignment, and immutability", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const eveDb = testEnv.authenticatedContext(EVE_UID).firestore();
  const convId = `${ALICE_UID}_${BOB_UID}`;
  const now = new Date(Date.now() - 1000);

  // Create conversation (Alice + Bob)
  await assertSucceeds(
    aliceDb.collection("conversations").doc(convId).set({
      participantUids: [ALICE_UID, BOB_UID],
      createdBy: ALICE_UID,
      lastCiphertext: "ZW5jX3ByZXZpZXc=",
      lastIv: "aXZfMTIzNDU2Nzg=",
      lastSenderId: ALICE_UID,
      lastMessageType: "TEXT",
      disappearingSeconds: 0,
      createdAt: now,
      updatedAt: now,
    })
  );

  // Seed a separate conversation that Bob is NOT part of so unfiltered list queries are proven denied
  await testEnv.withSecurityRulesDisabled(async (context) => {
    await context.firestore().collection("conversations").doc(`${ALICE_UID}_${EVE_UID}`).set({
      participantUids: [ALICE_UID, EVE_UID],
      createdBy: ALICE_UID,
      lastCiphertext: "ZW5j",
      lastIv: "aXZfMTIzNDU2Nzg=",
      lastSenderId: ALICE_UID,
      lastMessageType: "TEXT",
      disappearingSeconds: 0,
      createdAt: now,
      updatedAt: now,
    });
  });

  // Filtered Kotlin query succeeds; unfiltered query fails
  await assertSucceeds(
    aliceDb.collection("conversations").where("participantUids", "array-contains", ALICE_UID).get()
  );
  await assertFails(bobDb.collection("conversations").get());

  // Eve cannot read or list Alice-Bob conversation
  await assertFails(eveDb.collection("conversations").doc(convId).get());

  // Send encrypted message as Alice
  await assertSucceeds(
    aliceDb.collection("conversations").doc(convId).collection("messages").doc("msg_1").set({
      conversationId: convId,
      senderId: ALICE_UID,
      memberUids: [ALICE_UID, BOB_UID],
      ciphertext: "YWVzX2djbV9jaXBoZXJ0ZXh0",
      iv: "MTJfYnl0ZV9pdg==",
      msgType: "TEXT",
      senderFingerprint: VALID_FP,
      expiresAtEpochMs: 0,
      createdAt: now,
      updatedAt: now,
    })
  );

  // Bob can query messages with matching memberUids filter
  await assertSucceeds(
    bobDb.collection("conversations").doc(convId).collection("messages")
      .where("memberUids", "array-contains", BOB_UID)
      .get()
  );

  // Eve cannot get msg_1 directly, list unfiltered messages, or query Bob's messages
  await assertFails(eveDb.collection("conversations").doc(convId).collection("messages").doc("msg_1").get());
  await assertFails(eveDb.collection("conversations").doc(convId).collection("messages").get());
  await assertFails(
    eveDb.collection("conversations").doc(convId).collection("messages")
      .where("memberUids", "array-contains", BOB_UID)
      .get()
  );

  // Messages are immutable (update rejected)
  await assertFails(
    aliceDb.collection("conversations").doc(convId).collection("messages").doc("msg_1").update({
      ciphertext: "tampered",
    })
  );

  // Reject ghost field / shadow update on conversation
  await assertFails(
    aliceDb.collection("conversations").doc(convId).update({
      createdBy: EVE_UID,
      updatedAt: new Date(Date.now() - 500),
    })
  );

  // Reject future timestamp spoofing
  await assertFails(
    aliceDb.collection("conversations").doc(convId).update({
      lastCiphertext: "new_cipher",
      updatedAt: new Date(Date.now() + 120000),
    })
  );
});
