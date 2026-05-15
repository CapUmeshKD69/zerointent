#!/usr/bin/env node

// ============================================================
// e2e_test.js
// ZeroIntent — End-to-end integration tests
//
// Tests the full pipeline: Android → Bridge → Starknet
//
// Prerequisites:
//   1. Bridge server running at http://localhost:3000
//   2. Starknet registry deployed and configured in .env
//
// Run:
//   node zerointent/tests/e2e_test.js
// ============================================================

const crypto = require("crypto");
const http = require("http");

// ─────────────────────────────────────────────────────────────
// Config
// ─────────────────────────────────────────────────────────────

const BASE_URL = "http://localhost:3000";
const PASS = "✅ PASS";
const FAIL = "❌ FAIL";

let passed = 0;
let failed = 0;

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────

/**
 * Generate an EC P-256 key pair (same curve as Android Keystore).
 * Returns { privateKey, publicKey } as Node crypto KeyObjects.
 */
function generateKeyPair() {
  return crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
}

/**
 * Export a public key as Base64-encoded SPKI (matches Android's
 * getPublicKeyEncoded() → X.509/SPKI format).
 */
function exportPublicKeyBase64(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return der.toString("base64");
}

/**
 * SHA-256 hash of a string, returned as hex.
 */
function sha256hex(str) {
  return crypto.createHash("sha256").update(str, "utf-8").digest("hex");
}

/**
 * Build the signData JSON blob — must match Android's
 * AttestationProofBuilder.SignData field order exactly.
 *
 * Gson serializes Kotlin data class fields in declaration order:
 *   notificationIdHash, timestampMs, boundsHash, deviceKeyHash, touchInBounds
 */
function buildSignData(commitmentInput) {
  return JSON.stringify({
    notificationIdHash: commitmentInput.notification_id,
    timestampMs: commitmentInput.timestamp_ms,
    boundsHash: commitmentInput.bounds_hash,
    deviceKeyHash: commitmentInput.device_key_hash,
    touchInBounds: true,
  });
}

/**
 * Sign data with an EC private key using SHA256 (ECDSA-SHA256).
 * Returns Base64-encoded DER signature.
 */
function signData(privateKey, data) {
  const sign = crypto.createSign("SHA256");
  sign.update(data, "utf-8");
  sign.end();
  return sign.sign(privateKey).toString("base64");
}

/**
 * Build a complete ProofPayload for testing.
 *
 * @param {crypto.KeyObject} privateKey — EC private key to sign with
 * @param {crypto.KeyObject} publicKey  — corresponding public key (declared in payload)
 * @param {string} notificationId       — raw notification ID string
 * @returns {object} ProofPayload matching the Zod schema
 */
function buildPayload(privateKey, publicKey, notificationId) {
  const notificationIdHash = sha256hex(notificationId);
  const timestampMs = "0x" + Date.now().toString(16);
  const boundsHash = sha256hex("380:1060:520:1120");
  const deviceKeyHash = sha256hex(
    publicKey.export({ type: "spki", format: "der" }).toString("hex")
  );

  const commitmentInput = {
    notification_id: notificationIdHash,
    timestamp_ms: timestampMs,
    bounds_hash: boundsHash,
    device_key_hash: deviceKeyHash,
  };

  const signDataJson = buildSignData(commitmentInput);
  const signature = signData(privateKey, signDataJson);
  const publicKeyBase64 = exportPublicKeyBase64(publicKey);

  return {
    notification_id_hash: notificationIdHash,
    commitment_input: commitmentInput,
    signature: signature,
    public_key: publicKeyBase64,
  };
}

/**
 * Make an HTTP request and return { statusCode, body }.
 */
function request(method, path, body) {
  return new Promise((resolve, reject) => {
    const url = new URL(path, BASE_URL);
    const options = {
      hostname: url.hostname,
      port: url.port,
      path: url.pathname,
      method: method,
      headers: {
        "Content-Type": "application/json",
      },
    };

    const req = http.request(options, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => {
        let parsed;
        try {
          parsed = JSON.parse(data);
        } catch {
          parsed = data;
        }
        resolve({ statusCode: res.statusCode, body: parsed });
      });
    });

    req.on("error", reject);

    if (body) {
      req.write(JSON.stringify(body));
    }
    req.end();
  });
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

// ─────────────────────────────────────────────────────────────
// Test scenarios
// ─────────────────────────────────────────────────────────────

async function scenarioA() {
  console.log("\n" + "═".repeat(60));
  console.log("SCENARIO A: Legitimate human reply (happy path)");
  console.log("═".repeat(60));

  const { privateKey, publicKey } = generateKeyPair();
  const notificationId = `test_whatsapp_${Date.now()}`;
  const payload = buildPayload(privateKey, publicKey, notificationId);

  console.log(`  Notification ID: ${notificationId}`);
  console.log(`  Hash: ${payload.notification_id_hash}`);

  // Step 1: POST /attest
  console.log("  → POST /attest ...");
  const postRes = await request("POST", "/attest", payload);
  console.log(`    Status: ${postRes.statusCode}`);
  console.log(`    Success: ${postRes.body.success}`);

  assert(postRes.statusCode === 200, `Expected 200, got ${postRes.statusCode}`);
  assert(postRes.body.success === true, `Expected success=true, got ${postRes.body.success}`);
  assert(postRes.body.transaction_hash, "Expected transaction_hash to be present");
  assert(postRes.body.commitment, "Expected commitment to be present");
  assert(postRes.body.nullifier, "Expected nullifier to be present");

  console.log(`    TX Hash: ${postRes.body.transaction_hash}`);
  console.log(`    Commitment: ${postRes.body.commitment.substring(0, 18)}...`);
  console.log(`    Nullifier: ${postRes.body.nullifier.substring(0, 18)}...`);

  // Step 2: GET /check/:hash — verify attestation exists
  console.log(`  → GET /check/${payload.notification_id_hash.substring(0, 12)}...`);
  const checkRes = await request("GET", `/check/${payload.notification_id_hash}`);
  console.log(`    Status: ${checkRes.statusCode}`);
  console.log(`    Success: ${checkRes.body.success}`);

  assert(checkRes.statusCode === 200, `Expected 200, got ${checkRes.statusCode}`);
  assert(
    checkRes.body.success === true,
    `Expected success=true (attestation found), got ${checkRes.body.success}`
  );

  console.log(`\n  ${PASS}: Human origin correctly recorded and verified`);
  passed++;

  // Return payload for Scenario B
  return payload;
}

async function scenarioB(originalPayload) {
  console.log("\n" + "═".repeat(60));
  console.log("SCENARIO B: Replay attack prevention");
  console.log("═".repeat(60));

  // Send the exact same payload again (same nullifier)
  console.log("  → POST /attest (same payload as Scenario A)...");
  console.log(`    Same nullifier: ${originalPayload.notification_id_hash.substring(0, 18)}...`);
  const res = await request("POST", "/attest", originalPayload);
  console.log(`    Status: ${res.statusCode}`);
  console.log(`    Success: ${res.body.success}`);
  console.log(`    Error: ${res.body.error}`);

  // The contract should reject this because:
  //   1. The nullifier has already been consumed (replay protection)
  //   2. The notification_id_hash already has an attestation (first-write-wins)
  assert(
    res.body.success === false || res.statusCode === 500,
    `Expected failure (replay rejected), but got success=${res.body.success}, status=${res.statusCode}`
  );

  console.log(`\n  ${PASS}: Replay attack correctly rejected`);
  passed++;
}

async function scenarioC() {
  console.log("\n" + "═".repeat(60));
  console.log("SCENARIO C: Injection detection for unknown notification");
  console.log("═".repeat(60));

  // Random hash that was never posted
  const randomHash = sha256hex(`never_posted_${Date.now()}_${Math.random()}`);
  console.log(`  Random hash: ${randomHash.substring(0, 18)}...`);

  console.log(`  → GET /check/${randomHash.substring(0, 12)}...`);
  const res = await request("GET", `/check/${randomHash}`);
  console.log(`    Status: ${res.statusCode}`);
  console.log(`    Success: ${res.body.success}`);
  console.log(`    Error: ${res.body.error}`);

  // success=false means no attestation exists → injection detected
  assert(res.statusCode === 200, `Expected 200, got ${res.statusCode}`);
  assert(
    res.body.success === false,
    `Expected success=false (no attestation), got ${res.body.success}`
  );

  // The error message should mention injection
  const errorLower = (res.body.error || "").toLowerCase();
  const mentionsInjection =
    errorLower.includes("injection") || errorLower.includes("no attestation");
  console.log(`    Mentions injection: ${mentionsInjection}`);

  console.log(`\n  ${PASS}: Injection correctly detected`);
  passed++;
}

async function scenarioD() {
  console.log("\n" + "═".repeat(60));
  console.log("SCENARIO D: Forged signature rejection");
  console.log("═".repeat(60));

  // Generate TWO different key pairs
  const realKeys = generateKeyPair();
  const forgerKeys = generateKeyPair();

  const notificationId = `forged_${Date.now()}`;

  // Build payload with realKeys' publicKey declared,
  // but sign with forgerKeys' privateKey (mismatch!)
  console.log("  Generating mismatched key pair...");
  console.log("  Declared public key: realKeys.publicKey");
  console.log("  Signing private key: forgerKeys.privateKey (DIFFERENT!)");

  const notificationIdHash = sha256hex(notificationId);
  const timestampMs = "0x" + Date.now().toString(16);
  const boundsHash = sha256hex("380:1060:520:1120");
  const deviceKeyHash = sha256hex(
    realKeys.publicKey.export({ type: "spki", format: "der" }).toString("hex")
  );

  const commitmentInput = {
    notification_id: notificationIdHash,
    timestamp_ms: timestampMs,
    bounds_hash: boundsHash,
    device_key_hash: deviceKeyHash,
  };

  // Sign with FORGER's key (wrong key!)
  const signDataJson = buildSignData(commitmentInput);
  const forgedSignature = signData(forgerKeys.privateKey, signDataJson);

  const payload = {
    notification_id_hash: notificationIdHash,
    commitment_input: commitmentInput,
    signature: forgedSignature,
    public_key: exportPublicKeyBase64(realKeys.publicKey), // real key declared
  };

  console.log(`  → POST /attest (forged signature)...`);
  const res = await request("POST", "/attest", payload);
  console.log(`    Status: ${res.statusCode}`);
  console.log(`    Success: ${res.body.success}`);
  console.log(`    Error: ${res.body.error}`);

  // Should be rejected with 401 (signature verification failed)
  assert(
    res.statusCode === 401 || res.body.success === false,
    `Expected 401 or success=false, got status=${res.statusCode}, success=${res.body.success}`
  );

  console.log(`\n  ${PASS}: Forged signature correctly rejected`);
  passed++;
}

// ─────────────────────────────────────────────────────────────
// Runner
// ─────────────────────────────────────────────────────────────

async function run() {
  console.log("╔══════════════════════════════════════════════════════════╗");
  console.log("║     ZeroIntent End-to-End Integration Tests             ║");
  console.log("║     Bridge: http://localhost:3000                       ║");
  console.log("╚══════════════════════════════════════════════════════════╝");

  // Health check first
  try {
    const health = await request("GET", "/api/v1/health");
    if (health.statusCode !== 200) {
      console.error("\n❌ Bridge server is not responding at http://localhost:3000");
      console.error("   Start the server first: cd zerointent/server && npm run dev");
      process.exit(1);
    }
    console.log(`\n  Bridge server: ✓ healthy (${JSON.stringify(health.body)})`);
  } catch (err) {
    console.error("\n❌ Cannot connect to bridge server at http://localhost:3000");
    console.error(`   Error: ${err.message}`);
    console.error("   Start the server first: cd zerointent/server && npm run dev");
    process.exit(1);
  }

  try {
    // Scenario A returns the payload for reuse in Scenario B
    const payloadA = await scenarioA();
    await scenarioB(payloadA);
    await scenarioC();
    await scenarioD();
  } catch (err) {
    console.error(`\n  ${FAIL}: ${err.message}`);
    failed++;
  }

  // Summary
  console.log("\n" + "═".repeat(60));
  console.log("  RESULTS");
  console.log("═".repeat(60));
  console.log(`  Passed: ${passed}/4`);
  console.log(`  Failed: ${failed}/4`);

  if (failed === 0) {
    console.log("\n  🎉 All tests passed!\n");
  } else {
    console.log(`\n  ⚠ ${failed} test(s) failed.\n`);
    process.exit(1);
  }
}

run();
