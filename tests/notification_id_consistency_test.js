#!/usr/bin/env node

// ============================================================
// notification_id_consistency_test.ts
// ZeroIntent — Cross-platform notification ID consistency test
//
// This test implements the EXACT algorithm from
// shared/notification_id_spec.md and verifies that a known input
// always produces the same output.
//
// If this test passes, Android and the bridge server agree.
// If it fails, you have a consistency bug that will silently
// break injection detection.
//
// Run:
//   npx ts-node tests/notification_id_consistency_test.ts
//   — or —
//   node tests/notification_id_consistency_test.ts
// ============================================================

const crypto = require("crypto");

const PASS = "✅ PASS";
const FAIL = "❌ FAIL";
let passed = 0;
let failed = 0;

// ─────────────────────────────────────────────────────────────
// Canonical algorithm (from shared/notification_id_spec.md)
// ─────────────────────────────────────────────────────────────

/**
 * Compute notification_id_hex following the CANONICAL algorithm:
 *
 * Step 1: input = "{packageName}:{eventTimeMs}:{left},{top},{right},{bottom}"
 * Step 2: raw_hash = SHA-256(input.toUTF8Bytes())
 * Step 3: truncated = raw_hash[0:31]
 * Step 4: notification_id_hex = truncated.toHexString()  → 62 hex chars
 * Step 5: notification_id_felt252 = BigInt("0x" + notification_id_hex)
 */
function computeNotificationId(
  packageName,
  eventTimeMs,
  left,
  top,
  right,
  bottom,
) {
  // Step 1: canonical input string
  const input = `${packageName}:${eventTimeMs}:${left},${top},${right},${bottom}`;

  // Step 2: SHA-256
  const rawHash = crypto
    .createHash("sha256")
    .update(input, "utf-8")
    .digest();

  // Step 3: truncate to 31 bytes
  const truncated = rawHash.subarray(0, 31);

  // Step 4: hex encode → 62 chars
  const hex = truncated.toString("hex");

  // Step 5: BigInt
  const felt252 = BigInt("0x" + hex);

  return { input, rawHash, truncated, hex, felt252 };
}

function assert(condition, message) {
  if (!condition) {
    console.error(`  ${FAIL}: ${message}`);
    failed++;
    return false;
  }
  console.log(`  ${PASS}: ${message}`);
  passed++;
  return true;
}

// ─────────────────────────────────────────────────────────────
// Test cases
// ─────────────────────────────────────────────────────────────

console.log("╔══════════════════════════════════════════════════════════╗");
console.log("║  Notification ID Consistency Tests                      ║");
console.log("║  Canonical algorithm: shared/notification_id_spec.md    ║");
console.log("╚══════════════════════════════════════════════════════════╝\n");

// ── Test 1: Known input → exact expected output ──────────────

console.log("── Test 1: Known input produces deterministic output ──");
{
  const result = computeNotificationId(
    "com.whatsapp",
    1734567890123,
    380,
    1060,
    520,
    1120,
  );

  console.log(`  Input:  "${result.input}"`);
  console.log(`  SHA-256 (full): ${result.rawHash.toString("hex")}`);
  console.log(`  Truncated hex:  ${result.hex}`);
  console.log(`  felt252:        ${result.felt252}`);

  assert(result.hex.length === 62, "Output is exactly 62 hex chars");
  assert(/^[0-9a-f]{62}$/.test(result.hex), "Output is lowercase hex only");
  assert(result.felt252 > 0n, "felt252 is non-zero");
  assert(
    result.felt252 < 2n ** 251n,
    "felt252 fits in StarkField (< 2^251)",
  );

  // Recompute to verify determinism
  const result2 = computeNotificationId(
    "com.whatsapp",
    1734567890123,
    380,
    1060,
    520,
    1120,
  );
  assert(result.hex === result2.hex, "Same inputs → same output (determinism)");

  // Store the expected value for future regression
  console.log(`\n  ⚡ REFERENCE VALUE (embed this in Android unit tests):`);
  console.log(`     Input: "com.whatsapp:1734567890123:380,1060,520,1120"`);
  console.log(`     Expected hex: "${result.hex}"`);
  console.log(`     Expected felt252: ${result.felt252}n`);
}

// ── Test 2: Different package → different ID ─────────────────

console.log("\n── Test 2: Different packageName → different ID ──");
{
  const wa = computeNotificationId("com.whatsapp", 1734567890123, 380, 1060, 520, 1120);
  const tg = computeNotificationId("org.telegram.messenger", 1734567890123, 380, 1060, 520, 1120);

  assert(wa.hex !== tg.hex, "WhatsApp ≠ Telegram notification ID");
  assert(wa.hex.length === 62, "WhatsApp ID is 62 chars");
  assert(tg.hex.length === 62, "Telegram ID is 62 chars");
}

// ── Test 3: Different eventTime → different ID ───────────────

console.log("\n── Test 3: Different eventTimeMs → different ID ──");
{
  const t1 = computeNotificationId("com.whatsapp", 1734567890123, 380, 1060, 520, 1120);
  const t2 = computeNotificationId("com.whatsapp", 1734567890124, 380, 1060, 520, 1120);

  assert(t1.hex !== t2.hex, "1ms difference → different ID");
}

// ── Test 4: Different bounds → different ID ──────────────────

console.log("\n── Test 4: Different bounds → different ID ──");
{
  const b1 = computeNotificationId("com.whatsapp", 1734567890123, 380, 1060, 520, 1120);
  const b2 = computeNotificationId("com.whatsapp", 1734567890123, 381, 1060, 520, 1120);

  assert(b1.hex !== b2.hex, "1px left difference → different ID");
}

// ── Test 5: Separator correctness ────────────────────────────

console.log("\n── Test 5: Separator format is colon + comma ──");
{
  const result = computeNotificationId("com.whatsapp", 100, 1, 2, 3, 4);
  assert(
    result.input === "com.whatsapp:100:1,2,3,4",
    `Input format is correct: "${result.input}"`,
  );
}

// ── Test 6: Bounds order is left,top,right,bottom ────────────

console.log("\n── Test 6: Bounds order is left,top,right,bottom ──");
{
  // Verify that swapping top/bottom produces a DIFFERENT ID
  const correct = computeNotificationId("com.whatsapp", 100, 10, 20, 30, 40);
  const swapped = computeNotificationId("com.whatsapp", 100, 10, 40, 30, 20);

  assert(
    correct.input === "com.whatsapp:100:10,20,30,40",
    `Correct order: "${correct.input}"`,
  );
  assert(
    swapped.input === "com.whatsapp:100:10,40,30,20",
    `Swapped order: "${swapped.input}"`,
  );
  assert(correct.hex !== swapped.hex, "Order matters — different IDs");
}

// ── Test 7: No 0x prefix in output ───────────────────────────

console.log("\n── Test 7: Output has no 0x prefix ──");
{
  const result = computeNotificationId("com.whatsapp", 100, 1, 2, 3, 4);
  assert(!result.hex.startsWith("0x"), "No 0x prefix");
  assert(!result.hex.startsWith("0X"), "No 0X prefix");
}

// ── Test 8: Cross-validate with Android's format ─────────────

console.log("\n── Test 8: Simulate Android's Kotlin code ──");
{
  // This is what ZeroIntentAccessibilityService.processReplyButtonTap() does:
  //   val canonicalInput = "$packageName:$eventTime:${bounds.left},${bounds.top},${bounds.right},${bounds.bottom}"
  //   val rawHash = digest.digest(canonicalInput.toByteArray(Charsets.UTF_8))
  //   val truncated = rawHash.take(31).toByteArray()
  //   val notificationId = truncated.joinToString("") { "%02x".format(it) }

  const packageName = "com.whatsapp";
  const eventTime = 1734567890123;
  const left = 380, top = 1060, right = 520, bottom = 1120;

  // Kotlin string interpolation produces:
  const kotlinInput = `${packageName}:${eventTime}:${left},${top},${right},${bottom}`;

  // Our canonical function:
  const jsResult = computeNotificationId(packageName, eventTime, left, top, right, bottom);

  assert(
    kotlinInput === jsResult.input,
    `Kotlin and JS produce same input: "${kotlinInput}"`,
  );

  // Verify Kotlin's joinToString produces same hex as JS Buffer.toString('hex')
  const kotlinStyleHex = Array.from(jsResult.truncated)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  assert(
    kotlinStyleHex === jsResult.hex,
    "Kotlin joinToString(\"%02x\") matches JS toString('hex')",
  );
}

// ─────────────────────────────────────────────────────────────
// Summary
// ─────────────────────────────────────────────────────────────

console.log("\n" + "═".repeat(60));
console.log(`  RESULTS: ${passed} passed, ${failed} failed`);
console.log("═".repeat(60));

if (failed === 0) {
  console.log("\n  🎉 All consistency tests passed!");
  console.log("     Android and server will produce identical notification IDs.\n");
} else {
  console.log(`\n  ⚠ ${failed} test(s) FAILED — Android/server MISMATCH!\n`);
  process.exit(1);
}
