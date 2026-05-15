# Notification ID — Canonical Derivation Algorithm

> **This document is the single source of truth.**
> Both the Android client and the bridge server MUST follow this exact algorithm.
> Any deviation will cause notification ID mismatches, making attestations
> unverifiable and injection detection impossible.

---

## Why this matters

The `notification_id` is the **primary key** linking three systems:

1. **Android** — generates the ID when a reply button is tapped
2. **Bridge server** — receives the ID in the ProofPayload and passes it to the circuit
3. **Starknet registry** — stores the attestation keyed by `notification_id_hash`

If Android and the bridge/circuit produce different IDs for the same event,
the attestation is stored under one key but queried under another — injection
detection silently fails.

---

## Algorithm

### Step 1: Build the canonical input string

```
input = "{packageName}:{eventTimeMs}:{left},{top},{right},{bottom}"
```

| Field | Type | Example | Source |
|---|---|---|---|
| `packageName` | String | `com.whatsapp` | `AccessibilityEvent.packageName` |
| `eventTimeMs` | Long | `1734567890123` | `MotionEvent.eventTime` (uptime millis) |
| `left` | Int | `380` | `ButtonBounds.left` (pixels) |
| `top` | Int | `1060` | `ButtonBounds.top` (pixels) |
| `right` | Int | `520` | `ButtonBounds.right` (pixels) |
| `bottom` | Int | `1120` | `ButtonBounds.bottom` (pixels) |

**Separator:** colon `:` between the three groups; comma `,` between bounds values.

**Example:**
```
com.whatsapp:1734567890123:380,1060,520,1120
```

> [!IMPORTANT]
> The bounds order is `left,top,right,bottom` — NOT `left,right,top,bottom`.
> This matches Android's `Rect.toString()` convention.

### Step 2: SHA-256 hash

```
raw_hash = SHA-256(input.toUTF8Bytes())
```

Result: 32 bytes (256 bits).

### Step 3: Truncate to 31 bytes

```
truncated = raw_hash[0:31]
```

31 bytes = 248 bits, which is guaranteed to fit in a felt252 (< 2^251).

> [!NOTE]
> We take the **first** 31 bytes (indices 0 through 30 inclusive).
> This is equivalent to `raw_hash.slice(0, 31)` in JS or `raw_hash.take(31)` in Kotlin.

### Step 4: Encode as hex

```
notification_id_hex = truncated.toHexString()  // lowercase, no 0x prefix
```

Result: exactly **62 hex characters** (31 bytes × 2 chars per byte).

**Example:**
```
a3f4b7c9e1d2f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
                        62 hex characters
```

### Step 5: Convert to felt252

```
notification_id_felt252 = BigInt("0x" + notification_id_hex)
```

This value is:
- Used as `notification_id` in the Cairo circuit's `TouchEvent` struct
- Used as `notification_id_hash` in the `ProofPayload` JSON
- Used as the storage key in the Starknet registry contract

---

## Reference Test Vector

**Input:**
```
com.whatsapp:1734567890123:380,1060,520,1120
```

**SHA-256 (full 32 bytes, hex):**
```
(computed at runtime — see tests/notification_id_consistency_test.ts)
```

**Truncated (31 bytes, hex = 62 chars):**
```
(computed at runtime — the test asserts an exact value)
```

> [!CAUTION]
> If you change ANY part of this algorithm (separator, field order, hash
> function, truncation length), you MUST update:
> 1. `ZeroIntentAccessibilityService.kt` — `processReplyButtonTap()`
> 2. `AttestationProofBuilder.kt` — `buildPayload()` Step 1
> 3. `generate_input.ts` — `hexToFelt252()` calls
> 4. `notification_id_consistency_test.ts` — expected values
> 5. This document

---

## Implementation checklist

| Component | File | Function | Status |
|---|---|---|---|
| Android (ID generation) | `ZeroIntentAccessibilityService.kt` | `processReplyButtonTap()` | ✅ |
| Android (hashing for payload) | `AttestationProofBuilder.kt` | `buildPayload()` | ✅ |
| Server (validation) | `commitmentBuilder.ts` | `validateNotificationIdHex()` | ✅ |
| Circuit (input) | `generate_input.ts` | `hexToFelt252()` | ✅ |
| Test | `notification_id_consistency_test.ts` | all assertions | ✅ |
