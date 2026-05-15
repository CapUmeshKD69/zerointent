# ZeroIntent — Complete Setup Guide

> Everything you need to run ZeroIntent from a fresh machine.
> Tested on Windows 10/11, macOS 14+, and Ubuntu 22.04.

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Clone and Setup](#2-clone-and-setup)
3. [Run Cairo Circuit Tests](#3-run-cairo-circuit-tests)
4. [Deploy Starknet Contract](#4-deploy-starknet-contract)
5. [Configure and Run Bridge Server](#5-configure-and-run-bridge-server)
6. [Run Frontend Dashboard](#6-run-frontend-dashboard)
7. [Run Android App](#7-run-android-app)
8. [Run End-to-End Tests](#8-run-end-to-end-tests)
9. [Troubleshooting](#9-troubleshooting)

---

## 1. Prerequisites

Install all of the following before proceeding.

### Node.js 20+

Download and install from [https://nodejs.org/en/download](https://nodejs.org/en/download).

```bash
# Verify installation
node --version    # must be >= 20.0.0
npm --version     # must be >= 10.0.0
```

### Android Studio (Hedgehog 2023.1+ recommended)

Download from [https://developer.android.com/studio](https://developer.android.com/studio).

During installation, ensure these components are selected:
- Android SDK 34
- Android SDK Build-Tools 34
- Android Emulator (or use a physical device with API 32+)

After installation:
```
File → Settings → Appearance & Behavior → System Settings → Android SDK
  → SDK Platforms tab → check "Android 14.0 (API 34)"
  → SDK Tools tab → check "Android SDK Build-Tools 34"
  → Apply → OK
```

### Scarb (Cairo package manager)

```bash
# macOS / Linux
curl --proto '=https' --tlsv1.2 -sSf https://docs.swmansion.com/scarb/install.sh | sh

# Verify
scarb --version   # must be >= 2.8.0
```

Windows: Download the installer from [https://docs.swmansion.com/scarb/download](https://docs.swmansion.com/scarb/download).

### snforge + sncast (Starknet Foundry)

```bash
# macOS / Linux
curl -L https://raw.githubusercontent.com/foundry-rs/starknet-foundry/master/scripts/install.sh | sh
snfoundryup

# Verify
snforge --version   # must be >= 0.31.0
sncast --version    # must be >= 0.31.0
```

### Git

```bash
git --version   # any recent version
```

---

## 2. Clone and Setup

```bash
git clone https://github.com/your-username/reply-me.git
cd reply-me/zerointent
```

Verify the directory structure exists:

```
zerointent/
├── circuits/      ← Cairo ZK circuits
├── contracts/     ← Starknet registry contract
├── android/       ← Android app
├── server/        ← Node.js bridge server
├── frontend/      ← React dashboard
├── tests/         ← E2E tests
└── docs/          ← This guide
```

---

## 3. Run Cairo Circuit Tests

```bash
cd zerointent/circuits
```

### Build

```bash
scarb build
```

Expected output:
```
Compiling zerointent_circuits v0.1.0
    Finished `dev` profile target(s) in X seconds
```

### Test

```bash
scarb test
```

Expected output (all tests pass):
```
testing zerointent_circuits ...
running 12 tests
test zerointent_circuits::tests::test_range_proof::test_touch_inside_button ... ok
test zerointent_circuits::tests::test_range_proof::test_x_out_of_bounds ... ok
test zerointent_circuits::tests::test_range_proof::test_y_out_of_bounds ... ok
test zerointent_circuits::tests::test_range_proof::test_corner_inclusive ... ok
test zerointent_circuits::tests::test_nullifier::test_deterministic ... ok
test zerointent_circuits::tests::test_nullifier::test_different_notifications ... ok
test zerointent_circuits::tests::test_nullifier::test_different_nonces ... ok
test zerointent_circuits::tests::test_nullifier::test_nonzero ... ok
...
test result: ok. 12 passed; 0 failed;
```

### Run a single test

```bash
scarb test -f test_touch_inside_button
```

---

## 4. Deploy Starknet Contract

### 4.1 Create a Starknet Account

```bash
# Generate a new account keypair
sncast account create \
  --name zerointent_deployer \
  --url https://starknet-sepolia.public.blastapi.io/rpc/v0_7
```

This prints your **account address** and **private key**. Save both — you need them later.

### 4.2 Fund with Sepolia ETH

1. Go to the Starknet Sepolia faucet: [https://faucet.goerli.starknet.io/](https://faucet.goerli.starknet.io/) or [https://blastapi.io/faucets/starknet-sepolia-eth](https://blastapi.io/faucets/starknet-sepolia-eth)
2. Paste your **account address**
3. Request Sepolia ETH (you need ~0.01 ETH for deployment)
4. Wait 1–2 minutes for the transaction to confirm

### 4.3 Deploy the Account

```bash
sncast account deploy \
  --name zerointent_deployer \
  --url https://starknet-sepolia.public.blastapi.io/rpc/v0_7 \
  --fee-token eth
```

### 4.4 Build and Deploy the Contract

```bash
cd zerointent/contracts

# Build
scarb build

# Option A: Automated deploy script
chmod +x scripts/deploy.sh
./scripts/deploy.sh

# Option B: Manual deploy
# Step 1: Declare
sncast --account zerointent_deployer \
  --url https://starknet-sepolia.public.blastapi.io/rpc/v0_7 \
  declare \
  --contract-name AttestationRegistry

# Save the class_hash from the output, then:

# Step 2: Deploy (replace 0xCLASS_HASH and 0xYOUR_ADDRESS)
sncast --account zerointent_deployer \
  --url https://starknet-sepolia.public.blastapi.io/rpc/v0_7 \
  deploy \
  --class-hash 0xCLASS_HASH \
  --constructor-calldata 0xYOUR_ACCOUNT_ADDRESS
```

### 4.5 Verify Deployment

```bash
sncast --account zerointent_deployer \
  --url https://starknet-sepolia.public.blastapi.io/rpc/v0_7 \
  call \
  --contract-address 0xDEPLOYED_ADDRESS \
  --function get_total_attestations
```

Expected output: `0` (no attestations yet).

**Save the deployed contract address — you need it in step 5.**

---

## 5. Configure and Run Bridge Server

```bash
cd zerointent/server
```

### 5.1 Install Dependencies

```bash
npm install
```

### 5.2 Configure Environment

```bash
cp .env.example .env
```

Open `.env` in your editor and fill in the values from step 4:

```env
PORT=3000
STARKNET_RPC_URL=https://starknet-sepolia.public.blastapi.io
REGISTRY_CONTRACT_ADDRESS=0x_YOUR_DEPLOYED_CONTRACT_ADDRESS
DEPLOYER_PRIVATE_KEY=0x_YOUR_PRIVATE_KEY
DEPLOYER_ADDRESS=0x_YOUR_ACCOUNT_ADDRESS
```

> ⚠️ **Never commit your `.env` file.** It contains your private key.

### 5.3 Start the Server

```bash
npm run dev
```

Expected output:
```
10:30:00.000 info: ZeroIntent Bridge Server running on port 3000
10:30:00.001 info:   POST /attest     — submit attestation
10:30:00.001 info:   GET  /check/:hash — check attestation
10:30:00.001 info:   GET  /api/v1/health — health check
10:30:00.002 info: Starknet RPC: https://starknet-sepolia.public.blastapi.io
10:30:00.002 info: Registry: 0x04a1c8d9e0f2...
```

### 5.4 Verify Health

Open a new terminal:

```bash
curl http://localhost:3000/api/v1/health
```

Expected: `{"status":"ok","timestamp":1734567890123}`

**Leave this terminal running.** The server must stay up for the Android app and frontend.

---

## 6. Run Frontend Dashboard

Open a new terminal:

```bash
cd zerointent/frontend
npm install
npm run dev
```

Expected output:
```
  VITE v5.2.12  ready in 300 ms

  ➜  Local:   http://localhost:5173/
  ➜  Network: http://192.168.1.100:5173/
```

Open [http://localhost:5173](http://localhost:5173) in your browser.

You should see:
- **Dashboard**: stats cards, empty attestation table, bridge status "Connected"
- **Detector**: notification hash input field
- **How It Works**: 6-step visual flow
- **Exploit Demo**: side-by-side comparison

---

## 7. Run Android App

### 7.1 Open in Android Studio

```
File → Open → navigate to zerointent/android/ → OK
```

Wait for Gradle sync to complete (first time takes 2–5 minutes).

### 7.2 Connect a Device

**Physical device (recommended — required for hardware Keystore):**
1. Enable Developer Options: Settings → About Phone → tap "Build Number" 7 times
2. Enable USB Debugging: Settings → Developer Options → USB Debugging → ON
3. Connect via USB cable
4. Accept the "Allow USB debugging?" prompt on the phone

**Emulator (limited — no StrongBox, TEE emulation varies):**
1. Android Studio → Device Manager → Create Device
2. Select a device with **API 32+** (e.g., Pixel 6, API 34)
3. Download the system image if needed → Next → Finish
4. Start the emulator

### 7.3 Build and Run

1. Select your device in the toolbar dropdown
2. Click the green ▶ Run button (or `Shift+F10`)
3. Wait for the app to build and install

### 7.4 Enable the Accessibility Service

**This is mandatory — without it, no touch events are captured.**

1. The app's main screen shows "✗ Accessibility Service: DISABLED"
2. Tap **"Enable Accessibility Service"** button
3. This opens Settings → Accessibility
4. Find **"ZeroIntent"** in the list of services
5. Tap it → toggle **ON**
6. Accept the confirmation dialog ("ZeroIntent wants to observe your actions...")
7. Go back to the app — status should now show "✓ Accessibility Service: ENABLED"

### 7.5 Generate the Hardware Key

1. Go to **Permission Setup** (from the main screen)
2. Tap **"Generate Key"**
3. Status should show "✓ Key generated" with a hash prefix

### 7.6 Test with a Real Notification

1. Open **WhatsApp** (or Telegram, Google Messages)
2. Have someone send you a message
3. Pull down the notification shade
4. Tap the **"Reply"** button on the notification
5. Watch the Logcat output in Android Studio (filter by tag `ZeroIntentA11y`):

```
ZeroIntentA11y: ACTION_DOWN captured: (412.0, 1087.0) eventTime=1734567890
ZeroIntentA11y: ✓ Reply tap confirmed: touch inside button, within 45ms
ZeroIntentA11y:   Package: com.whatsapp
ZeroIntentA11y: [1/2] Building proof payload...
ZeroIntentA11y: [2/2] Posting to bridge server...
ZeroIntentA11y: ✓ Attestation posted on-chain
ZeroIntentA11y:   Transaction: 0x01ab3c...
```

6. Check the frontend dashboard — the attestation should appear in the table

### 7.7 Bridge URL for Physical Device

If testing on a physical device (not emulator), update `BridgeClient.kt`:

```kotlin
// Change from emulator loopback:
private const val EMULATOR_URL = "http://10.0.2.2:3000/"

// To your computer's LAN IP:
private const val EMULATOR_URL = "http://192.168.1.YOUR_IP:3000/"
```

Find your IP: `ipconfig` (Windows) or `ifconfig` (macOS/Linux).

---

## 8. Run End-to-End Tests

**Prerequisite:** Bridge server must be running at `http://localhost:3000` (step 5).

```bash
cd zerointent
node tests/e2e_test.js
```

Expected output:

```
╔══════════════════════════════════════════════════════════╗
║     ZeroIntent End-to-End Integration Tests             ║
║     Bridge: http://localhost:3000                       ║
╚══════════════════════════════════════════════════════════╝

  Bridge server: ✓ healthy ({"status":"ok","timestamp":...})

══════════════════════════════════════════════════════════════
SCENARIO A: Legitimate human reply (happy path)
══════════════════════════════════════════════════════════════
  → POST /attest ...
    Status: 200
    Success: true
    TX Hash: 0x01ab3c...
  → GET /check/a3f4b7...
    Status: 200
    Success: true

  ✅ PASS: Human origin correctly recorded and verified

══════════════════════════════════════════════════════════════
SCENARIO B: Replay attack prevention
══════════════════════════════════════════════════════════════
  → POST /attest (same payload as Scenario A)...
    Status: 500
    Success: false

  ✅ PASS: Replay attack correctly rejected

══════════════════════════════════════════════════════════════
SCENARIO C: Injection detection for unknown notification
══════════════════════════════════════════════════════════════
  → GET /check/7b2e5f...
    Status: 200
    Success: false

  ✅ PASS: Injection correctly detected

══════════════════════════════════════════════════════════════
SCENARIO D: Forged signature rejection
══════════════════════════════════════════════════════════════
  → POST /attest (forged signature)...
    Status: 401
    Success: false

  ✅ PASS: Forged signature correctly rejected

══════════════════════════════════════════════════════════════
  RESULTS
══════════════════════════════════════════════════════════════
  Passed: 4/4
  Failed: 0/4

  🎉 All tests passed!
```

---

## 9. Troubleshooting

### Accessibility Service not showing in Settings

**Symptom:** "ZeroIntent" does not appear in Settings → Accessibility.

**Fix:**
1. Verify the `AndroidManifest.xml` has the correct `<service>` declaration with `android.permission.BIND_ACCESSIBILITY_SERVICE`
2. Verify `res/xml/accessibility_service_config.xml` exists and is referenced in the `<meta-data>` tag
3. Uninstall and reinstall the app: `adb uninstall com.umeshsoni.zerointent` then rebuild
4. Restart the device — some manufacturers cache the accessibility service list

### StrongBox unavailable

**Symptom:** Logcat shows "StrongBox unavailable, falling back to TEE".

**This is normal.** StrongBox requires a dedicated secure element chip. Most devices only have TEE (ARM TrustZone). The key is still hardware-backed — TEE is sufficient for ZeroIntent.

**Verify it's hardware-backed:**
```
ZeroIntentA11y: Hardware backed: true    ← this is fine
ZeroIntentA11y: Hardware backed: false   ← PROBLEM: software-only key
```

If `false`: you're on an emulator or a device with a broken Keystore. Use a physical device.

### Starknet transaction failing

**Symptom:** `POST /attest` returns `success: false` with a Starknet error.

**Common causes:**

1. **Insufficient funds:**
   ```
   Error: Account balance too low
   ```
   → Go to step 4.2 and request more Sepolia ETH from the faucet.

2. **Wrong contract address:**
   ```
   Error: Contract not found
   ```
   → Check `REGISTRY_CONTRACT_ADDRESS` in `.env`. It must be the address from step 4.4.

3. **Account not deployed:**
   ```
   Error: Account not deployed
   ```
   → Run step 4.3 (`sncast account deploy`).

4. **Nonce mismatch:**
   ```
   Error: Invalid transaction nonce
   ```
   → This happens when the bridge restarts mid-transaction. Wait 30 seconds and retry — the nonce will auto-correct.

### Signature verification failing

**Symptom:** `POST /attest` returns 401 with "Hardware signature verification failed".

**Common causes:**

1. **signData field order mismatch:**
   The bridge reconstructs the JSON blob that Android signed. The field order must match exactly:
   ```json
   {"notificationIdHash":"...","timestampMs":"...","boundsHash":"...","deviceKeyHash":"...","touchInBounds":true}
   ```
   If you modified `AttestationProofBuilder.kt`'s `SignData` class, update `signatureVerifier.ts` to match.

2. **Base64 encoding mismatch:**
   Android uses `Base64.NO_WRAP`. Make sure no newlines are in the Base64 strings.

3. **Different key:**
   If the app was reinstalled, a new hardware key was generated. Old payloads signed with the previous key will fail.

### Frontend not loading data

**Symptom:** Dashboard shows "Bridge Status: Offline".

**Fix:**
1. Verify the bridge server is running: `curl http://localhost:3000/api/v1/health`
2. Check for CORS errors in the browser console (F12 → Console tab)
3. Verify the frontend's `api.ts` points to `http://localhost:3000`

### onMotionEvent() never called

**Symptom:** Logcat never shows "ACTION_DOWN captured" when tapping.

**Fix:**
1. Verify `minSdk = 32` in `app/build.gradle.kts` — `onMotionEvent()` was added in API 32
2. Verify `canRequestMotionEventData="true"` in `res/xml/accessibility_service_config.xml`
3. Verify the service is enabled in Settings → Accessibility → ZeroIntent → ON
4. Restart the accessibility service: toggle OFF then ON again in Settings
5. Some OEMs (Xiaomi, Huawei) aggressively kill background services. Add ZeroIntent to the battery optimization whitelist:
   Settings → Apps → ZeroIntent → Battery → Unrestricted

---

## Quick Reference

| Component | Directory | Start Command | URL |
|---|---|---|---|
| Cairo circuits | `zerointent/circuits/` | `scarb test` | — |
| Starknet contract | `zerointent/contracts/` | `scarb build` | — |
| Bridge server | `zerointent/server/` | `npm run dev` | `http://localhost:3000` |
| Frontend | `zerointent/frontend/` | `npm run dev` | `http://localhost:5173` |
| Android app | `zerointent/android/` | Android Studio ▶ Run | — |
| E2E tests | `zerointent/tests/` | `node tests/e2e_test.js` | — |
