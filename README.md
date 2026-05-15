# ZeroIntent

**Zero-Knowledge Human-Origin Attestation for Android IPC**

> *"I built an AI app that auto-replies to WhatsApp messages. Then I realized anyone could use the same technique to silently send messages as you — without you ever knowing. ZeroIntent is the cryptographic defense."*

[![Starknet](https://img.shields.io/badge/Starknet-Sepolia-6B3FA0?style=flat-square)](https://sepolia.starkscan.co)
[![Cairo](https://img.shields.io/badge/Cairo-2.x-orange?style=flat-square)](https://www.cairo-lang.org/)
[![Android](https://img.shields.io/badge/Android-API%2032+-3DDC84?style=flat-square)](https://developer.android.com/)

---

## The Vulnerability

Android's `PendingIntent` is a **bearer token**. When WhatsApp creates a "Reply" notification, it attaches a `PendingIntent` that any process can fire:

```
// What Android intended:
User taps Reply → types message → PendingIntent fires → WhatsApp sends it

// The vulnerability (discovered during SREngine development):
Malicious app captures PendingIntent → sends to remote server
→ server crafts arbitrary reply → fires PendingIntent directly
→ WhatsApp sends the message → User never saw or consented to anything
```

**This is not a WhatsApp bug.** Every Android app using notification inline replies is vulnerable. No existing Android security mechanism (permissions, FLAG_IMMUTABLE, APK signatures) addresses this.

## The Solution

ZeroIntent creates a **cryptographic proof** that a notification reply was initiated by a human physically touching the screen, and posts that proof to an **on-chain registry on Starknet** that anyone can verify.

```
POSITIVE PATH (human taps Reply):
  Physical touch → onMotionEvent() → AccessibilityService
  → TEE hardware key signs attestation → ZK circuit produces commitment
  → Bridge posts to Starknet registry ✅

NEGATIVE PATH (PendingIntent.send() from malware):
  No physical touch → no MotionEvent → no attestation generated
  → Registry empty for this notification
  → prove_non_membership() = TRUE → 🚨 INJECTION DETECTED
```

## Architecture

```
┌────────────────────┐     ┌──────────────────┐     ┌─────────────────────┐
│   Android Device   │     │   Bridge Server   │     │  Starknet Sepolia   │
│                    │     │                    │     │                     │
│  AccessibilityService    │  Verify ECDSA sig  │     │  AttestationRegistry│
│  → onMotionEvent() │────▶│  Run Cairo circuit │────▶│  post_attestation() │
│  → TEE/StrongBox   │     │  Rate limiting     │     │  prove_non_membership│
│  → Hardware sign   │     │  Privacy guard     │     │  Nullifier checks   │
│  → Local queue     │     │  Multi-endpoint    │     │  Event emission     │
└────────────────────┘     └──────────────────┘     └─────────────────────┘
                                                              │
                                                    ┌─────────▼──────────┐
                                                    │  React Dashboard   │
                                                    │  Injection Detector│
                                                    │  Live monitoring   │
                                                    └────────────────────┘
```

## Components

| Component | Directory | Technology | What it does |
|---|---|---|---|
| **Android Attester** | `android/` | Kotlin, API 32+ | Captures touch events, signs with TEE hardware key, posts attestation |
| **ZK Circuits** | `circuits/` | Cairo | Range proof (touch inside bounds), Poseidon commitment, nullifier derivation |
| **Registry Contract** | `contracts/` | Cairo / Starknet | On-chain attestation storage, replay prevention, injection detection |
| **Bridge Server** | `server/` | Node.js / TypeScript | Signature verification, circuit execution, Starknet transaction posting |
| **Dashboard** | `frontend/` | React / Vite | Live monitoring, injection detector, exploit comparison |
| **E2E Tests** | `tests/` | Node.js | Happy path, replay attack, injection detection, forged signature |

## Quick Start

```bash
# 1. Clone
git clone <repo-url> && cd zerointent

# 2. Run Cairo circuit tests
cd circuits && scarb test && cd ..

# 3. Start bridge server
cd server && npm install && cp .env.example .env
# Fill in STARKNET_RPC_URL, REGISTRY_CONTRACT_ADDRESS, DEPLOYER_PRIVATE_KEY, DEPLOYER_ADDRESS
npm run dev &

# 4. Start dashboard
cd frontend && npm install && npm run dev &

# 5. Build Android app (requires Android Studio + physical device)
# Open android/ in Android Studio, build & install
# Enable ZeroIntent Accessibility Service in Settings > Accessibility
# Open WhatsApp, reply to a message, watch the dashboard

# 6. Run E2E tests
node tests/e2e_test.js
```

See [docs/HOW_TO_RUN.md](docs/HOW_TO_RUN.md) for detailed setup instructions.

## Security Properties

| Property | How it's enforced |
|---|---|
| **Human-origin proof** | `onMotionEvent()` only fires on physical touch (OS-level guarantee). `PendingIntent.send()` does NOT generate a MotionEvent. |
| **Hardware binding** | EC P-256 key in TEE/StrongBox — private key never leaves secure hardware |
| **Replay prevention** | Nullifier = `Poseidon(commitment, device_key_hash, nonce)` — one-time use, checked on-chain |
| **Privacy** | Touch coordinates hidden via ZK range proof. Device identity hidden behind key hash. |
| **Tamper resistance** | Registry is append-only on Starknet — attestations cannot be deleted or modified |
| **DoS protection** | Rate limiting (10 req/min), multi-endpoint failover, local attestation queue |

## Honest Limitations

We believe in transparent research. These are the current limitations:

1. **No on-chain STARK proof verification.** The circuit produces commitments and nullifiers, but the contract accepts them without verifying a STARK proof. In production, a Stwo/Stone verifier contract would enforce this. The current architecture is designed to plug in the verifier when Starknet's native verification infrastructure matures.

2. **No hardware key attestation chain verification.** The bridge verifies the ECDSA signature but does not verify the Android Key Attestation certificate chain (which proves the key is truly hardware-backed). In production, the bridge would validate the chain up to Google's root CA.

3. **Bridge is a trust intermediary.** The bridge server holds the deployer key and posts transactions. In production, Android devices would post directly via Starknet Account Abstraction.

4. **ECDSA is verified in the bridge, not in the circuit.** The report proposes circuit-level ECDSA verification (CONSTRAINT 1). This is computationally expensive in Cairo and is a v2 feature.

5. **Semaphore anonymous replier layer is designed but not implemented.** The protocol design (report Section 5) for anonymous AI reply authorization exists but is not built in this prototype.

6. **Requires API 32+.** `onMotionEvent()` in AccessibilityService requires Android 12L or later. Older devices cannot generate attestations.

## Project Structure

```
zerointent/
├── android/           # Kotlin Android app (AccessibilityService + TEE)
├── circuits/          # Cairo ZK circuits (range proof, commitment, nullifier)
├── contracts/         # Starknet registry contract (Cairo)
├── server/            # TypeScript bridge server (Express)
├── frontend/          # React dashboard (Vite)
├── tests/             # E2E test suite + consistency tests
├── shared/            # Canonical specs (notification ID algorithm)
└── docs/              # Setup guides and deployment docs
```

## Research Contributions

1. **ZK Human-Origin Attestation for Mobile IPC** — First formalization of a cryptographic protocol proving human physical interaction as the origin of an IPC event, without revealing biometric or device identity data.

2. **Non-Membership Proof as Injection Detection** — Novel application of on-chain registry absence to detect silent message injection in messaging systems.

3. **Hardware TEE as ZK Circuit Witness** — Using Android's Trusted Execution Environment output as private witness data for zero-knowledge proof generation.

## Author

**Umesh Soni** — IIT Roorkee, CSE 

---

*Built for the intersection of mobile security and zero-knowledge cryptography.*
