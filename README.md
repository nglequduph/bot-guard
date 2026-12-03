# bot-guard

A **standalone** microservice that issues certificates to devices, once the device hardware has proven it is a real device running the genuine app.

It never sits in the traffic path. Customers hold our public key and verify at their own API Gateway.

This doc covers exactly three flows. Everything else gets decided later.

| Flow | When | Uses attestation | Leaves our network |
|---|---|---|---|
| **Enroll** | first time, or after key loss | ✅ | Android: **CA only** · iOS: CA + `attestKey()` from the app |
| **Renew** | background, once the cert has 6h left | ✅ Android · ⚠️ iOS assertion only | **CA only**, both platforms |
| **Send request** | every request | ❌ | ❌ goes straight to the customer |

Cert TTL is **24 hours**; the SDK renews in the background at **6 hours** remaining. Three things never change across renewals: `privEd`/`pubEd`, `sub`, `device_id`.

---

## 1. Android

### Enroll

```
   Mobile App                                  BotGuard (CA)
        │                                            │
   A1   │── request challenge ──────────────────────►│
        │◄── nonce, TTL 300s ────────────────────────│
        │                                            │
   A2   │──┐ generate Ed25519 keypair in software    │
        │  │ device_id = ANDROID_ID (SSAID)          │
        │◄─┘ chal_bind = H(nonce ‖ device_id ‖ pubEd)│
        │                                            │
   A3   │──┐ TEE creates temp key, signs attestation │
        │◄─┘ chain carries chal_bind — NO network    │
        │                                            │
   A4   │── enroll ─────────────────────────────────►│
        │                                            │──┐ verify chain to Google root — offline
        │                                            │  │ chal_bind matches?
        │                                            │  │ package + digest correct?
        │                                            │  │ CRL — read local cache
        │                                            │  │ trust
        │                                            │◄─┘ sub = H(device_id…)
        │                                            │
        │◄── cert: sub, pubEd, trust ────────────────│ ✅ signed with CA key
```

**Android enroll never leaves our network** — only two calls, both to our own CA. The attestation key is already inside the TEE; Google provisions it via [RKP](https://source.android.com/docs/core/ota/modular-system/remote-key-provisioning), independently of enroll.

How A3 works: [`setAttestationChallenge(chal_bind)`](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setAttestationChallenge(byte[])) at keygen time → `getCertificateChain()` returns the leaf (extension `1.3.6.1.4.1.11129.2.1.17` carries `chal_bind`, `sec`, `boot`, `locked`, `patch` — [full schema](https://source.android.com/docs/security/features/keystore/attestation#schema)) → intermediate → **Google root**. The challenge is frozen at keygen and cannot be changed afterwards.

Consequence: no quota, no rate limit, no dependency on anyone's uptime. Any enroll rate at peak is fine.

A4 sends five things:

| Field | What | Signed by |
|---|---|---|
| `nonce` | challenge from A1 | — |
| `device_id` | [SSAID](https://developer.android.com/reference/android/provider/Settings.Secure#ANDROID_ID). The server needs it to **recompute `chal_bind`** | — app-declared |
| `pubEd` | Ed25519 public key | — |
| `chain` | X.509 attestation chain | **the device TEE** |
| `pop` | `Ed25519_sign(privEd, "botguard-pop-v1" ‖ nonce)` | app |

The server recomputes `chal_bind` from the first three fields and compares it against `attestationChallenge` in the chain. Only on a match are `device_id` and `pubEd` provably what that device announced.

`pop` is a secondary layer — `pubEd` already sits under the TEE signature via `chal_bind`. It stays because it catches an SDK bug where `pubEd` does not match `privEd`; without it the cert is issued fine and then **every later request fails on the customer side**, silently and painfully.

The CA verifies entirely offline:

| Step | How |
|---|---|
| Verify chain | Google root CA pinned in the binary. Pure signature math, nobody is asked |
| CRL | [`android.googleapis.com/attestation/status`](https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status) is a static JSON file — cached locally, refreshed on a schedule. **Google being down must not block enroll** |
| Compute `trust`, `sub` | every input is already in the chain |

### Renew — cert expiry

**Identical to enroll except A2'** — reuse the existing `privEd` instead of generating one. The attestation key still has to be new, because the challenge is frozen at keygen and a fresh nonce cannot be injected into an old key.

```
   Mobile App                                  BotGuard (CA)
        │                                            │
   A1'  │── request renew challenge ────────────────►│
        │◄── nonce, TTL 300s ────────────────────────│
        │                                            │
   A2'  │──┐ reuse existing privEd — NO new keypair  │
        │◄─┘ chal_bind = H(nonce ‖ device_id ‖ pubEd)│
        │                                            │
   A3'  │──┐ TEE creates a NEW temp key, signs it    │
        │◄─┘ new chain, new chal_bind                │
        │                                            │
   A4'  │── renew ──────────────────────────────────►│
        │                                            │──┐ verify exactly as A4
        │                                            │  │ device_id belongs to the enrolled device?
        │                                            │◄─┘ trust RECOMPUTED
        │◄── new cert: same sub, same pubEd ─────────│
```

### Trust level — Android only

At A4 and A4' the CA reads device state from **data signed by the TEE**, not from anything the app claims. Three discrete levels rather than a 0–100 score — so a demotion can always be explained.

| `trust` | Condition |
|---|---|
| `high` | `sec ∈ {tee, strongbox}` + `boot: green` + `locked: true` + `attestationApplicationId` matches |
| `medium` | hardware-backed but `boot: yellow`, or old keymaster with no boot field |
| `low` | `boot: orange/red`, `locked: false`, or `sec: software` |

The specific cause travels in [`reasons`](#reasons).

Short names in this doc ↔ real names in [RootOfTrust](https://source.android.com/docs/security/features/keystore/attestation#schema):

| Doc | ASN.1 field | Source |
|---|---|---|
| `sec` | `attestationSecurityLevel` | [schema](https://source.android.com/docs/security/features/keystore/attestation#schema) |
| `boot` | `verifiedBootState` — `Verified` / `SelfSigned` / `Unverified` / `Failed` | [verified boot](https://source.android.com/docs/security/features/verifiedboot) |
| `locked` | `deviceLocked` — is the bootloader still locked | [schema](https://source.android.com/docs/security/features/keystore/attestation#schema) |
| `patch` | `osPatchLevel` | [schema](https://source.android.com/docs/security/features/keystore/attestation#schema) |

**Catches a device rooted *after* enroll.** Every renewal is a fresh measurement; the maximum exposure window equals the cert TTL. That is why the TTL is 24h and not a month.

### Stolen attestation key

The only attack that breaks the chain: someone extracts the attestation key from a real TEE and **mints chains on a server** — `boot: green`, any `device_id` they like, no phone involved. Every fabricated `device_id` is a new `sub` at zero cost, which is a total break.

The v1 defence is **CRL**, and nothing else — it only catches keys Google already knows are leaked:

| | |
|---|---|
| Source | [`android.googleapis.com/attestation/status`](https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status) — static JSON, cached locally, refreshed in the background |
| Matching | by **serial number**, against **every cert in the chain except the root** |
| On a CRL hit | **demote to `trust: low`** and add a code to `reasons`. The cert is still issued |
| Google down | serve the stale cache, **never block enroll** |

Enroll is not refused: one CRL entry is a **batch key**, and behind it sit hundreds of thousands of real devices. Blocking them all punishes users for an OEM's mistake. Demotion is enough — a leaked key only ever produces `low` certs, which are useless for Sybil.

The reason must be recorded, though, because the cert now contradicts itself: `boot: green`, `locked: true`, `sec: tee`, yet `trust: low`. A customer who skips `trust` and reads the raw fields would be misled. The cause travels in [`reasons`](#reasons).

---

## 2. iOS

API: [`DCAppAttestService`](https://developer.apple.com/documentation/devicecheck/dcappattestservice).

### Enroll

```
   Mobile App                                  BotGuard (CA)                Apple
        │                                            │                        │
   I1   │── request challenge ──────────────────────►│                        │
        │◄── nonce, TTL 300s ────────────────────────│                        │
        │                                            │                        │
   I2   │──┐ generate Ed25519 keypair in software    │                        │
        │  │ device_id = IDFV, kept in Keychain      │                        │
        │◄─┘ chal_bind = H(nonce ‖ device_id ‖ pubEd)│                        │
        │                                            │                        │
   I3   │──┐ generateKey() → keyId                   │                        │
        │◄─┘ app does NOT know its own pubkey        │                        │
        │                                            │                        │
   I4   │── attestKey(keyId, chal_bind) ─────────────────────────────────────►│
        │◄── attestation CBOR: x5c, receipt, authData ────────────────────────│
        │                                            │                        │
   I5   │── enroll ─────────────────────────────────►│                        │
        │                                            │──┐ verify x5c to Apple │
        │                                            │  │ root — offline      │
        │                                            │  │ OID …8.2 == nonce?  │
        │                                            │  │ SHA256(pub)==keyId? │
        │                                            │  │ rpIdHash == App ID? │
        │                                            │  │ counter == 0?       │
        │                                            │◄─┘ sub = H(device_id…) │
        │                                            │                        │
        │◄── cert: sub, pubEd ───────────────────────│ ✅ signed with CA key  │
```

Source flow: [Establishing your app's integrity](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity). Four differences from Android:

| | Android | iOS |
|---|---|---|
| Attestation hits the network | ❌ local | ✅ `attestKey()` calls Apple's server |
| Attestations allowed | unlimited | **once per install.** Apple counts them and treats a high count as fraud signal |
| Root/jailbreak signal | `boot` + `locked` signed by the TEE | **nothing at all** |
| Stable `device_id` | SSAID, provided by the OS | IDFV + Keychain, held by the app |

**iOS certs carry no `trust` and no `reasons`.** With no verified boot and no jailbreak signal there is nothing to grade, and a constant field carries no information. [Trust level](#trust-level--android-only) is an Android-only concept; on iOS the customer branches on `plat` instead.

I5 sends five things:

| Field | What | Signed by |
|---|---|---|
| `nonce` | challenge from I1 | — |
| `device_id` | IDFV read from the Keychain | — app-declared |
| `pubEd` | Ed25519 public key | — |
| `keyId` | the string `generateKey()` returned | — |
| `attestation` | CBOR object from `attestKey()`: `x5c`, `receipt`, `authData` | **Apple** |
| `pop` | `Ed25519_sign(privEd, "botguard-pop-v1" ‖ nonce)` | app |

`pop` is here for the same reason as on Android: Apple's signature proves the device *announced* this `pubEd`, not that the app actually holds the matching `privEd`. Without it a mismatched keypair still gets a cert, and every later request fails silently on the customer side.

The server never receives `chal_bind` — it rebuilds it from the first three fields and compares against the credCert extension:

```
chal_bind    = H(nonce ‖ device_id ‖ pubEd)
nonce_apple  = SHA256(authData ‖ chal_bind)
compare with OID 1.2.840.113635.100.8.2 in credCert
```

A match means Apple has signed off that **this device, this app, announced this `device_id` and this `pubEd`**. Two checks remain, using `keyId` and `rpIdHash`: `SHA256(pubkey in credCert) == keyId`, and `SHA256(App ID) == rpIdHash`.

**I5 does not call Apple.** `x5c` verification is offline against the [Apple root CA](https://www.apple.com/certificateauthority/private/), pinned exactly like the Google one. The six verification steps follow [Apple's specified order](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server). The only outbound call in the whole flow is `attestKey()` at I4, and the **app** makes it.

**`device_id` on iOS** — Apple hands out no device identifier, so the SDK builds one:

```
read Keychain  →  found     → use it
               →  not found → read identifierForVendor, write it to the Keychain
```

| Constraint | |
|---|---|
| The Keychain item must be [`…ThisDeviceOnly`](https://developer.apple.com/documentation/security/ksecattraccessibleafterfirstunlockthisdeviceonly) | Otherwise it rides a backup onto a new device → **two physical devices sharing one `sub`** |
| [IDFV](https://developer.apple.com/documentation/uikit/uidevice/identifierforvendor) is only a seed | It changes by itself once the user deletes every app from that vendor and reinstalls. The Keychain is the real source |
| Nothing in the Keychain → mint a new one, **silently** | Keychain items surviving app deletion is **undocumented behaviour** — Apple tried changing it in the iOS 10.3 beta and rolled back |

The resulting lifecycle matches SSAID: survives uninstall/reinstall, changes on factory reset, changes when restored onto a new device.

`generateKey()` **always mints a new key** on every call; there is no API to fetch an old one. Call it once per install and persist the `keyId`:

| | `generateKey` | `attestKey` | `generateAssertion` |
|---|---|---|---|
| First enroll | ✅ | ✅ | — |
| **Renew** | ❌ | ❌ | ✅ |
| Re-enroll after `invalidKey` | ✅ | ✅ | — |

**An iOS app does not know its own public key** — [`generateKey()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/generatekey(completionhandler:)) returns only a `keyId`. The public key surfaces only server-side, inside credCert. So the iOS enroll payload is not a CSR; the server extracts the pubkey from the chain itself.

### Renew — re-attestation is impossible

[`attestKey()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/attestkey(_:clientdatahash:completionhandler:)) may be called once per install. Renew uses [`generateAssertion()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/generateassertion(_:clientdatahash:completionhandler:)) instead — **unlimited calls, runs locally, never contacts Apple**.

```
   Mobile App                                  BotGuard (CA)
        │                                            │
   I1'  │── request renew challenge ────────────────►│
        │◄── nonce ──────────────────────────────────│
        │                                            │
   I2'  │──┐ chal_bind = H(nonce ‖ device_id ‖ pubEd)│
        │  │ generateAssertion(keyId, chal_bind)     │
        │◄─┘ Secure Enclave signs — NO network       │
        │                                            │
   I3'  │── renew: assertion, keyId ────────────────►│
        │                                            │──┐ verify with pubkey stored at enroll
        │                                            │  │ chal_bind matches?
        │                                            │◄─┘ counter > previous?
        │◄── new cert: same sub, same pubEd ─────────│
```

An assertion is a signature and nothing more. `clientDataHash` is 32 bytes of our choosing — that is where `chal_bind` goes:

```
authenticatorData = rpIdHash(32) ‖ flags(1) ‖ counter(4, big-endian)
signature         = ECDSA-P256-SHA256 over SHA256(authenticatorData ‖ clientDataHash)
```

It is signed by the very key `generateKey()` minted and `attestKey()` attested, so the CA verifies it with the public key it pulled from credCert at enroll — Apple is never consulted again.

An assertion buys two things, and notably not a third:

| | Yes | Note |
|---|---|---|
| The App Attest key is still on this device | ✅ | A stolen `privEd` on a VPS is dead within 24h |
| The sign counter keeps climbing | ✅ | The CA keeps state per `keyId`. Cheap — it already has a DB |
| Fresh device-health signal | ❌ | Apple signs nothing about the device. There is nothing to grade, hence no `trust` on iOS |

**Freshness cannot be bought by periodically attesting a new key.** `generateKey()` can be called repeatedly, but Apple rate-limits `attestKey()` and counts attested keys as a fraud signal. Dead end, do not revisit.

Renewal differs sharply between the platforms:

| | Android | iOS |
|---|---|---|
| Operation | new TEE key + attest | `generateAssertion()` |
| Calls Apple/Google | ❌ fully local | ❌ fully local |
| Quota | none | none |
| `trust` recomputed | ✅ | — no `trust` field |
| Catches mid-life rooting | ✅ within 24h | ❌ never |

---

## 3. Re-enroll — key loss

Different from renew: this is **attestation key loss**, not cert expiry. The full enroll flow runs again, silently, with no error shown to the user.

| Case | Platform | Handling |
|---|---|---|
| Uninstall then reinstall | Android | [keystore](https://source.android.com/docs/security/features/keystore) `clear_uid()` wipes the key. Enroll again, **`sub` is unchanged** because SSAID survives |
| `DCError.invalidKey` after an app version bump | iOS | `generateKey()` + `attestKey()` again. **`sub` is unchanged** because `device_id` is still in the Keychain |
| Restored onto a new device from backup | iOS | `keyId` rides the backup but the private key does not migrate → `invalidKey`. `device_id` is gone too → new `sub` |
| Factory reset | both | New `sub`. Intentional — this is the only clean-slate path |

Three hard constraints for the iOS SDK:

- **Store `keyId` somewhere backups cannot reach** (`NSURLIsExcludedFromBackupKey`, or keychain `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`). Otherwise every device upgrade creates a class of broken users.
- **Catch the failure at signing time, not at key-read time.** A Keychain item existing does not mean the key is usable.
- Use `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` so background renewal still works while the device is locked.

---

## 4. Send request

**BotGuard is not here. Neither is the hardware.**

```
   Mobile App                                  Customer API Gateway
        │                                            │
        │── request + cert + Ed25519 signature ─────►│
        │                                            │ 1. verify cert with
        │                                            │    BotGuard pubkey
        │                                            │ 2. exp not passed?
        │                                            │ 3. ts within ±60s?
        │                                            │ 4. verify sig with
        │                                            │    cnf.jwk from cert
        │                                            │ 5. policy on sub
        │◄── response ───────────────────────────────│ ✅ allowed
```

The app attaches to every request:

```
X-BotGuard-Cert: <JWS compact>
X-BotGuard-TS:   1786435612
X-BotGuard-Sig:  <Ed25519, 64 bytes, base64url>
```

The signature covers a canonical string, fixed and minimal:

```
<method> ‖ "\n" ‖ <path + query> ‖ "\n" ‖ <ts> ‖ "\n" ‖ SHA256(body)
```

Steps 1–4 are two Ed25519 verifications and one clock comparison: no network, no DB, no state. Step 5 is the customer's business logic — the only state anywhere in the system is their own table of "which `sub` already claimed a slot".

**AWS note:** a REQUEST-type Lambda authorizer **does not receive the body**. Verify inside the handler instead, where the body is available.

We host `/.well-known/jwks.json` so customers can follow CA key rotation without redeploying.

---

## Cert

JWS compact, [EdDSA](https://datatracker.ietf.org/doc/html/rfc8037). Not X.509 — customers should not have to pull in an ASN.1 library just to read a handful of fields.

```json
{
  "iss": "https://botguard.example.com",
  "sub": "dev_7QJ8M2XKPB4NRZ3TFH0V5W6YEC",
  "aud": "com.customer.app",
  "iat": 1786435200,
  "exp": 1786521600,

  "cnf": { "jwk": { "kty":"OKP","crv":"Ed25519","x":"..." } },

  "plat":  "android",
  "trust": "high",
  "reasons": ["ok"],
  "sec":   "tee",
  "boot":  "green",
  "locked": true,
  "patch": "2026-07-05"
}
```

`cnf.jwk` is `pubEd` — this is what separates the cert from a bearer token: holding the cert without `privEd` signs nothing.

Every other field comes from manufacturer-signed data, **except `sub`**, which derives from the app-declared `device_id`.

`plat: ios` is markedly poorer. Apple signs no device information at all, so the iOS cert drops `trust`, `reasons`, `boot`, `locked`, and `patch` entirely:

```json
{
  "iss": "https://botguard.example.com",
  "sub": "dev_7QJ8M2XKPB4NRZ3TFH0V5W6YEC",
  "aud": "com.customer.app",
  "iat": 1786435200,
  "exp": 1786521600,

  "cnf": { "jwk": { "kty":"OKP","crv":"Ed25519","x":"..." } },

  "plat": "ios",
  "sec":  "secure_enclave"
}
```

**Customers must branch on `plat`.** A policy written as `trust !== "low"` passes every iOS cert by accident, because the field is absent rather than low.

### `sub`

A hash of `device_id` + `app_id`. Customers use it to identify **which device, in which app**.

`device_id` is [SSAID](https://developer.android.com/reference/android/provider/Settings.Secure#ANDROID_ID) on Android, and the Keychain-held IDFV on iOS.

Three things **change `sub`**; the last one is an operational trap:

| | Effect | Handling |
|---|---|---|
| Factory reset | that device gets a new `sub` | Intentional. The only clean-slate path |
| Dual-app / secondary user | an extra `sub` appears | ⚠️ **Unsolved.** SSAID is additionally scoped by Android user. iOS is immune, having no multi-user |
| **Rotating the APK signing key** | **every device gets a new `sub`** | SSAID is scoped by *app-signing key*, not by package. Treat it as resetting the entire user base |

### `reasons`

`trust` states the **level**; `reasons` states **why**. Always present, always an array — a device can fail several ways at once.

```json
{ "trust": "high",   "reasons": ["ok"] }
{ "trust": "low",    "reasons": ["bootloader_unlocked", "key_revoked"] }
```

The full code list is settled in the implementation, not here. Three rules for customers parsing it:

| | |
|---|---|
| Codes are a **stable enum** | snake_case, append-only, an existing code never changes meaning |
| An unknown code is **adverse** | Never ignore it. A new code is always a newly detected bad signal |
| `trust` summarises `reasons` | A customer who wants to decide for themselves can read `reasons` and ignore `trust` |

## Docs

| File | Covers |
|---|---|
| [docs/01-attestation-and-key-origin.md](docs/01-attestation-and-key-origin.md) | Where Android and iOS keys live, whether the server can tell, attestation quotas |

## Glossary

| Term | Meaning |
|---|---|
| **Enroll** | Registering a device and issuing its first cert. Once per app install |
| **Renew** | Requesting a new cert as the old one nears expiry. Keeps `privEd` and `sub` |
| **Re-enroll** | Running enroll again after attestation key loss, not after cert expiry |
| **Attestation** | Evidence signed by Apple/Google that a real device running the genuine app announced `pubEd` |
| **Assertion** | iOS. A Secure Enclave signature proving the App Attest key still exists. Unlimited calls |
| **Freshness** | Attestation that was *just produced*, not a replayed old one — guaranteed by binding our challenge into it |
| **`pubEd` / `privEd`** | The Ed25519 keypair the app generates in software and holds. Signs every request |
| **Device Certificate** | A JWS signed by our CA carrying `sub`, `pubEd`, trust level, and expiry. "Cert" by role, not by X.509 format |
| **`sub`** | The device identity. A hash of `device_id` + `app_id`. One device, one `sub`, regardless of how many key copies exist |
| **Trust level** | `high` / `medium` / `low`, derived from security level plus verified boot in the chain. **Android only** — the field is absent on iOS |
| **Sybil** | One person creating many identities. The primary threat this product exists to stop |
