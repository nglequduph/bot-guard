# Enroll

First launch, or after key loss: the device creates its key, the hardware attests it, and BotGuard (CA) issues the first cert. The approach is in [README](../README.md#the-approach).

**⚠️ Open: this page describes the device key without `bio`. How `bio` changes §1, enroll and renew is not specified.**

## 1. Device key

A P-256 key signs every request to a protected endpoint. It is generated inside the TEE (Android) or the Secure Enclave (iOS), and its private half `priv_dev` never leaves it ([Android](https://developer.android.com/privacy-and-security/keystore#ExtractionPrevention), [iOS](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#overview)); the cert carries the public half `pub_dev`. An attacker who controls the phone can still **use** the key there, not copy it ([source](https://developer.android.com/privacy-and-security/keystore#ExtractionPrevention)).

| Setting | Value | Why |
|---|---|---|
| Curve | P-256 | The Secure Enclave "works only with NIST P-256 elliptic curve keys" ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#overview)), so both platforms use it |
| Android location | TEE, not StrongBox | StrongBox "is slower, more resource-constrained, and supports fewer concurrent operations" ([source](https://developer.android.com/privacy-and-security/keystore#use_strongbox_keymint)) |
| User authentication | none | Otherwise every protected request prompts the user. None is the default: "the key is authorized to be used regardless of whether the user has been authenticated" ([source](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationRequired(boolean))) |
| Usable while locked | yes | Background renewal. Android: no [`setUnlockedDeviceRequired`](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUnlockedDeviceRequired(boolean)). iOS: `…AfterFirstUnlockThisDeviceOnly`, because the unlocked-only option is preferred "unless your app operates in the background" ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#Specify-access-control)) |
| Signature count | unlimited | Android caps it only if [`setMaxUsageCount`](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setMaxUsageCount(int)) is set; we never set it |

⚠️ iOS: on a phone without a Secure Enclave, whether creating the key fails or falls back to software is not stated. Check [`SecureEnclave.isAvailable`](https://developer.apple.com/documentation/cryptokit/secureenclave/isavailable) first; measure on the simulator.

### `bio`

Optional: every signature needs a fingerprint or face. The secure hardware checks it on Android, not the app ([source](https://developer.android.com/privacy-and-security/keystore#UserAuthentication)); on iOS Apple says only "the system" does ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#Specify-access-control)).

| Condition | Android | iOS |
|---|---|---|
| No screen lock | creation fails ([source](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationRequired(boolean))) | ⚠️ not stated |
| No fingerprint or face enrolled | creation fails ([source](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationRequired(boolean))) | one must be enrolled ([source](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset)) |
| Only a weak (Class 2) biometric | it cannot unlock the key ([source](https://source.android.com/docs/security/features/biometric/measure#biometric-classes)) | — |
| Screen lock turned off later | key dies for good ([source](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationRequired(boolean))) | ⚠️ not stated |
| A fingerprint or face added, or all removed | key dies ([source](https://developer.android.com/privacy-and-security/keystore#UserAuthentication)) | key dies with `biometryCurrentSet` ([source](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset)) |
| BotGuard can verify `bio` | ✅ from the attestation ([source](https://source.android.com/docs/security/features/keystore/attestation#authorizationlist-fields)) | ❌ as declared by our SDK |

⚠️ Android: the attestation does not show whether the key dies when biometrics change ([schema](https://source.android.com/docs/security/features/keystore/attestation#schema)), nor is it stated what a face-only phone reports as its unlock method. Dump an attestation from a face-only phone.

## 2. Android

```
   Mobile App                                  BotGuard (CA)
        │                                            │
   A1   │── request challenge ──────────────────────►│
        │◄── nonce, TTL 300s ────────────────────────│
        │                                            │
   A2   │──┐ device_id = ANDROID_ID (SSAID)          │
        │◄─┘ chal_bind = H(nonce ‖ device_id)        │
        │                                            │
   A3   │──┐ TEE generates the device key (P-256)    │
        │  │ attestation chain carries chal_bind     │
        │◄─┘ priv_dev stays in TEE — NO network      │
        │                                            │
   A4   │── enroll ─────────────────────────────────►│
        │                                            │──┐ verify chain to Google root — offline
        │                                            │  │ chal_bind matches?
        │                                            │  │ package + digest correct?
        │                                            │  │ leaf key: P-256, sign-only, no user auth?
        │                                            │  │ CRL — read local cache
        │                                            │  │ trust
        │                                            │◄─┘ sub = H(device_id…)
        │                                            │
        │◄── cert: sub, pub_dev, trust ──────────────│ ✅ signed with CA key
```

**Android enroll never leaves our network** — only two calls, both to our own CA. The attestation key is already inside the TEE; Google provisions it via [RKP](https://source.android.com/docs/core/ota/modular-system/remote-key-provisioning), independently of enroll. The phone refills these keys about once a day, only when online; if it runs out, key creation waits for the refill ([source](https://android.googlesource.com/platform/packages/apps/RemoteProvisioner/+/refs/heads/main/README.md)). ⚠️ What happens when it runs out while offline is not stated, nor whether Android 14+, where provisioning [moved into an updatable module](https://source.android.com/docs/core/ota/modular-system/remote-key-provisioning#motivation), behaves the same. Measure: create keys repeatedly on an offline Android 13 and 14 phone.

How A3 works: the device key is generated with [`setAttestationChallenge(chal_bind)`](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setAttestationChallenge(byte[])), so "the public key certificate for this key pair will contain an extension that describes the details of the key's configuration and authorizations, including the attestationChallenge value". `getCertificateChain()` returns that leaf (extension `1.3.6.1.4.1.11129.2.1.17` carries `chal_bind`, `sec`, `boot`, `locked`, `patch` — [full schema](https://source.android.com/docs/security/features/keystore/attestation#schema)) → intermediate → **Google root**. The challenge is frozen at keygen and cannot be changed afterwards.

**The attested key and the signing key are the same key.** `pub_dev` is read from the TEE-signed leaf, never from anything the app claims.

Consequence: no quota, no rate limit, no dependency on anyone's uptime. Any enroll rate at peak is fine.

A4 sends four things:

| Field | What | Signed by |
|---|---|---|
| `nonce` | challenge from A1 | — |
| `device_id` | [SSAID](https://developer.android.com/reference/android/provider/Settings.Secure#ANDROID_ID). The server needs it to **recompute `chal_bind`** | — app-declared |
| `chain` | X.509 attestation chain. Its leaf holds `pub_dev` | **the device TEE** |
| `pop` | `ECDSA_sign(priv_dev, "botguard-pop-v1" ‖ nonce)` | the device key |

The server recomputes `chal_bind` from the first two fields and compares it against `attestationChallenge` in the chain. Only on a match is `device_id` provably what that device announced.

`pop` catches an SDK bug where the chain comes from one Keystore alias and requests are signed with another, a risk renewal's key swap adds. Without it the cert is issued fine and then **every later request fails at the backend**, silently and painfully.

The CA verifies entirely offline:

| Step | How |
|---|---|
| Verify chain | Both of [Google's root CAs](https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate) pinned in the binary. Pure signature math, nobody is asked |
| Leaf key | P-256, sign purpose, `noAuthRequired` — read from the [AuthorizationList](https://source.android.com/docs/security/features/keystore/attestation#authorizationlist-fields) |
| CRL | [`android.googleapis.com/attestation/status`](https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status) is a static JSON file — cached locally, refreshed on a schedule. **Google being down must not block enroll** |
| Compute `trust`, `sub` | every input is already in the chain |

### Trust level — Android only

At A4 and at every renewal ([docs/02 §1](02-renew.md#1-android)) the CA reads device state from **data signed by the TEE**, not from anything the app claims. Three discrete levels rather than a 0–100 score — so a demotion can always be explained.

| `trust` | Condition |
|---|---|
| `high` | `sec ∈ {tee, strongbox}` + `boot: green` + `locked: true` + `attestationApplicationId` matches |
| `medium` | hardware-backed but `boot: yellow`, or old keymaster with no boot field |
| `low` | `boot: orange/red`, `locked: false`, or `sec: software` |

`sec` is the security level of the device key itself, because the device key is the attested key.

The specific cause travels in [`reasons`](04-cert.md#reasons).

Short names in this doc ↔ real names in [RootOfTrust](https://source.android.com/docs/security/features/keystore/attestation#schema):

| Doc | ASN.1 field | Source |
|---|---|---|
| `sec` | `attestationSecurityLevel` | [schema](https://source.android.com/docs/security/features/keystore/attestation#schema) |
| `boot` | `verifiedBootState` — `Verified` / `SelfSigned` / `Unverified` / `Failed` | [verified boot](https://source.android.com/docs/security/features/verifiedboot) |
| `locked` | `deviceLocked` — is the bootloader still locked | [schema](https://source.android.com/docs/security/features/keystore/attestation#schema) |
| `patch` | `osPatchLevel` | [schema](https://source.android.com/docs/security/features/keystore/attestation#schema) |

**Catches a device rooted *after* enroll.** Every renewal is a fresh measurement; the maximum exposure window equals the cert TTL. That is why the TTL is 24h and not a month.

### Stolen attestation key

The only attack that breaks the chain: someone extracts the attestation key from a real TEE and **mints chains on a server** — `boot: green`, any `device_id` they like, a software key presented as a TEE key, no phone involved. Every fabricated `device_id` is a new `sub` and every key is one a script can use: a total break of both threats.

The v1 defence is **CRL**, and nothing else — it only catches keys Google already knows are leaked:

| | |
|---|---|
| Source | [`android.googleapis.com/attestation/status`](https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status) — static JSON, cached locally, refreshed in the background |
| Matching | by **serial number**, against **every cert in the chain except the root** |
| On a CRL hit | **demote to `trust: low`** and add a code to `reasons`. The cert is still issued |
| Google down | serve the stale cache, **never block enroll** |

Enroll is not refused: one CRL entry is a **batch key**, and behind it sit hundreds of thousands of real devices. Blocking them all punishes users for an OEM's mistake. Demotion is enough — a leaked key only ever produces `low` certs, which any backend policy rejecting `low` ignores.

The reason must be recorded, though, because the cert now contradicts itself: `boot: green`, `locked: true`, `sec: tee`, yet `trust: low`. A backend that skips `trust` and reads the raw fields would be misled. The cause travels in [`reasons`](04-cert.md#reasons).

## 3. iOS

API: [`DCAppAttestService`](https://developer.apple.com/documentation/devicecheck/dcappattestservice).

iOS uses two keys: Apple attests only the App Attest key, and that key signs only assertions.

| | Device key | App Attest key |
|---|---|---|
| Created by | the Secure Enclave, P-256 | [`generateKey()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/generatekey(completionhandler:)) |
| Signs | every protected request, and `pop` | the attestation at enroll, assertions at renew |
| In the cert | ✅ `cnf.jwk` | ❌ |
| Attested by Apple | ⚠️ indirectly: Apple signs that the genuine app announced `pub_dev` (I4) | ✅ |

Requests are not signed with the App Attest key: `DCAppAttestService` signs only through `generateAssertion()`, whose output the backend would have to parse and whose counter needs state there.

**That `pub_dev` lives in the Secure Enclave rests on our SDK's code, not on anything Apple signs.**

```
   Mobile App                                  BotGuard (CA)                Apple
        │                                            │                        │
   I1   │── request challenge ──────────────────────►│                        │
        │◄── nonce, TTL 300s ────────────────────────│                        │
        │                                            │                        │
   I2   │──┐ Secure Enclave generates the device     │                        │
        │  │ key (P-256) → pub_dev                   │                        │
        │  │ device_id = IDFV, kept in Keychain      │                        │
        │◄─┘ chal_bind = H(nonce‖device_id‖pub_dev)  │                        │
        │                                            │                        │
   I3   │──┐ generateKey() → keyId                   │                        │
        │◄─┘ App Attest key, separate from priv_dev  │                        │
        │                                            │                        │
   I4   │── attestKey(keyId, chal_bind) ─────────────────────────────────────►│
        │◄── attestation (CBOR): x5c, receipt ────────────────────────────────│
        │                                            │                        │
   I5   │── enroll ─────────────────────────────────►│                        │
        │                                            │──┐ verify x5c to Apple │
        │                                            │  │ root — offline      │
        │                                            │  │ OID …8.2 == nonce?  │
        │                                            │  │ SHA256(pub)==keyId? │
        │                                            │  │ rpIdHash == App ID? │
        │                                            │  │ counter == 0?       │
        │                                            │  │ pop valid?          │
        │                                            │◄─┘ sub = H(device_id…) │
        │                                            │                        │
        │◄── cert: sub, pub_dev ─────────────────────│ ✅ signed with CA key  │
```

Source flow: [Establishing your app's integrity](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity). Five differences from Android:

| | Android | iOS |
|---|---|---|
| Attestation hits the network | ❌ local | ✅ `attestKey()` calls Apple's server |
| Attestations allowed | ⚠️ no quota documented | meant to run "once per user per device"; under 100 per second across all installs; roll out to at most 10 million users per day ([source](https://developer.apple.com/documentation/devicecheck/preparing-to-use-the-app-attest-service#Onboard-users-gradually)); every attested key raises Apple's fraud metric ([source](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk#Interpret-the-metric)) |
| Root/jailbreak signal | `boot` + `locked` signed by the TEE | **nothing at all**; an attacker who modifies iOS "might bypass restrictions" ([source](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk#overview)) |
| Stable `device_id` | SSAID, provided by the OS | IDFV + Keychain, held by the app |
| Phone without support | no secure hardware → chain not rooted at Google ([source](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setAttestationChallenge(byte[]))) → enroll fails | App Attest unavailable on Mac and in most app extensions ([source](https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported)); there the server cannot require it ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Check-for-availability)). ⚠️ Handling not specified |

**iOS certs carry no `trust` and no `reasons`.** With no verified boot and no jailbreak signal there is nothing to grade, and a constant field carries no information. [Trust level](#trust-level--android-only) is an Android-only concept; on iOS the backend branches on `plat` instead.

I5 sends six things:

| Field | What | Signed by |
|---|---|---|
| `nonce` | challenge from I1 | — |
| `device_id` | IDFV read from the Keychain | — app-declared |
| `pub_dev` | device key public key | — |
| `keyId` | the string `generateKey()` returned | — |
| `attestation` | CBOR object from `attestKey()`: `x5c`, `receipt`, `authData` | **Apple** |
| `pop` | `ECDSA_sign(priv_dev, "botguard-pop-v1" ‖ nonce)` | the device key |

`pop` is here because Apple's signature proves the app *announced* this `pub_dev`, not that it holds the matching `priv_dev`. Without it a mismatched key still gets a cert, and every later request fails silently at the backend.

The server never receives `chal_bind` — it rebuilds it from the first three fields and compares against the credCert extension:

```
chal_bind    = H(nonce ‖ device_id ‖ pub_dev)
nonce_apple  = SHA256(authData ‖ chal_bind)
compare with OID 1.2.840.113635.100.8.2 in credCert
```

A match means Apple has signed off that **this device, this app, announced this `device_id` and this `pub_dev`**. Two checks remain, using `keyId` and `rpIdHash`: `SHA256(pubkey in credCert) == keyId`, and `SHA256(App ID) == rpIdHash`.

**I5 does not call Apple.** `x5c` verification is offline against the [Apple root CA](https://www.apple.com/certificateauthority/private/), pinned exactly like the Google one. The six verification steps follow [Apple's specified order](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server). The only outbound call in the whole flow is `attestKey()` at I4, and the **app** makes it.

### `device_id` on iOS

Apple hands out no device identifier, so the SDK builds one:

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

### `keyId`

`generateKey()` **always mints a new key** on every call; there is no API to fetch an old one. Call it once per install and persist the `keyId`:

| | `generateKey` | `attestKey` | `generateAssertion` |
|---|---|---|---|
| First enroll | ✅ | ✅ | — |
| **Renew** | ❌ | ❌ | ✅ |
| Re-enroll | ✅ | ✅ | — |

**An iOS app does not know its App Attest public key** — `generateKey()` returns only a `keyId`. That public key surfaces only server-side, inside credCert, and the CA stores it for renewals.

## 4. Re-enroll — key loss

Different from [renew](02-renew.md): this is **key loss**, not cert expiry. The full enroll flow runs again, silently, with no error shown to the user.

| Case | Platform | Handling |
|---|---|---|
| Uninstall then reinstall | Android | [keystore](https://source.android.com/docs/security/features/keystore) `clear_uid()` wipes the device key. Enroll again, **`sub` is unchanged** because SSAID survives |
| Uninstall then reinstall | iOS | App Attest keys "don't survive app reinstallation" ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Start-over-on-reinstallation)). Enroll again. `sub` is unchanged only if the Keychain `device_id` survived, which is undocumented ([§`device_id` on iOS](#device_id-on-ios)) |
| [`DCError.invalidKey`](https://developer.apple.com/documentation/devicecheck/dcerror-swift.struct/invalidkey) | iOS | "The App Attest service rejects the key", or the key is used out of order. Enroll again |
| Restored onto a new device from backup | iOS | `keyId` rides the backup but neither private key migrates → `invalidKey`. `device_id` is gone too → new `sub` |
| Factory reset | both | New `sub`. Intentional — this is the only clean-slate path |

Three hard constraints for the iOS SDK:

- **Store `keyId` somewhere backups cannot reach** (`NSURLIsExcludedFromBackupKey`, or a keychain `…ThisDeviceOnly` item). Otherwise every device upgrade creates a class of broken users.
- **Catch the failure at signing time, not at key-read time.** A Keychain item existing does not mean the key is usable.
- Use `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` for the device key and `keyId`, so background renewal still works while the device is locked.
