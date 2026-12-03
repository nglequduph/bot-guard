# Attestation and key origin

What Android and iOS can prove to a server about a key the app creates: where the private key lives, whether a software key is detectable, and what limits attestation has. The enroll flows that use these mechanisms are in [README §1](../README.md#1-android) and [README §2](../README.md#2-ios).

## 1. Android

### Android key creation

Every property below is fixed when the key is generated and cannot be changed afterwards.

| Property | What it means | Source |
|---|---|---|
| Non-exportable | Signing runs in a system process, not in the app: "If the app's process is compromised, the attacker might be able to use the app's keys but can't extract their key material". When the key is also bound to the [TEE or StrongBox](#4-glossary) — only if that hardware supports the key's algorithm — even "If the Android OS is compromised … the attacker might be able to use any app's Android Keystore keys on the Android device, but it can't extract them from the device". **Usable on the device ≠ extractable** — rows 3 and 4 close that gap | [Keystore §Extraction prevention](https://developer.android.com/privacy-and-security/keystore#ExtractionPrevention) |
| [TEE](#4-glossary) or [StrongBox](#4-glossary) | Which secure hardware holds the key. StrongBox is opt-in and present only on some devices; it supports P-256 and key attestation, but is "slower, more resource-constrained"; "For most apps, StrongBox is not necessary" | [Keystore §StrongBox](https://developer.android.com/privacy-and-security/keystore#use_strongbox_keymint) |
| User auth on **every** use | "Each operation involving a specific key must be individually authorized by the user". The check runs in the [KeyMint TA](#4-glossary), not in the app. Per key, the app chooses "a strong biometric credential, a lock screen credential, or both types of credentials" | [Keystore §User authentication](https://developer.android.com/privacy-and-security/keystore#UserAuthentication), [Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationParameters(int,%20int)) |
| Invalidated when biometrics change | Only for a biometric-only key, one the PIN, pattern or password cannot unlock: "If a key only supports biometric credentials, the key is invalidated by default whenever new biometric enrollments are added", or "when all existing biometrics are deleted". This stops "an unauthorized person who obtains the password" from using the key "by enrolling their own biometric". Cost: "requiring some fallback procedure to authenticate the user and set up a new key" | [Keystore §User authentication](https://developer.android.com/privacy-and-security/keystore#UserAuthentication), [Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setInvalidatedByBiometricEnrollment(boolean)) |
| Attested | Keystore generates "an attestation certificate … for this key pair" with the server's [challenge](#4-glossary) inside, so the server can "verify that the key was created in response to a specific request". Whether the chain proves hardware: [§Android: hardware or software](#android-hardware-or-software) | [Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setAttestationChallenge(byte[])) |

Generation fails, or the key dies later:

| Condition | Effect | Source |
|---|---|---|
| No secure lock screen | Generation fails: "can only be generated if secure lock screen is set up" | [Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationRequired(boolean)) |
| Per-use key, no biometric enrolled | Generation fails: "at least one biometric must be enrolled". The page states this next to the older per-use mode, in which per-use keys "can only use biometric authentication"; keys that also accept the lock screen: next table | [Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationRequired(boolean)), [Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationValidityDurationSeconds(int)) |
| Device has only a Class 2 biometric | Class 2 "cannot integrate with Keystore (for example, to release app auth-bound keys)" | [Biometric classes](https://source.android.com/docs/security/features/biometric/measure#biometric-classes) |
| RKP attestation key pool empty | "Key generation is attempted, but fails due to no available attestation keys"; the call blocks until a provisioning step completes | [RemoteProvisioner README](https://android.googlesource.com/platform/packages/apps/RemoteProvisioner/+/refs/heads/main/README.md) |
| Lock screen disabled later | "irreversibly invalidated once the secure lock screen is disabled" | [Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationRequired(boolean)) |
| Biometric added, or all removed | A biometric-only key dies (one the PIN, pattern or password cannot unlock). A key the lock screen can also unlock survives. Why, and the cost: row **Invalidated when biometrics change** of the [first table](#android-key-creation) | [Keystore §User authentication](https://developer.android.com/privacy-and-security/keystore#UserAuthentication) |

Per-use key on a device with no biometric, or only a Class 2 one:

| Key accepts | Result | Source |
|---|---|---|
| Biometric only | ❌ Generation fails, previous table | |
| Lock screen credential, or both | ⚠️ Use is documented: a per-use key "requires the user to present either a biometric credential or a device credential each time". Lock-screen prompts "aren't supported on Android 10 (API level 29) and lower". Whether **generation** succeeds with no biometric enrolled is not stated, and the Builder sentence in row **Per-use key, no biometric enrolled** does not exclude these keys | [Biometric auth §Auth-per-use keys](https://developer.android.com/identity/sign-in/biometric-auth#auth-per-use-keys), [§Declare authentication types](https://developer.android.com/identity/sign-in/biometric-auth#declare-supported-authentication-types) |

**A key that accepts the lock screen can be used by anyone who knows the PIN, and is not invalidated when biometrics change.** The server sees which kind it got: [§3](#3-what-the-server-can-verify).

⚠️ Not stated: the exceptions thrown in the first two rows of the previous table, and whether a per-use key that accepts the lock screen generates with no biometric enrolled. Measure on Android 11+ devices with no lock screen, with no enrolled biometric, and with no biometric hardware.

### Android attestation limits

| | | Source |
|---|---|---|
| Per-app quota | ⚠️ **None documented.** The chain comes from Keystore at key generation; no per-attestation call to Google is documented | [Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setAttestationChallenge(byte[])) |
| Attestation keys | Provisioned over the air by Remote Key Provisioning, "mandated in Android 13.0". Certificates "valid for up to two months"; "each application receives a different attestation key" | [Android Developers Blog](https://android-developers.googleblog.com/2022/03/upgrading-android-attestation-remote.html) |
| Pool refill | Background job "once every ~24 hours"; "An active network connection is set as a prerequisite" | [RemoteProvisioner README](https://android.googlesource.com/platform/packages/apps/RemoteProvisioner/+/refs/heads/main/README.md) |
| Android 14+ | RKP moves into an updatable module | [RKP module §Motivation](https://source.android.com/docs/core/ota/modular-system/remote-key-provisioning#motivation) |

⚠️ What happens when the pool is empty **and** the device is offline is not stated. The README describes the pre-Android 14 app; whether the module keeps the same ~24h / blocking behaviour is not stated either. Measure: generate attested keys repeatedly on an offline Android 13 and Android 14 device.

### Android: hardware or software

`KeyInfo.getSecurityLevel()` ([API 31+](https://developer.android.com/reference/android/security/keystore/KeyInfo#getSecurityLevel())) reports the level on the device, but the server reads it only from the attestation chain: `attestationSecurityLevel` and `keyMintSecurityLevel` ([schema](https://source.android.com/docs/security/features/keystore/attestation#schema)).

| `SecurityLevel` | Meaning, per [AOSP](https://source.android.com/docs/security/features/keystore/attestation#securitylevel-values) |
|---|---|
| `Software (0)` | "Secure as long as the device's Android system complies with the Android Platform Security Model (that is, the device's bootloader is locked and the verifiedBootState is Verified)" |
| `TrustedEnvironment (1)` | "Secure as long as the TEE is not compromised" |
| `StrongBox (2)` | "Secure as long as StrongBox is not compromised" — "highly resistant to remote compromise and compromise by direct hardware attack" |

**The level is only believable when the chain ends at a Google root.** The root decides:

| Chain root | What Google says ([source](https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate)) |
|---|---|
| A Google root, no cert revoked | "Your key is in hardware that Google believes to be secure; and It has the properties described in the attestation certificate" |
| Software attestation root | "signed with a key hardcoded in Android source code. Because this signing key isn't a secret, the attestation might have been created by an attacker pretending to provide secure hardware" |
| Any other root | "Google does not make any claims about the security of the hardware" |

A device without secure hardware still returns a key and a chain — "Otherwise the chain will be rooted at an untrusted certificate" ([Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setAttestationChallenge(byte[]))). The hardcoded software key and its "Android Keystore Software Attestation Root" are in [`soft_attestation_cert.cpp`](https://android.googlesource.com/platform/system/keymaster/+/refs/heads/main/contexts/soft_attestation_cert.cpp).

So a software key is **detectable**, but a `Software` label proves nothing about the device: anyone can produce one.

**Google lists two roots; one "will begin signing attestation certificate chains on February 1, 2026".** Both must be trust anchors ([source](https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate)).

The chain also shows how the key may be used ([AuthorizationList](https://source.android.com/docs/security/features/keystore/attestation#authorizationlist-fields)). Meanings come from the KeyMint HAL [`Tag.aidl`](https://android.googlesource.com/platform/hardware/interfaces/+/refs/heads/main/security/keymint/aidl/android/hardware/security/keymint/Tag.aidl); all three are "Must be hardware-enforced":

| Field | Meaning |
|---|---|
| `noAuthRequired [503]` | "no authentication is required to use this key" |
| `userAuthType [504]` | "the types of user authenticators that may be used to authorize this key" — `PASSWORD = 1`, `FINGERPRINT = 2` ([enum](https://android.googlesource.com/platform/hardware/interfaces/+/refs/heads/main/security/keymint/aidl/android/hardware/security/keymint/HardwareAuthenticatorType.aidl)) |
| `authTimeout [505]` | "If Tag::USER_SECURE_ID is present and this tag is not, then the key requires authentication for every usage" |

| Gap | |
|---|---|
| ⚠️ `userSecureId [502]` is marked `# Non-attestation` in the schema | The server sees `authTimeout` missing, not the SID itself |
| ⚠️ No field for `setInvalidatedByBiometricEnrollment` in the schema | The server cannot verify that flag |
| ⚠️ Which bit a Class 3 face sensor sets in `userAuthType` | Not stated. Dump an attestation from a face-only Class 3 device |

### Play Integrity

A separate Google service. It attests the **app and device, not a key**: the verdict holds request, app, device, account and environment details ([format](https://developer.android.com/google/play/integrity/verdicts#returned-verdict-format)).

| | | Source |
|---|---|---|
| `MEETS_DEVICE_INTEGRITY` | Android 13+: "hardware-backed proof that the device bootloader is locked and the loaded Android OS is a certified device manufacturer image" | [Verdicts](https://developer.android.com/google/play/integrity/verdicts#device-integrity-field) |
| `MEETS_STRONG_INTEGRITY` | Android 13+: also "security updates in the last year". Android 12 and lower: "only requires hardware-backed proof of boot integrity" | [Verdicts](https://developer.android.com/google/play/integrity/verdicts#device-integrity-field) |
| Bind to one action | `requestHash`, "maximum length of 500 bytes", returned "inside the signed integrity response" | [Standard request](https://developer.android.com/google/play/integrity/standard#protect-requests) |
| Server side | Token decoded by calling `playintegrity.googleapis.com …:decodeIntegrityToken` | [Standard request](https://developer.android.com/google/play/integrity/standard#decrypt-and) |
| **Quota** | "By default, your app can make up to 10,000 total requests per day across all installs. You can request to increase your daily maximum" | [Overview](https://developer.android.com/google/play/integrity/overview#have-anti-abuse) |
| Unlinked Cloud project | Capped at 10,000 requests per day | [Quota limits](https://developer.android.com/google/play/integrity/quota-limits) |

## 2. iOS

### iOS key creation

iOS has two kinds of hardware key. **Only the App Attest key can be attested.**

| | App Attest key | Secure Enclave key |
|---|---|---|
| Create | [`generateKey()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/generatekey(completionhandler:)) | `SecKeyCreateRandomKey` + `kSecAttrTokenIDSecureEnclave`, or CryptoKit `SecureEnclave.P256` |
| Private key | "stores the associated private key in the Secure Enclave, from where … no process can ever directly read or modify it" ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Create-a-key-pair)) | "Not having a mechanism to transfer plain-text key data into or out of the Secure Enclave is fundamental to its security" ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#overview)) |
| Algorithm | ⚠️ not stated | "Works only with NIST P-256 elliptic curve keys" ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#overview)) |
| Biometric gate | ❌ `generateKey()` takes no access-control argument | ✅ `SecAccessControl` flags ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#Specify-access-control)) |
| Apple attestation | ✅ [`attestKey()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/attestkey(_:clientdatahash:completionhandler:)) | ❌ `attestKey()` only takes "a key that you previously generated with a call to the generateKey(completionHandler:) method" |
| Reinstall, device migration, backup restore | ❌ keys "don't survive" any of them ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Start-over-on-reinstallation)) | `…ThisDeviceOnly`: accessible "only on the device that created it" ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#Specify-access-control)). ⚠️ Reinstall not stated |
| Hardware | [`isSupported`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported) is `false` on Mac, including iOS apps on Apple silicon; most app extensions unsupported | "iOS devices with an A7 or later processor" ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#overview)); [`SecureEnclave.isAvailable`](https://developer.apple.com/documentation/cryptokit/secureenclave/isavailable) |

Biometric flags on a Secure Enclave key:

| Flag | Apple's wording |
|---|---|
| [`biometryCurrentSet`](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset) | "Touch ID must be available and enrolled with at least one finger, or Face ID available and enrolled. The item is invalidated if fingers are added or removed for Touch ID, or if the user re-enrolls for Face ID" |
| `biometryAny` | "make the key available only when the system can authenticate the user with Touch ID or Face ID (or a fallback passcode)" ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#Specify-access-control)) |

| Gap | |
|---|---|
| ⚠️ Who enforces the biometric check | The docs say "the system"; they do not state that the Secure Enclave itself enforces it |
| ⚠️ `SecureEnclave.P256` on a device with no Secure Enclave | Not stated whether it throws or falls back to software. Check `isAvailable` first; measure on the simulator |

### iOS attestation limits

| Call | Contacts Apple | Limit | Source |
|---|---|---|---|
| `attestKey()` | ✅ "accesses a remote Apple server" | "fewer than 100 request per second across all installations"; the threshold "may fluctuate dynamically". Rollout: "no more than 10 million users per day per app" | [Preparing §Onboard users gradually](https://developer.apple.com/documentation/devicecheck/preparing-to-use-the-app-attest-service#Onboard-users-gradually) |
| `attestKey()` fails with `serverUnavailable` | — | "retry attestation again using the same key and client data hash later" | [attestKey](https://developer.apple.com/documentation/devicecheck/dcappattestservice/attestkey(_:clientdatahash:completionhandler:)) |
| `generateAssertion()` | ⚠️ not stated | "There's no restriction on the number of assertions that you can make with a key" | [Establishing §Assert](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Assert-your-apps-validity-as-necessary) |
| Fraud metric | — | Receipt field 17: "the number of attested keys associated with a given device over the past 30 days". Every new key raises it | [Assessing fraud risk](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk#Interpret-the-metric) |

### iOS: hardware or software

| Key | Server can tell | How |
|---|---|---|
| App Attest key | ✅ always Secure Enclave | Apple attests "its origin on Apple hardware running an uncompromised version of your app" ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Certify-the-key-pairs-as-valid)); `x5c` verified to Apple's App Attest root ([source](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server#Verify-the-attestation)) |
| Secure Enclave key | ❌ no Apple-signed statement | Indirect only: an App Attest assertion carries `pub_dev` |

The indirect path uses Apple's documented assertion pattern — "combine the challenge with the server request to create a hash" ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Assert-your-apps-validity-as-necessary)):

```
   Mobile App                                  Server
        │                                            │
   I1   │── request challenge ──────────────────────►│
        │◄── challenge ──────────────────────────────│
        │                                            │
   I2   │──┐ SecureEnclave.P256 key → pub_dev        │
        │  │ generateAssertion(keyId,                │
        │  │   H(challenge ‖ pub_dev))               │
        │◄─┘ contacts Apple? ???                     │
        │                                            │
   I3   │── pub_dev, assertion ─────────────────────►│
        │                                            │──┐ verify with the App Attest
        │                                            │  │ public key stored at enroll
        │                                            │◄─┘ store pub_dev
        │◄── bound ──────────────────────────────────│
```

Apple's signature proves a genuine instance of the app sent `pub_dev`. **That `pub_dev` was created inside the Secure Enclave rests on the app's own code**, not on anything Apple signs.

App Attest's own limits:

| | Source |
|---|---|
| "an attacker that modifies the device's operating system might bypass restrictions" | [Assessing fraud risk](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk#overview) |
| Device unsupported → the server "can no longer require assertions" | [Establishing §Check for availability](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Check-for-availability) |
| No device-state signal (jailbreak, boot state) | [README §2](../README.md#2-ios) |

## 3. What the server can verify

| Question | Android | iOS |
|---|---|---|
| Is the private key in hardware? | ✅ level + Google root ([§Android: hardware or software](#android-hardware-or-software)) | App Attest key ✅ · Secure Enclave key ⚠️ indirect only ([§iOS: hardware or software](#ios-hardware-or-software)) |
| Is a software key detectable? | ✅ `Software` level or non-Google root — and it proves nothing | ⚠️ no; depends on the app's code |
| Does every use of the key need user auth? | ✅ `userAuthType` present, `authTimeout` absent | ❌ no signed statement |
| Is device-PIN fallback allowed? | ✅ `PASSWORD` bit in `userAuthType` | ❌ no signed statement |
| Is the key invalidated on biometric change? | ❌ not in the attestation | ❌ no signed statement |
| Attestation quota | ⚠️ none documented; depends on the RKP pool, which needs network to refill ([§limits](#android-attestation-limits)) | `attestKey()` < 100 req/s; assertions unlimited ([§limits](#ios-attestation-limits)) |
| Play Integrity quota | 10,000/day default, raisable ([§Play Integrity](#play-integrity)) | — |

## 4. Glossary

Attestation, Assertion, and Freshness as bot-guard uses them: [README §Glossary](../README.md#glossary).

### Android

| Term | Meaning | Source |
|---|---|---|
| **TEE** (Trusted Execution Environment) | A separate secure OS on the **same main processor** as Android. Trusty, Google's TEE, "runs on the same processor as the Android OS, but Trusty is isolated from the rest of the system by both hardware and software". TEEs are "highly resistant to remote compromise and moderately resistant to compromise by direct hardware attack" | [Trusty](https://source.android.com/docs/security/features/trusty), [SecurityLevel](https://source.android.com/docs/security/features/keystore/attestation#securitylevel-values) |
| **StrongBox** | A **separate secure chip**: "embedded SEs or integrated Secure Enclaves (iSE), providing stronger isolation and tamper resistance compared to the TEE". Must contain "Its own CPU", "Secure storage", and "A true random-number generator". "highly resistant to remote compromise and compromise by direct hardware attack (for example, physical tampering and side-channel attacks)". Present only on some devices running Android 9+ | [Keystore §StrongBox](https://developer.android.com/privacy-and-security/keystore#use_strongbox_keymint), [SecurityLevel](https://source.android.com/docs/security/features/keystore/attestation#securitylevel-values) |
| **SE / iSE** | Secure Element / integrated Secure Enclave — the hardware a StrongBox runs on | [Keystore §StrongBox](https://developer.android.com/privacy-and-security/keystore#use_strongbox_keymint) |
| **Android Keystore** | The API apps call. It lets you "store cryptographic keys in a container to make them more difficult to extract from the device"; it forwards every request to the keystore daemon, which hands it to KeyMint | [Keystore](https://developer.android.com/privacy-and-security/keystore), [AOSP glossary](https://source.android.com/docs/security/features/keystore#glossary) |
| **KeyMint TA** (formerly Keymaster) | "Software running in a secure context, most often in TrustZone on an ARM SoC, that provides all of the secure cryptographic operations". It "has access to the raw key material, and validates all of the access control conditions on keys before allowing their use" | [AOSP glossary](https://source.android.com/docs/security/features/keystore#glossary) |
| **Auth token** | Proof from the Gatekeeper TA (user passwords) or Fingerprint TA, both in the secure environment, "that an authentication was done for a particular user at a particular point in time". KeyMint TA consumes it before an auth-bound key may sign | [AOSP glossary](https://source.android.com/docs/security/features/keystore#glossary) |
| **Key attestation** | "a way to strongly determine if an asymmetric key pair is hardware-backed, what the properties of the key are, and what constraints are applied to its usage" | [AOSP attestation](https://source.android.com/docs/security/features/keystore/attestation#key-attestation) |
| **Google root / software root** | The certificate an attestation chain ends at. Only a Google root proves hardware; the software root's key is public | [Root certificates](https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate), [`soft_attestation_cert.cpp`](https://android.googlesource.com/platform/system/keymaster/+/refs/heads/main/contexts/soft_attestation_cert.cpp), [§Android: hardware or software](#android-hardware-or-software) |
| **RKP** (Remote Key Provisioning) | How devices get their attestation keys: "in-factory public key extraction and over-the-air certificate provisioning with short-lived certificates" | [Android Developers Blog](https://android-developers.googleblog.com/2022/03/upgrading-android-attestation-remote.html) |
| **Play Integrity** | A Google Play service that checks "that user actions and server requests are coming from your genuine app, installed by Google Play, running on a genuine and certified Android-powered device". Separate from key attestation | [Overview](https://developer.android.com/google/play/integrity/overview) |
| **Class 3 / Class 2 biometric** | Class 3 (formerly Strong) is the "strong biometric credential" a Keystore key can require. Class 2 (formerly Weak) "cannot integrate with Keystore (for example, to release app auth-bound keys)" | [Biometric classes](https://source.android.com/docs/security/features/biometric/measure#biometric-classes), [Keystore §User authentication](https://developer.android.com/privacy-and-security/keystore#UserAuthentication) |

### iOS

| Term | Meaning | Source |
|---|---|---|
| **Secure Enclave** | "a hardware-based key manager that's isolated from the main processor to provide an extra layer of security" | [Protecting keys](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#overview) |
| **App Attest** | "A service that you use to validate the instance of your app running on a device". Its key lives in the Secure Enclave, and it is the only key `attestKey()` accepts | [DCAppAttestService](https://developer.apple.com/documentation/devicecheck/dcappattestservice) |
| **`keyId`** | The identifier `generateKey()` returns; "there's no way to use the key without the identifier, and no way to get the identifier later" | [Establishing §Create a key pair](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Create-a-key-pair) |

### Both platforms

| Term | Meaning | Source |
|---|---|---|
| **P-256** | The NIST elliptic curve. The only curve the Secure Enclave supports, and supported by StrongBox | [Protecting keys](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#overview), [Keystore §StrongBox](https://developer.android.com/privacy-and-security/keystore#use_strongbox_keymint) |
| **Challenge** | A one-time random value from the server, placed inside the attestation or assertion "to prevent replay attacks" | [attestKey](https://developer.apple.com/documentation/devicecheck/dcappattestservice/attestkey(_:clientdatahash:completionhandler:)), [Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setAttestationChallenge(byte[])) |
