# Enroll

Once per app install: the phone creates a key in its secure hardware, Google or Apple signs a confirmation of it, and BotGuard issues the first cert. The idea behind it: [README](../README.md#the-approach).

## 1. Flow

### Android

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
        │                                            │  │ not Google → refuse: the app enrolls unattested
        │                                            │  │ chal_bind matches?
        │                                            │  │ package + digest correct?
        │                                            │  │ leaf key: P-256, sign-only; read bio
        │                                            │  │ CRL — read local cache
        │                                            │  │ tier + reasons
        │                                            │◄─┘ sub = H(device_id…)
        │                                            │
        │◄── cert: sub, pub_dev, tier ───────────────│ ✅ signed with CA key
```

**Enroll never leaves our network.** The key that signs the attestation was put in the phone by Google beforehand; the phone refills it about once a day when online ([source](https://android.googlesource.com/platform/packages/apps/RemoteProvisioner/+/refs/heads/main/README.md)).

### iOS

```
   Mobile App                                  BotGuard (CA)                Apple
        │                                            │                        │
   I1   │── request challenge ──────────────────────►│                        │
        │◄── nonce, TTL 300s ────────────────────────│                        │
        │                                            │                        │
   I2   │──┐ Secure Enclave generates the device     │                        │
        │  │ key (P-256) → pub_dev                   │                        │
        │  │ device_id = IDFV, kept in Keychain      │                        │
        │  │ chal_bind = H(nonce‖device_id‖          │                        │
        │◄─┘               pub_dev‖bio)              │                        │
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
        │                                            │◄─┘ sub = H(device_id…) │
        │                                            │                        │
        │◄── cert: sub, pub_dev ─────────────────────│ ✅ signed with CA key  │
```

**The only call outside our network is I4, from the app to Apple.** BotGuard checks Apple's signature offline.

### Android vs iOS

| | Android | iOS |
|---|---|---|
| Who signs the attestation | the phone's TEE, with a key Google put there | Apple's server |
| Enroll limit | ⚠️ none documented | under 100 per second across all users; at most 10 million new users per day ([source](https://developer.apple.com/documentation/devicecheck/preparing-to-use-the-app-attest-service#Onboard-users-gradually)) |
| Detects a rooted or jailbroken phone | ✅ ([README §Device tier](../README.md#device-tier--android-and-unattested-enroll)) | ❌ Apple says nothing about the phone ([source](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk#overview)) |

### Who cannot enroll

| Case | Android | iOS |
|---|---|---|
| A real phone that cannot do it | phones launched before Android 8.0, or without Google Play, such as most Huawei phones: their attestation is not signed by Google ([source](https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate)) | the app running on a Mac, and most app extensions ([source](https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported)); iOS older than 14 ([source](https://developer.apple.com/documentation/devicecheck/dcappattestservice)) |
| → what we do | [unattested enroll](#unattested-enroll): enroll again with a software key kept in device storage; the cert says `attested: false`, `tier: none`, `reasons: ["not_attested"]`. The backend decides ([README §Unattested enroll](../README.md#unattested-enroll)) | same, skipping I3–I4. Apple says to "gracefully bypass the service" ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Check-for-availability)) |
| Emulator, PC, script | ⚠️ gets only an `attested: false` cert: no attestation signed by Google ([source](https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate)) | ⚠️ same: Apple signs only on Apple hardware ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Certify-the-key-pairs-as-valid)) |
| Not a real phone, but passes anyway | only with a leaked attestation key. Google revokes it, usually "within several days" ([source](https://developer.android.com/privacy-and-security/security-key-attestation#qualifier)); BotGuard then puts it in tier `none` ([README §Device tier](../README.md#device-tier--android-and-unattested-enroll)). Keys Google delivers over the air cannot leak this way ([source](https://developer.android.com/privacy-and-security/security-key-attestation#qualifier)) | a modified iOS "might bypass restrictions" ([source](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk#overview)). Sign: one phone producing many keys. Apple counts them, but BotGuard must call Apple to read the count ([source](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk#Interpret-the-metric)). ⚠️ Not decided whether to use it |

### Unattested enroll

The fallback for a phone that cannot attest: the same steps as A1–A4 or I1–I5, minus anything Google or Apple signs.

```
   Mobile App                                  BotGuard (CA)
        │                                            │
   U1   │── request challenge ──────────────────────►│
        │◄── nonce, TTL 300s ────────────────────────│
        │                                            │
   U2   │──┐ software key, kept in device storage    │
        │  │ Android: after A4 refused the chain     │
        │◄─┘ iOS: App Attest unsupported → no I3–I4  │
        │                                            │
   U3   │── enroll: nonce, device_id, pub_dev, bio ─►│
        │                                            │──┐ nonce valid and unused?
        │                                            │  │ no attestation → attested: false,
        │                                            │  │ tier none, not_attested
        │                                            │◄─┘ sub = H(device_id…)
        │                                            │
        │◄── cert: sub, pub_dev, attested: false ────│ ✅ signed with CA key
```

Nothing in U3 is signed by Google or Apple, so BotGuard can check only that the nonce is fresh, and a script can do the same. How the backend treats the cert: [README §Unattested enroll](../README.md#unattested-enroll).

## 2. Device key

| | Android | iOS |
|---|---|---|
| Where it is stored | the [TEE](../README.md#glossary): a secure area of the main chip, isolated from Android | the [Secure Enclave](../README.md#glossary): a secure processor, separate from the main one |
| Can it be copied off the phone | ❌ never, even if Android itself is taken over ([source](https://developer.android.com/privacy-and-security/keystore#ExtractionPrevention)) | ❌ never ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#overview)) |
| Proof that our genuine app made it | ✅ signed by Google ([source](https://source.android.com/docs/security/features/keystore/attestation#schema)) | ✅ signed by Apple ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Certify-the-key-pairs-as-valid)) |
| Every signature is made inside the chip | ✅ the app hands the data to the OS; the chip signs and returns only the signature ([source](https://developer.android.com/privacy-and-security/keystore#ExtractionPrevention)) | ✅ same ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#overview)) |

**Someone who controls the phone can still use the key on it, but cannot copy it to a PC or a server: every scripted session needs a real phone** ([source](https://developer.android.com/privacy-and-security/keystore#ExtractionPrevention)).

### Q&A: a hacker holding the phone

| Question | Answer |
|---|---|
| Can they take the cert and use it elsewhere? | No. The cert holds only the public key; signing needs the private key, which never leaves the phone ([docs/04](04-cert.md)) |
| Can their own app ask the phone to sign with our app's key? | No. Each app's keys are usable only by that app ([Android](https://developer.android.com/privacy-and-security/keystore#WhichShouldIUse), [iOS](https://developer.apple.com/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps#overview)) |
| What if they root or jailbreak the phone, or inject code into our app? | Then the phone signs for them. Google: "the attacker might be able to use the app's keys but can't extract their key material" ([source](https://developer.android.com/privacy-and-security/keystore#ExtractionPrevention)). Apple warns of "a single compromised device to serve assertions to many subscribers" ([source](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk#overview)) |
| So what do they gain? | One real phone per identity, signing one request at a time. Every request carries that phone's `sub`, so the backend can limit each `sub` ([docs/03](03-send-request.md)) |
| Do we detect the rooted or jailbroken phone? | Android: an unlocked bootloader drops it to tier `basic` ([README §Device tier](../README.md#device-tier--android-and-unattested-enroll)). ⚠️ Rooted without unlocking the bootloader: no source says the attestation shows it. iOS: no signal. Apple counts keys per phone, but reading the count needs a call to Apple, ⚠️ not decided |
| Does `bio` help? | Yes: every signature needs a real finger or face, so it cannot be automated. On Android the secure hardware "normally enforces" the scan, not Android itself ([source](https://developer.android.com/privacy-and-security/keystore#KeyUseAuthorizations)). iOS: Apple says only "the system" checks it ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#Specify-access-control)) |

## 3. Biometric option (`bio`)

Each app chooses, by how much security it needs.

| | `bio` off | `bio` on |
|---|---|---|
| Every protected request | signed silently | the user scans a fingerprint or face first. On Android the secure hardware checks it, not our app ([source](https://developer.android.com/privacy-and-security/keystore#UserAuthentication)); on iOS Apple says "the system" does ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#Specify-access-control)) |
| What it stops | scripts on a PC, copying the key | also device farms: every action needs a person at that phone |
| Phone with no fingerprint or face enrolled | ✅ works | ❌ key cannot be created ([Android](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationRequired(boolean)), [iOS](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset)) |
| Phone with no screen lock | ✅ works | ❌ key cannot be created, and dies if the lock is turned off later ([source](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationRequired(boolean))). iOS ⚠️ not stated |
| Phone with only a weak face unlock (Android Class 2) | ✅ works | ❌ it cannot unlock the key ([source](https://source.android.com/docs/security/features/biometric/measure#biometric-classes)) |
| A fingerprint or face added or removed | nothing happens | the key dies → enroll again ([Android](https://developer.android.com/privacy-and-security/keystore#UserAuthentication), [iOS](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset)) |
| How BotGuard knows | — | Android: the chip writes it into the attestation ([source](https://source.android.com/docs/security/features/keystore/attestation#authorizationlist-fields)). iOS: our app declares it, and Apple's attestation carries that declaration (I2) |
| Enroll and renew, in the background too | no scan | no scan: neither signs with the device key |

⚠️ Not decided: what the app does when `bio` is required but the phone cannot do it — refuse, or fall back to `bio` off.

## 4. Re-enroll — key loss

When the key is gone, enroll runs again silently. An expired cert is different: that is [renew](02-renew.md).

| Case | Device identity (`sub`) |
|---|---|
| App reinstalled | Android: same. iOS: the key is lost ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Start-over-on-reinstallation)); identity stays only if the Keychain kept the ID, ⚠️ undocumented |
| Moved to a new phone, or restored from backup | new ([Android](https://developer.android.com/reference/android/provider/Settings.Secure#ANDROID_ID), [iOS](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Start-over-on-reinstallation)) |
| Factory reset | new |
| `bio` key died | same |

## 5. To verify

| ⚠️ Not stated by Google or Apple | How to verify |
|---|---|
| Android: can a key still be created when the phone has run out of attestation keys and is offline? | Create keys repeatedly on offline Android 13 and 14 phones |
| Android emulator: does it get only `attested: false`? | Enroll from an emulator with Google Play |
| iOS simulator: does it get only `attested: false`? | Enroll from the simulator |
| Huawei without Google Play: which root does its attestation chain end at? | Dump the chain from one |
| iOS: creating a `bio` key must not show a Face ID or Touch ID prompt. Does it? | Create one on an iPhone |
