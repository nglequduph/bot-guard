# bot-guard

A **standalone** microservice that lets an API tell whether a sensitive request comes from the genuine app on a real device, or from a script holding a valid login.

## The problem

Currently a request is trusted because it carries a JWT, and a JWT comes from a username and password. Any tool that can call the login endpoint gets one, and with it every action, simple or sensitive. Nothing proves the request was made on a device.

```
   Client                                         Backend
        │                                            │
        │── login: username + password ─────────────►│
        │◄── JWT ────────────────────────────────────│
        │                                            │
        │── ticket transfer + JWT ──────────────────►│
        │◄── 200 OK ─────────────────────────────────│ ✅ a JWT is enough
```

## The approach

**A sensitive request is trusted only if it is signed by a key locked in the device's secure hardware, and an attestation proves that key belongs to the genuine app on a real device.**

```
   Mobile App                                  BotGuard (CA)               Backend               Apple (iOS)
        │                                            │                        │                        │
   1    │──┐ secure hardware creates the key;        │                        │                        │
        │◄─┘ priv_dev never leaves it                │                        │                        │
        │                                            │                        │                        │
   2    │──┐ Android: the phone's secure hardware    │                        │                        │
        │◄─┘ signs the attestation, no network       │                        │                        │
        │── iOS: ask Apple to sign the attestation ───────────────────────────────────────────────────►│
        │◄── attestation signed by Apple ──────────────────────────────────────────────────────────────│
        │                                            │                        │                        │
   3    │── key + attestation ──────────────────────►│                        │                        │
        │                                            │──┐ check Google's or   │                        │
        │                                            │◄─┘ Apple's signature   │                        │
        │◄── cert, valid 24h ────────────────────────│                        │                        │
        │                                            │                        │                        │
   4    │── cert about to expire: renew ────────────►│                        │                        │
        │◄── new cert ───────────────────────────────│                        │                        │
        │                                            │                        │                        │
   5    │──┐ sign the request with priv_dev          │                        │                        │
        │◄─┘ (fingerprint or face first if bio)      │                        │                        │
        │── request + signature + cert ──────────────────────────────────────►│                        │
   6    │                                            │                        │──┐ check the cert and  │
        │                                            │                        │  │ the signature,      │
        │                                            │                        │◄─┘ no call to BotGuard │
        │◄── allowed or blocked ──────────────────────────────────────────────│                        │
```

| Step | What happens | Details |
|---|---|---|
| 1. Key in hardware | At first launch the phone's secure hardware — TEE on Android, Secure Enclave on iOS — creates a P-256 key. Its private half `priv_dev` can never be copied out. Optional, by the security level the app needs: the key also requires a fingerprint or face on every use (`bio`) | [docs/01 §2](docs/01-enroll.md#2-device-key) |
| 2. Get an attestation | The phone gets a **signed proof** (the attestation): this key was made by our genuine app on a real phone. On Android it also says whether the phone was rooted or modified. Who signs it: on Android, the phone's own secure hardware, with a key Google gave it beforehand, so no internet is needed; on iOS, **Apple's server**, which the app calls. The app then sends the proof to BotGuard | [docs/01 §1](docs/01-enroll.md#1-flow) |
| 3. Verify and issue the cert | BotGuard checks the signature chain up to Google's or Apple's root, which are pinned in BotGuard, so it never calls Google or Apple. It then reads what the attestation says about the device and writes it into a cert valid for 24h, signed by BotGuard. | [docs/01](docs/01-enroll.md), [docs/04](docs/04-cert.md) |
| 4. Renew in the background | Before the cert expires the device proves itself again and gets a new cert. Android re-measures the device every time. `sub` never changes | [docs/02](docs/02-renew.md) |
| 5. Sign sensitive requests | The app signs each request to a **protected endpoint** with `priv_dev` and sends request + signature + cert. Optional: with `bio` on, the user confirms each signature with a fingerprint or face first | [docs/03](docs/03-send-request.md) |
| 6. Verify on the backend | The backend — server or API gateway — checks that BotGuard signed the cert, then checks the request signature with the public key inside it. BotGuard is never in the traffic path. On AWS API Gateway a Lambda authorizer does not receive the body, so the signature check runs in the backend handler | [docs/03](docs/03-send-request.md#aws-api-gateway), [docs/04](docs/04-cert.md) |

What the attestation tells BotGuard, and where it lands in the cert:

| | Android | iOS |
|---|---|---|
| The genuine app created the key | ✅ package + signing-cert digest, checked at enroll | ✅ App ID (`rpIdHash`), checked at enroll |
| Whether the key needs a fingerprint or face on every use | ✅ `bio`, read from the attestation | ✅ `bio`, declared by our app and signed into Apple's attestation |
| Bootloader locked, OS verified | ✅ `locked`, `boot` | ❌ Apple signs nothing about device state |
| OS security patch level | ✅ `patch` | ❌ |
| Device tier | ✅ `tier` + `reasons` ([Device tier](#device-tier--android-and-fallback)) | — |
| Which device ([Limits](#limits)) | ✅ `sub`, from the `device_id` declared by our app and signed into the attestation. `device_id` = the phone's Android ID for our app (SSAID) | ✅ same. `device_id` = Apple's vendor ID (IDFV), which our app keeps in the Keychain |

The backend verifies each sensitive request and learns two things: whether the enrolled device really signed it, and, on Android, the device's tier. With both it decides to block the request or let it through, and it can refuse a key without `bio` where the security level demands one.

## Fallback for phones that cannot attest

For real phones that cannot attest: Huawei phones without Google Play, phones launched before Android 8.0, and our app on a Mac ([Limits](#phones-that-cannot-attest)).

```
   Mobile App                                  BotGuard (CA)               Backend
        │                                            │                        │
   F1   │──┐ the phone cannot attest:                │                        │
        │◄─┘ software key, kept in device storage    │                        │
        │                                            │                        │
   F2   │── software key, no attestation ───────────►│                        │
        │                                            │──┐ cannot check the    │
        │                                            │◄─┘ phone               │
        │◄── cert: attested: false ──────────────────│                        │
        │                                            │                        │
   F3   │──┐ sign the request with priv_dev          │                        │
        │◄─┘ (fingerprint or face first if bio)      │                        │
        │── request + signature + cert ──────────────────────────────────────►│
   F4   │                                            │                        │──┐ attested: false →
        │                                            │                        │◄─┘ block, extra check, or allow
        │◄── response ────────────────────────────────────────────────────────│
```

| | Normal | Fallback |
|---|---|---|
| Who | phones that can attest | Huawei without Google Play, Android launched before 8.0, our app on a Mac |
| The key | in the chip, proven by the attestation | a software key, kept in device storage |
| The cert | `attested: true`; Android: a [tier](#device-tier--android-and-fallback) from the phone's signals | `attested: false`, `tier: none`, `reasons: ["not_attested"]` |
| Renew | [docs/02](docs/02-renew.md) | enroll again the same way |
| Blocks a script on a PC | ✅ yes: a script cannot get this cert | ❌ no: a script gets the same fallback cert |
| The backend | trusts the signature | decides per endpoint: block, an extra check such as OTP or captcha, or allow |

**A backend that accepts `attested: false` on a protected endpoint gives up the protection there.**

## Device tier — Android and fallback

BotGuard places the phone in one tier at enroll and at every renewal, from what the phone's secure hardware signed, never from what the app says ([source](https://source.android.com/docs/security/features/keystore/attestation#schema)). The tiers are modelled on Google's Play Integrity labels ([source](https://developer.android.com/google/play/integrity/verdicts#device-integrity-field)):

| Tier | The phone | Modelled on |
|---|---|---|
| `strong` | ✅ best: key in the chip, bootloader locked, the manufacturer's OS, security patch within 12 months | `MEETS_STRONG_INTEGRITY` |
| `device` | the same, but the security patch is older | `MEETS_DEVICE_INTEGRITY` |
| `basic` | key in the chip, but the bootloader is unlocked, another OS runs, or the phone does not report its boot state | `MEETS_BASIC_INTEGRITY` |
| `none` | nothing BotGuard can rely on: the fallback, a revoked attestation key, a key in software, or an OS that failed its check | — |

Every condition that lowers the tier adds its code to `reasons`:

| Reason code | Condition | Lowers the tier to |
|---|---|---|
| `patch_old` | security patch older than 12 months | `device` |
| `os_not_official` | another OS, bootloader locked again with the user's own key ([source](https://source.android.com/docs/security/features/verifiedboot/boot-flow#locked-devices-with-custom-root-of-trust)) | `basic` |
| `bootloader_unlocked` | bootloader unlocked ([source](https://source.android.com/docs/security/features/verifiedboot/boot-flow#unlocked-devices)) | `basic` |
| `boot_state_unknown` | an old phone that does not report its boot state | `basic` |
| `key_in_software` | the key is not in the chip | `none` |
| `os_failed_check` | the OS failed its boot check | `none` |
| `not_attested` | the [fallback](#fallback-for-phones-that-cannot-attest), Android or iOS | `none` |
| `attestation_key_revoked` | the attestation key was revoked by Google as leaked ([source](https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status)) | `none` |

The lowest tier wins, and `reasons` lists every code that applies: `{ "tier": "basic", "reasons": ["bootloader_unlocked", "patch_old"] }`. Each backend decides which tiers it accepts, per endpoint.

A phone rooted after enroll is caught at the next renewal, within 24 hours ([docs/02](docs/02-renew.md)). Normal iOS certs carry no tier: Apple signs nothing about the phone ([docs/04](docs/04-cert.md)). A fallback cert on either platform gets `tier: none`.

## Without vs with bot-guard

| | Without bot-guard | With bot-guard |
|---|---|---|
| Send a sensitive request from a script | possible: a login is enough | not without the device: its secure hardware must sign the request, unless the backend accepts `attested: false` ([Fallback](#fallback-for-phones-that-cannot-attest)) |
| Run 1,000 sessions in parallel | one script on a PC | 1,000 real devices |
| A device farm: one person running scripts on many phones | works | with `bio`: each sensitive action needs a finger or face on that phone, so the farm needs a person per action |
| Copy the credential to another machine | possible | impossible: the key never leaves the hardware |
| What the backend knows about the device | nothing | which device (`sub`); on Android also its `tier` |

## Limits

### Device identity

**BotGuard cannot identify the physical phone.** It knows a phone only by `device_id`, which our app reads from the OS and declares at enroll. The attestation proves that the genuine app on a real phone made that declaration; it does not tie `device_id` to the hardware.

| | Android | iOS |
|---|---|---|
| `device_id` | the Android ID (SSAID), "unique to each combination of app-signing key, user, and device" ([source](https://developer.android.com/reference/android/provider/Settings.Secure#ANDROID_ID)) | the vendor ID (IDFV), kept by our app in the Keychain. Not a hardware ID: it changes when all our apps are deleted and reinstalled ([source](https://developer.apple.com/documentation/uikit/uidevice/identifierforvendor)) |
| A hardware ID instead | ❌ IMEI and serial number need a permission that "Third-party apps installed from the Google Play Store cannot declare" ([source](https://developer.android.com/about/versions/10/privacy/changes#non-resettable-device-ids)) | ⚠️ no Apple API for one is documented |

This has to be accepted. Binding `device_id` into the attestation only makes the app's declaration more trustworthy. When `device_id`, and so `sub`, changes: [docs/04 §`sub`](docs/04-cert.md#sub).

### Phones that cannot attest

**Some real phones cannot produce an attestation BotGuard can check:** Huawei phones without Google Play, phones launched before Android 8.0, and our app on a Mac or in most app extensions ([docs/01 §1](docs/01-enroll.md#who-cannot-enroll)). They are handled by the [fallback](#fallback-for-phones-that-cannot-attest).

## Docs

| File | Covers |
|---|---|
| [docs/01-enroll.md](docs/01-enroll.md) | Device key settings, Android and iOS enroll, the `bio` option, re-enroll after key loss |
| [docs/02-renew.md](docs/02-renew.md) | Renewing the cert before it expires, Android and iOS |
| [docs/03-send-request.md](docs/03-send-request.md) | Protected endpoints, signing a request, what the backend checks |
| [docs/04-cert.md](docs/04-cert.md) | The device certificate the backend verifies: fields, `sub`, `reasons` |

## Glossary

| Term | Meaning |
|---|---|
| **Attestation** | Proof, signed by Google or Apple, that a key comes from our genuine app on a real phone |
| **Enroll** | Registering the phone and issuing its first cert. Once per app install |
| **Renew** | Getting a new cert before the old one expires. Keeps `sub` |
| **Device key** (`pub_dev` / `priv_dev`) | The key pair created inside the TEE or Secure Enclave; signs every protected request. `priv_dev` never leaves the chip |
| **`sub`** | The device identity: a hash of `device_id` + `app_id` ([Limits](#limits)) |
| **Protected endpoint** | An endpoint marked sensitive: the backend rejects requests to it without a valid device signature ([docs/03](docs/03-send-request.md)) |
| **TEE** | A secure area of the phone's main chip, isolated from Android. Holds the Android device key ([source](https://source.android.com/docs/security/features/trusty)) |
| **Secure Enclave** | Apple's hardware key manager, isolated from the main processor. Holds the iOS device key ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#overview)) |
| **App Attest key** | iOS only. The key Apple attests; used at enroll and renew, never for requests |
| **Assertion** | iOS, at renew: a signature by the App Attest key, proving it is still on the phone |
