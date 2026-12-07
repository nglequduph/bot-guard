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

| Step | What happens | Details |
|---|---|---|
| 1. Key in hardware | At first launch the phone's secure hardware — TEE on Android, Secure Enclave on iOS — creates a P-256 key. Its private half `priv_dev` can never be copied out. Optional, by the security level the app needs: the key also requires a fingerprint or face on every use (`bio`) | [docs/03 §1](docs/03-enroll.md#1-device-key) |
| 2. Get an attestation | The device obtains a signed statement that this key belongs to the genuine app on a real device, and what state that device is in. Android: the TEE signs it **on the device**, with an attestation key Google certified in advance. iOS: the app asks **Apple's server** to sign it (`attestKey()`). The app sends it to BotGuard (CA) | [docs/03 §2](docs/03-enroll.md#2-android), [§3](docs/03-enroll.md#3-ios) |
| 3. Verify and issue the cert | BotGuard checks the signature chain up to Google's or Apple's root, which are pinned in BotGuard, so it never calls Google or Apple. It then reads what the attestation says about the device and writes it into a cert valid for 24h, signed by BotGuard | [docs/03](docs/03-enroll.md), [docs/02](docs/02-cert.md) |
| 4. Renew in the background | Before the cert expires the device proves itself again and gets a new cert. Android re-measures the device every time. `sub` never changes | [docs/04](docs/04-renew.md) |
| 5. Sign sensitive requests | The app signs each request to a **protected endpoint** with `priv_dev` and sends request + signature + cert. Optional: with `bio` on, the user confirms each signature with a fingerprint or face first | [docs/05](docs/05-send-request.md) |
| 6. Verify on the backend | The backend — server or API gateway — checks that BotGuard signed the cert, then checks the request signature with the public key inside it. BotGuard is never in the traffic path. On AWS API Gateway a Lambda authorizer does not receive the body, so the signature check runs in the backend handler | [docs/05](docs/05-send-request.md#aws-api-gateway), [docs/02](docs/02-cert.md) |

What the attestation tells BotGuard, and where it lands in the cert:

| | Android | iOS |
|---|---|---|
| The genuine app created the key | ✅ package + signing-cert digest, checked at enroll | ✅ App ID (`rpIdHash`), checked at enroll |
| Where the key lives | ✅ `sec`: TEE or StrongBox | ⚠️ not attested; rests on our SDK's code |
| Whether the key needs a fingerprint or face on every use | ✅ `bio`, read from the attestation | ⚠️ `bio` as declared by our SDK; not attested |
| Bootloader locked, OS verified | ✅ `locked`, `boot` | ❌ Apple signs nothing about device state |
| OS security patch level | ✅ `patch` | ❌ |
| Overall grade | ✅ `trust` + `reasons` | — |
| Which device | `sub` | `sub` |

The backend verifies each sensitive request and learns two things: whether the enrolled device really signed it, and how far that device can be trusted. With both it decides to block the request or let it through, and it can refuse a key without `bio` where the security level demands one.

## Without vs with bot-guard

| | Without bot-guard | With bot-guard |
|---|---|---|
| Send a sensitive request from a script | possible: a login is enough | not without the device: its secure hardware must sign the request |
| Run 1,000 sessions in parallel | one script on a PC | 1,000 real devices |
| A device farm: one person running scripts on many phones | works | with `bio`: each sensitive action needs a finger or face on that phone, so the farm needs a person per action |
| Copy the credential to another machine | possible | impossible: the key never leaves the hardware |
| What the backend knows about the device | nothing | which device (`sub`); on Android also its `trust` |

## Strengths and limits

| Strength | How |
|---|---|
| Stops **API abuse**: a valid login replayed from Postman or a script | Every request to a protected endpoint is also signed by a key that **never leaves the device's secure hardware** |
| Stops **Sybil**: one person creating many identities | `sub` derives from the device, so one device yields one `sub` |
| Stops **cheap device farms**, when `bio` is on: one person scripting many phones | Every sensitive signature needs a live fingerprint or face on that phone. On Android the check runs inside the secure hardware, so even a rooted phone cannot skip it ([docs/01 §Android key creation](docs/01-attestation-and-key-origin.md#android-key-creation)) |
| Not in the traffic path | The backend verifies with BotGuard's public key alone: no network, no DB, no state. BotGuard is needed only to enroll and renew |

| Limit | Effect | Details |
|---|---|---|
| A farm of real devices | Real hardware passes attestation, so the floor is one physical device per `sub`. With `bio` a script is not enough either, but a person at each phone still passes: a fingerprint proves a human touched the phone, not a different human per phone | — |
| A rooted or jailbroken device signing on a script's behalf | The key cannot leave, but on Android the attacker can still ask Keystore to sign with it on that device; an unlocked bootloader shows as `trust: low`. iOS has no jailbreak signal | [docs/01 §Android key creation](docs/01-attestation-and-key-origin.md#android-key-creation), [docs/03 §Trust level](docs/03-enroll.md#trust-level--android-only) |
| iOS device health | No `trust` level, and rooting after enroll is never caught | [docs/04 §3](docs/04-renew.md#3-android-vs-ios) |
| iOS key location and biometric | That `pub_dev` lives in the Secure Enclave and needs a fingerprint or face rests on our SDK's code, not on anything Apple signs | [docs/03 §3](docs/03-enroll.md#3-ios) |
| Key loss | Uninstall, iOS backup restore, factory reset: the device enrolls again. Factory reset and iOS restore give a new `sub` |
| No biometric on the phone, when `bio` is on | A phone with no enrolled fingerprint or face, or only a weak (Class 2) sensor, cannot create the key. ⚠️ What such a user gets is not decided | [docs/01 §Android key creation](docs/01-attestation-and-key-origin.md#android-key-creation) |
| Biometric change, when `bio` is on | Adding or removing a fingerprint invalidates the key; the device enrolls again | [docs/01 §Android key creation](docs/01-attestation-and-key-origin.md#android-key-creation), [§iOS key creation](docs/01-attestation-and-key-origin.md#ios-key-creation) | [docs/03 §4](docs/03-enroll.md#4-re-enroll--key-loss) |
| Dual-app / secondary user | ⚠️ An extra `sub` appears. Unsolved | [docs/02 §`sub`](docs/02-cert.md#sub) |
| Unprotected endpoints | They keep only the login | [docs/05](docs/05-send-request.md) |
| Who the user is | `sub` identifies a device, not a person. The login stays | — |

## Docs

| File | Covers |
|---|---|
| [docs/01-attestation-and-key-origin.md](docs/01-attestation-and-key-origin.md) | Where Android and iOS keys live, whether BotGuard can tell, attestation quotas |
| [docs/02-cert.md](docs/02-cert.md) | The device certificate the backend verifies: fields, `sub`, `reasons` |
| [docs/03-enroll.md](docs/03-enroll.md) | Device key settings, Android and iOS enroll, trust level, re-enroll after key loss |
| [docs/04-renew.md](docs/04-renew.md) | Renewing the cert before it expires, Android and iOS |
| [docs/05-send-request.md](docs/05-send-request.md) | Protected endpoints, signing a request, what the backend checks |

## Glossary

| Term | Meaning |
|---|---|
| **Enroll** | Registering a device and issuing its first cert. Once per app install |
| **Renew** | Requesting a new cert as the old one nears expiry. Keeps `sub`. Android also replaces the device key |
| **Re-enroll** | Running enroll again after key loss, not after cert expiry |
| **Attestation** | Evidence signed by Apple/Google that a real device running the genuine app generated (Android) or announced (iOS) `pub_dev` |
| **Assertion** | iOS. A Secure Enclave signature proving the App Attest key still exists. Unlimited calls |
| **Freshness** | Attestation that was *just produced*, not a replayed old one — guaranteed by binding our challenge into it |
| **Device key** (`pub_dev` / `priv_dev`) | The P-256 keypair generated inside the TEE or Secure Enclave. Signs every protected request, after a fingerprint or face check when `bio` is on; `priv_dev` never leaves the hardware |
| **Backend** | The server or API gateway that receives the app's requests and verifies the cert and the request signature |
| **Protected endpoint** | An endpoint marked as sensitive. The backend rejects requests to it that carry no valid device signature ([docs/05](docs/05-send-request.md)) |
| **App Attest key** | iOS only. The key Apple attests. Signs the enroll attestation and renewal assertions, never a request |
| **Device Certificate** | A JWS signed by our CA carrying `sub`, `pub_dev`, trust level, and expiry. "Cert" by role, not by X.509 format ([docs/02](docs/02-cert.md)) |
| **`sub`** | The device identity. A hash of `device_id` + `app_id`. One device, one `sub`, across every device key it generates |
| **Trust level** | `high` / `medium` / `low`, derived from security level plus verified boot in the chain. **Android only** — the field is absent on iOS ([docs/03](docs/03-enroll.md#trust-level--android-only)) |
| **API abuse** | Calling the API with a valid login from a script instead of the genuine app on a real device |
| **Sybil** | One person creating many identities |
