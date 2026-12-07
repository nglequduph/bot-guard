# bot-guard

A **standalone** microservice that lets an API tell whether a sensitive request comes from the genuine app on a real device, or from a script holding a valid login.

## The problem

Today a request is trusted because it carries a JWT, and a JWT comes from a username and password. Any tool that can call the login endpoint gets one, and with it every action, simple or sensitive. Nothing proves the request was made on a device.

```
   Script (Postman)                            Customer API Gateway
        │                                            │
        │── login: username + password ─────────────►│
        │◄── JWT ────────────────────────────────────│
        │                                            │
        │── ticket transfer + JWT ──────────────────►│
        │◄── 200 OK ─────────────────────────────────│ ✅ a JWT is enough
```

## The approach

| Step | What happens | Details |
|---|---|---|
| 1. Key in hardware | At first launch the phone's secure hardware — TEE on Android, Secure Enclave on iOS — creates a P-256 key. Its private half `priv_dev` can never be copied out | [docs/03 §1](docs/03-enroll.md#1-device-key) |
| 2. Attest once | The hardware proves the key belongs to the genuine app on a real device: a TEE chain up to Google's root, or Apple's signature. BotGuard (CA) checks it offline and issues a cert valid for 24h | [docs/03](docs/03-enroll.md) |
| 3. Renew in the background | Before the cert expires the device proves itself again and gets a new cert. `sub` never changes | [docs/04](docs/04-renew.md) |
| 4. Sign sensitive requests | The app signs each request to a **protected endpoint** with `priv_dev` and sends request + signature + cert | [docs/05](docs/05-send-request.md) |
| 5. Verify at the gateway | The customer's own gateway checks that we signed the cert, then checks the request signature with the public key inside it. BotGuard is never in the traffic path | [docs/05](docs/05-send-request.md), [docs/02](docs/02-cert.md) |

**Why a hardware key and not a software one:** a software key can be pulled off a rooted device and used by a script on a server until the cert expires. A hardware key cannot, so a stolen login and a stolen cert are both useless without the physical device.

| Flow | When | What the hardware signs | Leaves our network |
|---|---|---|---|
| **Enroll** | first time, or after key loss | attestation | Android: **CA only** · iOS: CA + `attestKey()` from the app |
| **Renew** | background, once the cert has 6h left | Android: new key + attestation · iOS: assertion | **CA only** · ⚠️ iOS: whether `generateAssertion()` contacts Apple is not stated |
| **Send request** | every request to a protected endpoint | **the request** | ❌ goes straight to the customer |

## Today vs with bot-guard

| | Today: login (JWT) only | With bot-guard |
|---|---|---|
| What a script needs to call a sensitive endpoint | a username and password | the physical device, whose secure hardware must sign the request |
| Can the credential be copied off the device | yes: a JWT is a bearer token | no: `priv_dev` never leaves the TEE / Secure Enclave; the cert alone signs nothing |
| Does the server know a real device running the genuine app sent it | no | yes: the cert is issued only after a hardware attestation |
| One person, many accounts | free | one device yields one `sub` |
| Simple vs sensitive actions | one layer for both | sensitive endpoints get a second layer |
| Extra work at the gateway per sensitive request | — | two ECDSA verifications, no network, no DB |
| Replaces the login | — | no: the JWT says **who**, the cert says **which device** |

## Strengths and limits

| Strength | How |
|---|---|
| Stops **API abuse**: a valid login replayed from Postman or a script | Every request to a protected endpoint is also signed by a key that **never leaves the device's secure hardware** |
| Stops **Sybil**: one person creating many identities | `sub` derives from the device, so one device yields one `sub` |
| Not in the traffic path | The gateway verifies with our public key alone: no network, no DB, no state. BotGuard is needed only to enroll and renew |

| Limit | Effect | Details |
|---|---|---|
| A farm of real devices | Real hardware passes attestation. The floor is one physical device per `sub` | — |
| A rooted or jailbroken device signing on a script's behalf | The key cannot leave, but on Android the attacker can still ask Keystore to sign with it on that device; an unlocked bootloader shows as `trust: low`. iOS has no jailbreak signal | [docs/01 §Android key creation](docs/01-attestation-and-key-origin.md#android-key-creation), [docs/03 §Trust level](docs/03-enroll.md#trust-level--android-only) |
| iOS device health | No `trust` level, and rooting after enroll is never caught | [docs/04 §3](docs/04-renew.md#3-android-vs-ios) |
| iOS key location | That `pub_dev` lives in the Secure Enclave rests on our SDK's code, not on anything Apple signs | [docs/03 §3](docs/03-enroll.md#3-ios) |
| Key loss | Uninstall, iOS backup restore, factory reset: the device enrolls again silently. Factory reset and iOS restore give a new `sub` | [docs/03 §4](docs/03-enroll.md#4-re-enroll--key-loss) |
| Dual-app / secondary user | ⚠️ An extra `sub` appears. Unsolved | [docs/02 §`sub`](docs/02-cert.md#sub) |
| Endpoints the customer does not protect | They keep only the customer's login | [docs/05](docs/05-send-request.md) |
| Who the user is | `sub` identifies a device, not a person. The customer's own login stays | — |

## Docs

| File | Covers |
|---|---|
| [docs/01-attestation-and-key-origin.md](docs/01-attestation-and-key-origin.md) | Where Android and iOS keys live, whether the server can tell, attestation quotas |
| [docs/02-cert.md](docs/02-cert.md) | The device certificate a customer verifies: fields, `sub`, `reasons` |
| [docs/03-enroll.md](docs/03-enroll.md) | Device key settings, Android and iOS enroll, trust level, re-enroll after key loss |
| [docs/04-renew.md](docs/04-renew.md) | Renewing the cert before it expires, Android and iOS |
| [docs/05-send-request.md](docs/05-send-request.md) | Protected endpoints, signing a request, what the gateway checks |

## Glossary

| Term | Meaning |
|---|---|
| **Enroll** | Registering a device and issuing its first cert. Once per app install |
| **Renew** | Requesting a new cert as the old one nears expiry. Keeps `sub`. Android also replaces the device key |
| **Re-enroll** | Running enroll again after key loss, not after cert expiry |
| **Attestation** | Evidence signed by Apple/Google that a real device running the genuine app generated (Android) or announced (iOS) `pub_dev` |
| **Assertion** | iOS. A Secure Enclave signature proving the App Attest key still exists. Unlimited calls |
| **Freshness** | Attestation that was *just produced*, not a replayed old one — guaranteed by binding our challenge into it |
| **Device key** (`pub_dev` / `priv_dev`) | The P-256 keypair generated inside the TEE or Secure Enclave. Signs every protected request; `priv_dev` never leaves the hardware |
| **Protected endpoint** | An endpoint the customer marks as sensitive. Its gateway rejects requests to it that carry no valid device signature ([docs/05](docs/05-send-request.md)) |
| **App Attest key** | iOS only. The key Apple attests. Signs the enroll attestation and renewal assertions, never a request |
| **Device Certificate** | A JWS signed by our CA carrying `sub`, `pub_dev`, trust level, and expiry. "Cert" by role, not by X.509 format ([docs/02](docs/02-cert.md)) |
| **`sub`** | The device identity. A hash of `device_id` + `app_id`. One device, one `sub`, across every device key it generates |
| **Trust level** | `high` / `medium` / `low`, derived from security level plus verified boot in the chain. **Android only** — the field is absent on iOS ([docs/03](docs/03-enroll.md#trust-level--android-only)) |
| **API abuse** | Calling the API with a valid login from a script instead of the genuine app on a real device |
| **Sybil** | One person creating many identities |
