# bot-guard

A **standalone** microservice that issues certificates to devices, once the device hardware has proven it is a real device running the genuine app.

It never sits in the traffic path. Customers hold our public key and verify at their own API Gateway.

| Threat | How bot-guard stops it |
|---|---|
| **API abuse**: a valid login replayed from Postman or a script | Every request to a [protected endpoint](#4-send-request) is also signed by a key that **never leaves the device's secure hardware**. A script on a server holds no such key |
| **Sybil**: one person creating many identities | `sub` derives from the device, so one device yields one `sub` |

| Not stopped | Why |
|---|---|
| A farm of real devices | Real hardware passes attestation. The floor is one physical device per `sub` |
| A rooted or jailbroken device signing on a script's behalf | The key cannot leave, but on Android the attacker can still ask Keystore to sign with it on that device ([docs/01 §Android key creation](docs/01-attestation-and-key-origin.md#android-key-creation)); an unlocked bootloader shows as `trust: low` ([§Trust level](#trust-level--android-only)). iOS has no jailbreak signal |
| Who the user is | `sub` identifies a device, not a person. The customer's own login stays |
| Endpoints the customer does not protect | They keep only the customer's login |

This doc covers exactly three flows. Everything else gets decided later.

| Flow | When | What the hardware signs | Leaves our network |
|---|---|---|---|
| **Enroll** | first time, or after key loss | attestation | Android: **CA only** · iOS: CA + `attestKey()` from the app |
| **Renew** | background, once the cert has 6h left | Android: new key + attestation · iOS: assertion | **CA only** · ⚠️ iOS: whether `generateAssertion()` contacts Apple is not stated |
| **Send request** | every request to a protected endpoint | **the request** | ❌ goes straight to the customer |

Cert TTL is **24 hours**; the SDK renews in the background at **6 hours** remaining. Two things never change across renewals: `sub` and `device_id`.

### The device key

A P-256 key signs every request to a protected endpoint. It is generated inside the TEE (Android) or the Secure Enclave (iOS), and its private half `priv_dev` never leaves it; the cert carries the public half `pub_dev`.

A software key can be pulled off a rooted device and used by a script on a server until the cert expires. A hardware key cannot, so a stolen login and a stolen cert are both useless without the physical device.

| Setting | Value | Why |
|---|---|---|
| Curve | P-256 | The Secure Enclave "works only with NIST P-256 elliptic curve keys" ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#overview)), so both platforms use it |
| Android location | TEE, not StrongBox | StrongBox "is slower, more resource-constrained, and supports fewer concurrent operations" ([source](https://developer.android.com/privacy-and-security/keystore#use_strongbox_keymint)) |
| User authentication | none | Otherwise every protected request prompts the user. None is the default: "the key is authorized to be used regardless of whether the user has been authenticated" ([source](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationRequired(boolean))) |
| Usable while locked | yes | Background renewal. Android: no [`setUnlockedDeviceRequired`](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUnlockedDeviceRequired(boolean)). iOS: `…AfterFirstUnlockThisDeviceOnly`, because the unlocked-only option is preferred "unless your app operates in the background" ([source](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave#Specify-access-control)) |
| Signature count | unlimited | Android caps it only if [`setMaxUsageCount`](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setMaxUsageCount(int)) is set; we never set it |

---

## 1. Android

### Enroll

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

**Android enroll never leaves our network** — only two calls, both to our own CA. The attestation key is already inside the TEE; Google provisions it via [RKP](https://source.android.com/docs/core/ota/modular-system/remote-key-provisioning), independently of enroll ([pool limits](docs/01-attestation-and-key-origin.md#android-attestation-limits)).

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

`pop` catches an SDK bug where the chain comes from one Keystore alias and requests are signed with another, a risk renewal's key swap adds. Without it the cert is issued fine and then **every later request fails on the customer side**, silently and painfully.

The CA verifies entirely offline:

| Step | How |
|---|---|
| Verify chain | Google root CA pinned in the binary. Pure signature math, nobody is asked |
| Leaf key | P-256, sign purpose, `noAuthRequired` — read from the [AuthorizationList](https://source.android.com/docs/security/features/keystore/attestation#authorizationlist-fields) |
| CRL | [`android.googleapis.com/attestation/status`](https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status) is a static JSON file — cached locally, refreshed on a schedule. **Google being down must not block enroll** |
| Compute `trust`, `sub` | every input is already in the chain |

### Renew — cert expiry

**Enroll again with a new device key.** The challenge is frozen at keygen, so a fresh attestation, and with it a recomputed `trust`, needs a fresh key.

```
   Mobile App                                  BotGuard (CA)
        │                                            │
   A1'  │── request renew challenge ────────────────►│
        │◄── nonce, TTL 300s ────────────────────────│
        │                                            │
   A2'  │──┐ chal_bind = H(nonce ‖ device_id)        │
        │◄─┘ TEE generates a NEW device key + chain  │
        │                                            │
   A3'  │── renew ──────────────────────────────────►│
        │                                            │──┐ verify exactly as A4
        │                                            │  │ device_id belongs to the enrolled device?
        │                                            │◄─┘ trust RECOMPUTED
        │◄── new cert: same sub, NEW pub_dev ────────│
        │                                            │
   A4'  │──┐ sign with the new key from now on       │
        │◄─┘ delete the old key                      │
```

`sub` is unchanged because it derives from `device_id`. The old cert stays valid until its `exp`, so the swap at A4' needs no coordination.

Deleting the old key is not optional: from Android 17 an app targeting API 37+ may own at most 50,000 Keystore keys ([source](https://developer.android.com/about/versions/17/behavior-changes-all#per-app-keystore-limits)).

### Trust level — Android only

At A4 and A3' the CA reads device state from **data signed by the TEE**, not from anything the app claims. Three discrete levels rather than a 0–100 score — so a demotion can always be explained.

| `trust` | Condition |
|---|---|
| `high` | `sec ∈ {tee, strongbox}` + `boot: green` + `locked: true` + `attestationApplicationId` matches |
| `medium` | hardware-backed but `boot: yellow`, or old keymaster with no boot field |
| `low` | `boot: orange/red`, `locked: false`, or `sec: software` |

`sec` is the security level of the device key itself, because the device key is the attested key.

The specific cause travels in [`reasons`](docs/02-cert.md#reasons).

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

Enroll is not refused: one CRL entry is a **batch key**, and behind it sit hundreds of thousands of real devices. Blocking them all punishes users for an OEM's mistake. Demotion is enough — a leaked key only ever produces `low` certs, which any customer policy rejecting `low` ignores.

The reason must be recorded, though, because the cert now contradicts itself: `boot: green`, `locked: true`, `sec: tee`, yet `trust: low`. A customer who skips `trust` and reads the raw fields would be misled. The cause travels in [`reasons`](docs/02-cert.md#reasons).

---

## 2. iOS

API: [`DCAppAttestService`](https://developer.apple.com/documentation/devicecheck/dcappattestservice).

iOS uses two keys: Apple attests only the App Attest key, and that key signs only assertions.

| | Device key | App Attest key |
|---|---|---|
| Created by | the Secure Enclave, P-256 | [`generateKey()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/generatekey(completionhandler:)) |
| Signs | every protected request, and `pop` | the attestation at enroll, assertions at renew |
| In the cert | ✅ `cnf.jwk` | ❌ |
| Attested by Apple | ⚠️ indirectly: Apple signs that the genuine app announced `pub_dev` ([docs/01 §iOS: hardware or software](docs/01-attestation-and-key-origin.md#ios-hardware-or-software)) | ✅ |

Requests are not signed with the App Attest key: `DCAppAttestService` signs only through `generateAssertion()`, whose output a customer would have to parse and whose counter needs state at the gateway.

**That `pub_dev` lives in the Secure Enclave rests on our SDK's code, not on anything Apple signs.**

### Enroll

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

Source flow: [Establishing your app's integrity](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity). Four differences from Android:

| | Android | iOS |
|---|---|---|
| Attestation hits the network | ❌ local | ✅ `attestKey()` calls Apple's server |
| Attestations allowed | ⚠️ no quota documented ([docs/01](docs/01-attestation-and-key-origin.md#android-attestation-limits)) | meant to run "once per user per device" ([source](https://developer.apple.com/documentation/devicecheck/preparing-to-use-the-app-attest-service#Onboard-users-gradually)); every attested key raises Apple's fraud metric ([source](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk#Interpret-the-metric)) |
| Root/jailbreak signal | `boot` + `locked` signed by the TEE | **nothing at all** |
| Stable `device_id` | SSAID, provided by the OS | IDFV + Keychain, held by the app |

**iOS certs carry no `trust` and no `reasons`.** With no verified boot and no jailbreak signal there is nothing to grade, and a constant field carries no information. [Trust level](#trust-level--android-only) is an Android-only concept; on iOS the customer branches on `plat` instead.

I5 sends six things:

| Field | What | Signed by |
|---|---|---|
| `nonce` | challenge from I1 | — |
| `device_id` | IDFV read from the Keychain | — app-declared |
| `pub_dev` | device key public key | — |
| `keyId` | the string `generateKey()` returned | — |
| `attestation` | CBOR object from `attestKey()`: `x5c`, `receipt`, `authData` | **Apple** |
| `pop` | `ECDSA_sign(priv_dev, "botguard-pop-v1" ‖ nonce)` | the device key |

`pop` is here because Apple's signature proves the app *announced* this `pub_dev`, not that it holds the matching `priv_dev`. Without it a mismatched key still gets a cert, and every later request fails silently on the customer side.

The server never receives `chal_bind` — it rebuilds it from the first three fields and compares against the credCert extension:

```
chal_bind    = H(nonce ‖ device_id ‖ pub_dev)
nonce_apple  = SHA256(authData ‖ chal_bind)
compare with OID 1.2.840.113635.100.8.2 in credCert
```

A match means Apple has signed off that **this device, this app, announced this `device_id` and this `pub_dev`**. Two checks remain, using `keyId` and `rpIdHash`: `SHA256(pubkey in credCert) == keyId`, and `SHA256(App ID) == rpIdHash`.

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
| Re-enroll | ✅ | ✅ | — |

**An iOS app does not know its App Attest public key** — `generateKey()` returns only a `keyId`. That public key surfaces only server-side, inside credCert, and the CA stores it for renewals.

### Renew — re-attestation is impossible

[`attestKey()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/attestkey(_:clientdatahash:completionhandler:)) is meant to run once per user per device. Renew uses [`generateAssertion()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/generateassertion(_:clientdatahash:completionhandler:)) instead: "There's no restriction on the number of assertions that you can make with a key" ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Assert-your-apps-validity-as-necessary)). ⚠️ Whether it contacts Apple is not stated ([docs/01 §iOS attestation limits](docs/01-attestation-and-key-origin.md#ios-attestation-limits)); measure it before relying on renewal working offline.

```
   Mobile App                                  BotGuard (CA)
        │                                            │
   I1'  │── request renew challenge ────────────────►│
        │◄── nonce ──────────────────────────────────│
        │                                            │
   I2'  │──┐ chal_bind = H(nonce‖device_id‖pub_dev)  │
        │  │ generateAssertion(keyId, chal_bind)     │
        │  │ Secure Enclave signs                    │
        │◄─┘ contacts Apple? ???                     │
        │                                            │
   I3'  │── renew: assertion, keyId ────────────────►│
        │                                            │──┐ verify with pubkey stored at enroll
        │                                            │  │ chal_bind matches?
        │                                            │◄─┘ counter > previous?
        │◄── new cert: same sub, same pub_dev ───────│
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
| The App Attest key is still on this device | ✅ | The renewing app is the instance Apple attested at enroll |
| The sign counter keeps climbing | ✅ | The CA keeps state per `keyId`. Cheap — it already has a DB |
| Fresh device-health signal | ❌ | Apple signs nothing about the device. There is nothing to grade, hence no `trust` on iOS |

**Freshness cannot be bought by periodically attesting a new key.** `generateKey()` can be called repeatedly, but Apple rate-limits `attestKey()` and counts attested keys as a fraud signal. Dead end, do not revisit.

Renewal differs sharply between the platforms:

| | Android | iOS |
|---|---|---|
| Operation | new device key + attestation | `generateAssertion()` |
| Device key after renewal | new | same |
| Calls Apple/Google | ❌ fully local | ⚠️ not stated |
| Quota | ⚠️ none documented | none: "no restriction on the number of assertions" |
| `trust` recomputed | ✅ | — no `trust` field |
| Catches mid-life rooting | ✅ within 24h | ❌ never |

---

## 3. Re-enroll — key loss

Different from renew: this is **key loss**, not cert expiry. The full enroll flow runs again, silently, with no error shown to the user.

| Case | Platform | Handling |
|---|---|---|
| Uninstall then reinstall | Android | [keystore](https://source.android.com/docs/security/features/keystore) `clear_uid()` wipes the device key. Enroll again, **`sub` is unchanged** because SSAID survives |
| Uninstall then reinstall | iOS | App Attest keys "don't survive app reinstallation" ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Start-over-on-reinstallation)). Enroll again. `sub` is unchanged only if the Keychain `device_id` survived, which is undocumented ([§`device_id` on iOS](#enroll-1)) |
| [`DCError.invalidKey`](https://developer.apple.com/documentation/devicecheck/dcerror-swift.struct/invalidkey) | iOS | "The App Attest service rejects the key", or the key is used out of order. Enroll again |
| Restored onto a new device from backup | iOS | `keyId` rides the backup but neither private key migrates → `invalidKey`. `device_id` is gone too → new `sub` |
| Factory reset | both | New `sub`. Intentional — this is the only clean-slate path |

Three hard constraints for the iOS SDK:

- **Store `keyId` somewhere backups cannot reach** (`NSURLIsExcludedFromBackupKey`, or a keychain `…ThisDeviceOnly` item). Otherwise every device upgrade creates a class of broken users.
- **Catch the failure at signing time, not at key-read time.** A Keychain item existing does not mean the key is usable.
- Use `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` for the device key and `keyId`, so background renewal still works while the device is locked.

---

## 4. Send request

**BotGuard is not here. The hardware is: it signs every protected request.**

The customer chooses the **protected endpoints**: the actions where a scripted call does damage, such as a ticket transfer or a lottery entry. Its gateway rejects an unsigned request to them; every other endpoint keeps only the customer's login. The app signs only requests to protected endpoints.

```
   Mobile App                                  Customer API Gateway
        │                                            │
        │──┐ canonical string → TEE / Secure         │
        │  │ Enclave signs with priv_dev             │
        │◄─┘ NO network                              │
        │                                            │
        │── request + cert + ts + signature ────────►│
        │                                            │──┐ 1. verify cert with BotGuard pubkey
        │                                            │  │ 2. exp not passed?
        │                                            │  │ 3. ts within ±60s?
        │                                            │  │ 4. verify sig with cnf.jwk
        │                                            │◄─┘ 5. policy on sub
        │◄── response ───────────────────────────────│ ✅ allowed
```

The app attaches to every protected request:

```
X-BotGuard-Cert: <JWS compact>
X-BotGuard-TS:   1786435612
X-BotGuard-Sig:  <ECDSA P-256 SHA-256, R ‖ S, 64 bytes, base64url>
```

The signature uses the JWS `ES256` encoding ([RFC 7518 §3.4](https://datatracker.ietf.org/doc/html/rfc7518#section-3.4)), the same as the cert, so a customer needs one algorithm for both. It covers a canonical string, fixed and minimal:

```
<method> ‖ "\n" ‖ <path + query> ‖ "\n" ‖ <ts> ‖ "\n" ‖ SHA256(body)
```

Steps 1–4 are two ECDSA verifications and one clock comparison: no network, no DB, no state. Step 5 is the customer's business logic on [`sub`](docs/02-cert.md#sub) — the only state anywhere in the system is their own table of "which `sub` already claimed a slot".

Signing happens only on protected requests, a few per session. Neither Google nor Apple publishes how long a TEE or Secure Enclave signature takes, and at this rate it does not decide the design.

**AWS note:** a REQUEST-type Lambda authorizer **does not receive the body**. Verify inside the handler instead, where the body is available.

We host `/.well-known/jwks.json` so customers can follow CA key rotation without redeploying.

## Docs

| File | Covers |
|---|---|
| [docs/01-attestation-and-key-origin.md](docs/01-attestation-and-key-origin.md) | Where Android and iOS keys live, whether the server can tell, attestation quotas |
| [docs/02-cert.md](docs/02-cert.md) | The device certificate a customer verifies: fields, `sub`, `reasons` |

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
| **Protected endpoint** | An endpoint the customer marks as sensitive. Its gateway rejects requests to it that carry no valid device signature |
| **App Attest key** | iOS only. The key Apple attests. Signs the enroll attestation and renewal assertions, never a request |
| **Device Certificate** | [docs/02](docs/02-cert.md). A JWS signed by our CA carrying `sub`, `pub_dev`, trust level, and expiry. "Cert" by role, not by X.509 format |
| **`sub`** | The device identity. A hash of `device_id` + `app_id`. One device, one `sub`, across every device key it generates |
| **Trust level** | `high` / `medium` / `low`, derived from security level plus verified boot in the chain. **Android only** — the field is absent on iOS |
| **API abuse** | Calling the API with a valid login from a script instead of the genuine app on a real device |
| **Sybil** | One person creating many identities |
