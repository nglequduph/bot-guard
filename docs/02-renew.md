# Renew

Cert TTL is **24 hours**; the SDK renews in the background at **6 hours** remaining. Two things never change across renewals: `sub` and `device_id`. Losing the key is not a renewal: [docs/01 §4](01-enroll.md#4-re-enroll--key-loss). A phone enrolled with `attested: false` renews by enrolling again the same way, and stays `attested: false`.

## 1. Android

**Enroll again with a new device key** — A3' verifies exactly as [A4 in docs/01](01-enroll.md#android). The challenge is frozen at keygen, so a fresh attestation, and with it a recomputed `score`, needs a fresh key.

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
        │                                            │◄─┘ score RECOMPUTED
        │◄── new cert: same sub, NEW pub_dev ────────│
        │                                            │
   A4'  │──┐ sign with the new key from now on       │
        │◄─┘ delete the old key                      │
```

`sub` is unchanged because it derives from `device_id`. The old cert stays valid until its `exp`, so the swap at A4' needs no coordination.

Deleting the old key is not optional: from Android 17 an app targeting API 37+ may own at most 50,000 Keystore keys ([source](https://developer.android.com/about/versions/17/behavior-changes-all#per-app-keystore-limits)).

## 2. iOS — re-attestation is impossible

[`attestKey()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/attestkey(_:clientdatahash:completionhandler:)) is meant to run once per user per device. Renew uses [`generateAssertion()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/generateassertion(_:clientdatahash:completionhandler:)) instead: "There's no restriction on the number of assertions that you can make with a key" ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity#Assert-your-apps-validity-as-necessary)). ⚠️ Whether it contacts Apple is not stated; measure it before relying on renewal working offline.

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
| Fresh device-health signal | ❌ | Apple signs nothing about the device. There is nothing to score, hence no `score` on iOS |

**Freshness cannot be bought by periodically attesting a new key.** `generateKey()` can be called repeatedly, but Apple rate-limits `attestKey()` and counts attested keys as a fraud signal. Dead end, do not revisit.

## 3. Android vs iOS

| | Android | iOS |
|---|---|---|
| Operation | new device key + attestation | `generateAssertion()` |
| Device key after renewal | new | same |
| Calls Apple/Google | ❌ fully local | ⚠️ not stated |
| Quota | ⚠️ none documented | none: "no restriction on the number of assertions" |
| `score` recomputed | ✅ | — no `score` field |
| Catches mid-life rooting | ✅ within 24h | ❌ never |
