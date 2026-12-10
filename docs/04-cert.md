# Device certificate

What the backend receives in `X-BotGuard-Cert` and verifies at step 1 of [docs/03](03-send-request.md).

**⚠️ Open: the cert records `bio` ([README §The approach](../README.md#the-approach)), but the format below has no field for it yet.**

## Format

JWS compact, [`ES256`](https://datatracker.ietf.org/doc/html/rfc7518#section-3.4). Not X.509 — the backend should not have to pull in an ASN.1 library just to read a handful of fields.

```json
{
  "iss": "https://botguard.example.com",
  "sub": "dev_7QJ8M2XKPB4NRZ3TFH0V5W6YEC",
  "aud": "com.example.app",
  "iat": 1786435200,
  "exp": 1786521600,

  "cnf": { "jwk": { "kty":"EC","crv":"P-256","x":"...","y":"..." } },

  "plat":  "android",
  "attested": true,
  "tier": "strong",
  "reasons": [],
  "sec":   "tee",
  "boot":  "green",
  "locked": true,
  "patch": "2026-07-05"
}
```

`cnf.jwk` is `pub_dev` — this is what separates the cert from a bearer token: holding the cert signs nothing, because `priv_dev` never leaves the device's secure hardware.

Every other field comes from manufacturer-signed data, **except `sub`**, which derives from the app-declared `device_id`.

`plat: ios` is markedly poorer. Apple signs no device information at all and does not attest where `pub_dev` lives, so the iOS cert drops `tier`, `reasons`, `sec`, `boot`, `locked`, and `patch` entirely:

```json
{
  "iss": "https://botguard.example.com",
  "sub": "dev_7QJ8M2XKPB4NRZ3TFH0V5W6YEC",
  "aud": "com.example.app",
  "iat": 1786435200,
  "exp": 1786521600,

  "cnf": { "jwk": { "kty":"EC","crv":"P-256","x":"...","y":"..." } },

  "plat": "ios",
  "attested": true
}
```

**The backend must branch on `plat`.** A policy written as `tier !== "none"` passes every iOS cert by accident, because the field is absent rather than `none`.

**`attested: false` proves nothing about the phone: a script can get one.** It marks a phone that could not attest ([README §Fallback](../README.md#fallback-for-phones-that-cannot-attest)). Such a cert carries only `sub`, `pub_dev`, `tier: none` and `reasons: ["not_attested"]`, on both platforms.

## `sub`

A hash of `device_id` + `app_id`. The backend uses it to identify **which device, in which app**.

`device_id` is [SSAID](https://developer.android.com/reference/android/provider/Settings.Secure#ANDROID_ID) on Android, and the Keychain-held IDFV on iOS.

Three things **change `sub`**; the last one is an operational trap:

| | Effect | Handling |
|---|---|---|
| Factory reset | that device gets a new `sub` | Intentional. The only clean-slate path |
| Dual-app / secondary user | an extra `sub` appears | ⚠️ **Unsolved.** SSAID is additionally scoped by Android user. iOS is immune, having no multi-user |
| **Rotating the APK signing key** | **every device gets a new `sub`** | SSAID is scoped by *app-signing key*, not by package. Treat it as resetting the entire user base |

## `reasons`

`tier` states the **level**; `reasons` lists **every condition** that lowered it. Always present, always an array, empty for `strong` — a device can fail several ways at once.

```json
{ "tier": "strong", "reasons": [] }
{ "tier": "none",   "reasons": ["bootloader_unlocked", "attestation_key_revoked"] }
```

Codes and tiers: [README §Device tier](../README.md#device-tier--android-and-fallback). Three rules for the backend parsing it:

| | |
|---|---|
| Codes are a **stable enum** | snake_case, append-only, an existing code never changes meaning |
| An unknown code is **adverse** | Never ignore it. A new code is always a newly detected bad signal |
| `tier` follows from `reasons` | A backend that wants to decide for itself can read `reasons` and ignore `tier` |
