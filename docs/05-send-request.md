# Send request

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

Steps 1–4 are two ECDSA verifications and one clock comparison: no network, no DB, no state. Step 5 is the customer's business logic on [`sub`](02-cert.md#sub) — the only state anywhere in the system is their own table of "which `sub` already claimed a slot".

Signing happens only on protected requests, a few per session. Neither Google nor Apple publishes how long a TEE or Secure Enclave signature takes, and at this rate it does not decide the design.

**AWS note:** a REQUEST-type Lambda authorizer **does not receive the body**. Verify inside the handler instead, where the body is available.

We host `/.well-known/jwks.json` so customers can follow CA key rotation without redeploying.
