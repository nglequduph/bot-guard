# Send request

**BotGuard is not here. The hardware is: it signs every protected request.**

The **protected endpoints** are the actions where a scripted call does damage, such as a ticket transfer or a lottery entry. The backend rejects an unsigned request to them; every other endpoint keeps only the login. The app signs only requests to protected endpoints.

```
   Mobile App                                     Backend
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

The signature uses the JWS `ES256` encoding ([RFC 7518 §3.4](https://datatracker.ietf.org/doc/html/rfc7518#section-3.4)), the same as the cert, so the backend needs one algorithm for both. It covers a canonical string, fixed and minimal:

```
<method> ‖ "\n" ‖ <path + query> ‖ "\n" ‖ <ts> ‖ "\n" ‖ SHA256(body)
```

Steps 1–4 are two ECDSA verifications and one clock comparison: no network, no DB, no state. Step 5 is business logic on [`sub`](02-cert.md#sub) — the only state anywhere in the system is the backend's own table of "which `sub` already claimed a slot".

Signing happens only on protected requests, a few per session. Neither Google nor Apple publishes how long a TEE or Secure Enclave signature takes, and at this rate it does not decide the design.

We host `/.well-known/jwks.json` so the backend can follow CA key rotation without redeploying.

## AWS API Gateway

A REQUEST-type Lambda authorizer **does not receive the body**: it gets "a combination of headers, query string parameters, stageVariables, and $context variables" ([source](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-use-lambda-authorizer.html#api-gateway-lambda-authorizer-choose)). Steps 1–3 fit in the authorizer; step 4 covers `SHA256(body)`, so it runs in the backend handler, where the body is available.
