# 00 — Scope

## 1. Bài toán

Backend không phân biệt được request đến từ app thật hay từ `curl`. Hệ quả: bot đăng ký hàng loạt, scalper gom vé, cào dữ liệu, brute-force OTP.

Các cách chống hiện tại đều thủng vì **kiểm tra ở phía client** (root detection, API key nhúng trong app, device fingerprint) — mà client thì attacker kiểm soát hoàn toàn.

Lời giải: **danh tính thiết bị dựa trên khoá phần cứng**, với Apple/Google đóng vai trò bên thứ ba chứng nhận, và server là nơi duy nhất ra quyết định.

## 2. Service này là gì

Một **microservice độc lập**, không dính vào code nghiệp vụ của bất kỳ app nào. Nó có 2 vai:

### Vai 1 — CA (Certificate Authority) cho thiết bị

Cấp chứng chỉ cho từng thiết bị sau khi đã chứng minh được:
- Keypair được sinh trong **phần cứng bảo mật** (Secure Enclave / TEE / StrongBox), private key không trích xuất được.
- App đúng là **bản chính chủ** (đúng bundle ID / package name + signing cert digest).
- Thiết bị **không root, không emulator, bootloader khoá** (Play Integrity + Verified Boot).

Cơ chế giống hệt CA đời thật: app tạo keypair → tạo CSR → **tự ký CSR bằng private key** (chứng minh sở hữu khoá) → gửi kèm attestation của OS → service verify → cấp cert.

### Vai 2 — API Gateway

Đứng trước backend của khách. Mỗi request đi qua:
1. Verify **device certificate** bằng public key của CA (stateless, không query DB).
2. Verify **chữ ký của thiết bị lên chính request đó** (method + path + hash body + timestamp + nonce).
3. Chống replay, áp rate-limit / policy.
4. **Forward** request vào backend của khách, bơm thêm header định danh:
   ```
   X-BotGuard-Device-Id:    dev_01J8XK3M2P
   X-BotGuard-Trust:        high | medium | low
   X-BotGuard-Platform:     ios | android
   X-BotGuard-Sec-Level:    secure_enclave | strongbox | tee | software
   X-BotGuard-Verified:     true
   ```

Backend của khách **không sửa gì cả**, chỉ đọc thêm header. Mô hình tham chiếu: AWS API Gateway + Lambda authorizer.

## 3. Hai luồng

### 3.1 Enrollment — một lần cho mỗi lần cài app

```
App                                    BotGuard                 Apple/Google
 │ tạo keypair trong hardware            │                           │
 │ tạo CSR {pubkey, app_id, device_info} │                           │
 │ tự ký CSR bằng private key            │                           │
 │                                       │                           │
 │ xin attestation, bind vào hash(CSR) ──────────────────────────────►│
 │◄───────────────────────────────────────────────────────────────────│
 │                                       │                           │
 │── POST /v1/enroll ───────────────────►│                           │
 │   {csr, self_signature, attestation}  │ verify chain lên Root CA ─►│
 │                                       │ verify attestation bind    │
 │                                       │   đúng hash(CSR)           │
 │                                       │ verify self_signature      │
 │                                       │ đọc security level         │
 │                                       │ ký cert bằng CA key        │
 │◄── device certificate ────────────────│                           │
```

Attestation của OS được **bind vào hash của CSR** — đây là mấu chốt. Nó chứng minh chính cái public key trong CSR mới là key được sinh trong phần cứng, chứ không phải một key nào khác.

### 3.2 Runtime — mỗi request

```
App                          BotGuard Gateway              Backend khách
 │ ký lên canonical form của request      │                      │
 │── POST /api/... ──────────────────────►│                      │
 │   Authorization: BotGuard <cert>       │ verify cert           │
 │   Signature: <sig>                     │ verify chữ ký request │
 │   Signature-Input: ...                 │ chống replay          │
 │                                        │ policy / rate-limit   │
 │                                        │── forward + header ──►│
 │◄───────────────────────────────────────│◄──────────────────────│
```

Runtime **không gọi Apple/Google** → nhanh, không tốn quota, không phụ thuộc uptime của họ.

## 4. Trong phạm vi (v1)

- Backend Go: CA (enroll, renew, revoke) + Gateway (verify, forward).
- Verify iOS App Attest.
- Verify Android Key Attestation + Play Integrity.
- Device certificate ngắn hạn + luồng gia hạn.
- Ký request phía client + chống replay.
- Policy theo security level + rate-limit theo device.
- Shadow mode (verify, log, nhưng vẫn cho qua) để rollout an toàn.
- SDK iOS (Swift), Android (Kotlin), Flutter (plugin bridge).

## 5. Ngoài phạm vi (v1)

| Hạng mục | Lý do |
|---|---|
| Use case offline (quét vé tại cổng, mục 9.1 README gốc) | Kiến trúc khác hẳn, là product riêng |
| Multi-tenant SaaS | Chốt sau — xem §7 Q1 |
| Huawei HMS / máy không có Google Play Services | Đường verify hoàn toàn khác |
| Web / desktop | Cơ chế khác (WebAuthn, Private Access Tokens) |
| Dashboard UI | v1 dùng SQL + Grafana |
| ML risk scoring | v1 rule-based, giải thích được |

## 6. Non-goals

- **Không** đưa bất kỳ logic quyết định nào vào app. App chỉ vận chuyển.
- **Không** cố chặn 100%. Đây là bài toán kinh tế: giết đường tấn công rẻ-và-scale, ép attacker vào device farm đắt đỏ. Device farm là **rủi ro tồn dư chấp nhận được**.
- **Không** thay thế lớp định danh người dùng. Attestation trả lời *"request từ app thật trên máy thật"*, **không** trả lời *"người thật, duy nhất"*. Backend khách vẫn phải có eKYC/SĐT + rate-limit theo người.
- **Không** làm authentication người dùng. Device identity ≠ user identity.

## 7. Quyết định thiết kế cần chốt trước khi code

| # | Câu hỏi | Đề xuất của tôi |
|---|---|---|
| Q1 | Multi-tenant (nhiều công ty khách) hay single-tenant? | **Single-tenant ở v1**, nhưng data model có sẵn cột `tenant_id`. Multi-tenant kéo theo isolation + billing, làm sau. |
| Q2 | Định dạng device certificate: **X.509** hay **JWS/CWT**? | **X.509**. Đúng mental model CA, dùng được `crypto/x509` sẵn, và mở đường cho mTLS sau này. Đổi lại là cồng kềnh hơn JWS (~1KB vs ~400B mỗi request). |
| Q3 | Cert đi kèm request qua **HTTP header** hay **mTLS**? | **Header** ở v1. mTLS trên iOS/Android làm được nhưng đau (`URLSession` delegate, OkHttp `SSLSocketFactory`), và load balancer phải passthrough TLS. Header đơn giản hơn nhiều, bảo mật tương đương vì đã có chữ ký lên request. |
| Q4 | TTL của device certificate? | **24 giờ**, gia hạn tự động trong nền khi còn 6h. Ngắn = revocation gần như tức thời + attest lại thường xuyên (bắt được máy bị root sau khi enroll). Dài hơn thì phải làm CRL/OCSP thật. |
| Q5 | Chuẩn ký request: **RFC 9421 (HTTP Message Signatures)** hay scheme tự chế? | **RFC 9421**. Có chuẩn rồi thì đừng tự chế — canonicalization là chỗ dễ sai nhất và RFC đã giải quyết. Đổi lại là phải tự implement bên client (thư viện Swift/Kotlin chưa nhiều). |
| Q6 | Gateway chạy **reverse proxy** (traffic đi xuyên qua) hay **auth service** (Nginx/Envoy gọi sang qua `auth_request`)? | **Cả hai**, nhưng làm reverse proxy trước. Chế độ auth-service để dành cho khách đã có Envoy/Kong và không muốn đổi đường traffic. |
| Q7 | Gọi lại Play Integrity lúc **gia hạn cert** hay chỉ lúc **enroll**? | **Cả hai**. Chỉ enroll là mù với máy bị root về sau. Gia hạn 24h/lần → 1 lượt Play Integrity/thiết bị/ngày, quota chịu được. |
| Q8 | Máy **không có hardware attestation** (Android rẻ, iOS simulator) thì sao? | Cấp cert với `trust: low`, vẫn forward, gắn header cho backend tự quyết. **Không chặn cứng** — phải đo tỉ lệ thật trong shadow mode trước khi siết. |
| Q9 | Apple/Google **down** lúc enroll thì sao? | Fail-closed cho enroll mới; cert đang còn hạn vẫn chạy bình thường. Gia hạn được nới hạn thêm (grace) tối đa 24h. |
| Q10 | Ngôn ngữ/hạ tầng | Go + Postgres (device, cert, audit) + Redis (nonce chống replay, rate-limit, cache). CA private key đặt trong KMS/HSM, **không** để file trên đĩa. |
| Q11 | **iOS: khoá định danh là key của App Attest, hay key riêng trong Secure Enclave?** | **(A) Dùng luôn key App Attest.** Android tự nhiên đã là "key mình sinh = key được attest = key ký request"; iOS thì App Attest tự sinh key và chỉ ký được qua `generateAssertion()`. Chọn (A) giữ được đúng bất biến đó trên cả 2 nền tảng — không có khe hở giữa key được attest và key ký request — và được thêm sign counter để phát hiện clone. Giá phải trả: gateway verify 2 định dạng chữ ký. Phương án (B) sinh key riêng trong Keychain cho chữ ký đồng nhất nhưng Apple không xác nhận key đó nằm trong Secure Enclave. |

## 8. Định nghĩa thành công

| Đường tấn công | Sau khi có service |
|---|---|
| Script/curl gọi thẳng API | **Bất khả** — không có device cert, không ký được |
| App repackage / re-sign | **Bất khả** — sai signing cert digest, không `PLAY_RECOGNIZED` |
| Emulator farm | **Bất khả** — rớt `MEETS_DEVICE_INTEGRITY` |
| Máy root + Frida | Chặn được phần lớn; rớt ở lần gia hạn cert nếu root sau khi enroll |
| Replay request đã bắt được | **Bất khả** — nonce one-time + TTL ngắn |
| Device farm máy thật | Làm được, nhưng $/đơn vị cao → **rủi ro chấp nhận được** |

Chỉ số nghiệm thu:
- Bot bị chặn ≥ **95%** so với baseline đo trong shadow mode.
- False positive (máy hợp lệ bị chặn) ≤ **0.5%**.
- Latency gateway thêm vào: p95 ≤ **15ms** (runtime không gọi ra ngoài).
- Enroll: p95 ≤ **1.5s** (có gọi Google).

## 9. Thuật ngữ

| Từ | Nghĩa |
|---|---|
| **Enrollment** | Đăng ký thiết bị, cấp cert. Một lần cho mỗi lần cài app. |
| **Attestation** | Bằng chứng do Apple/Google ký, chứng minh key sinh từ phần cứng + app chính chủ. Chỉ dùng lúc enroll/renew. |
| **CSR** | Certificate Signing Request — app tự ký bằng private key để chứng minh sở hữu khoá. |
| **Device Certificate** | Cert do CA của ta cấp, chứa device_id + trust level + hạn dùng. |
| **Request signature** | Chữ ký của thiết bị lên chính request HTTP đang gửi. Mỗi request một chữ ký. |
| **Trust level** | `high` / `medium` / `low`, suy ra từ security level + verdict Play Integrity. |
| **Shadow mode** | Verify và log đầy đủ nhưng vẫn forward hết — để đo trước khi bật chặn. |
