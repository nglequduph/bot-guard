# bot-guard

Microservice **độc lập** đóng 2 vai: **CA cấp chứng chỉ cho thiết bị** + **API Gateway verify chữ ký rồi forward request vào backend của khách**.

Mục tiêu duy nhất: đảm bảo request đi vào backend đến từ **máy thật, app chính chủ chưa bị sửa** — và cho backend biết **thiết bị nào** đang gọi.

## Vấn đề

Backend không phân biệt được request đến từ app thật hay từ `curl`. Hệ quả: bot đăng ký hàng loạt, scalper gom vé, cào dữ liệu, brute-force OTP.

Các cách chống hiện tại đều thủng vì **kiểm tra ở phía client** — root detection, API key nhúng trong app, device fingerprint. Mà client thì attacker kiểm soát hoàn toàn. Bất cứ thứ gì app tự kiểm tra rồi tự báo cáo, attacker đều sửa được.

## Ý tưởng

Lôi bên thứ ba vào cuộc. **Apple, Google và Huawei đều đã có sẵn hạ tầng chứng thực phần cứng** — họ ký xác nhận rằng một khoá cụ thể được sinh ra trong chip bảo mật của một chiếc máy thật, thuộc về đúng app đó. Chữ ký của họ thì attacker không giả được.

Ta dựng một CA đứng trên nền đó:

1. **Thiết bị có danh tính mật mã học.** Keypair sinh trong phần cứng, private key không bao giờ rời chip. Attacker không copy được danh tính sang máy khác.

2. **Attestation của nhà sản xuất chỉ dùng một lần lúc cấp chứng chỉ**, không dùng mỗi request. Runtime không gọi ra ngoài → nhanh, không tốn quota, không phụ thuộc uptime của họ.

3. **Chứng chỉ ngắn hạn thay cho revocation list.** Hết hạn thì gia hạn. Không cần CRL/OCSP, không cần query DB để biết cert còn sống.

4. **Gateway verify stateless** bằng public key của CA → scale ngang thoải mái.

5. **Backend của khách không phải sửa gì** ngoài việc đọc thêm vài HTTP header. Giống hệt cách API Gateway của AWS bơm `x-amzn-*` vào request.

## Mô hình

```
        ┌────────── ĐĂNG KÝ (1 lần / lần cài app) ──────────┐

   Mobile App                    BotGuard (CA)         Apple/Google/Huawei
        │                              │                        │
   B1   │── xin challenge ────────────►│                        │
        │◄── nonce, TTL ngắn ──────────│                        │
        │                              │                        │
   B2   │  sinh keypair TRONG phần cứng                         │
        │  private key không bao giờ rời chip                   │
        │                              │                        │
   B3   │── xin nhà sản xuất chứng thực ───────────────────────►│
        │   (gắn chặt vào nonce ở B1)  │                        │
        │◄── attestation đã ký, kèm chain lên root CA ──────────│
        │                              │                        │
   B4   │── xin cấp cert + attestation►│                        │
        │                              │ verify chain lên root  │
        │                              │ challenge khớp nonce?  │
        │                              │ đúng app không?        │
        │                              │ máy sạch tới mức nào?  │
        │                              │                        │
        │◄── Device Certificate ───────│ ✅ ký bằng CA key      │
        │    ngắn hạn, có trust level  │                        │


        ┌──────────── CHẠY THẬT (mỗi request) ────────────┐

   Mobile App              BotGuard (Gateway)          Backend của khách
        │                          │                            │
        │─ request + cert +        │                            │
        │  chữ ký lên request ────►│  (iOS: assertion,          │
        │                          │   Android/Huawei: ECDSA)   │
        │                          │ verify cert (CA của mình)  │
        │                          │ verify chữ ký lên request  │
        │                          │ chống replay               │
        │                          │ áp policy / rate-limit     │
        │                          │                            │
        │                          │─ forward request ─────────►│
        │                          │  + device id               │
        │                          │  + trust level             │
        │                          │                            │
        │◄─────────── response ────┤◄───────────────────────────│
```

## Vì sao nó đứng vững

Toàn bộ hệ thống treo trên **bước B3**. Không có nó, ai cũng tự sinh keypair rồi xin cert được.

Và mấu chốt của B3 là **binding**: attestation phải gắn chặt vào challenge do server sinh ra. Nếu không bind, attacker chỉ cần mua một chiếc máy thật, dump một attestation hợp lệ, rồi tái sử dụng cho vô số khoá tự chế. Bind vào nonce làm mỗi attestation chỉ dùng được **đúng một lần, cho đúng một khoá**.

Điều đáng mừng: cả ba nền tảng đều hỗ trợ binding này, và đều có root CA công khai để verify offline. Đã kiểm chứng — xem [docs/01-platform-feasibility.md](docs/01-platform-feasibility.md).

Điểm khác biệt với CSR đời thật: public key **không phải do app tự khai**. Nó do chính nhà sản xuất đưa ra bên trong attestation. Nhờ vậy không có khe hở "app khai một khoá nhưng attest một khoá khác".

## Ba nền tảng không giống nhau

Sơ đồ trên là mẫu số chung. Chỗ khác nhau thì thật, và ảnh hưởng trực tiếp tới thiết kế — đừng gộp:

| | iOS | Android (GMS) | Huawei (EMUI, app APK) |
|---|---|---|---|
| Biết bootloader khoá / verified boot | ❌ | ✅ trong chính cert | ❌ |
| Tín hiệu root/jailbreak do server ký | ❌ | ✅ Play Integrity | ⚠️ HMS Safety Detect, yếu hơn |
| App biết public key của chính nó | ❌ | ✅ | ✅ |
| Ký request | assertion, không ký được dữ liệu tuỳ ý | ECDSA thô | ECDSA thô |
| Attest lại lúc gia hạn cert | ❌ giới hạn 1 lần/lần cài | ✅ | ✅ |
| Trust anchor | Apple root | Google root (2 cái) | ⚠️ nhiều khả năng Huawei PKI |
| Trần trust level hợp lý | medium | high | medium |

Ba hệ quả:

- **Gateway phải verify hai định dạng chữ ký.** iOS chỉ có `generateAssertion()` — không ký được canonical form của request. Đổi lại, iOS được sign counter tăng đều để phát hiện clone.
- **Gia hạn cert không phải lúc nào cũng là dịp attest lại.** Trên Android/Huawei thì có, và đó là cách bắt máy bị root *sau khi* enroll. Trên iOS thì không — cert ngắn hạn ở đây chỉ còn tác dụng revocation, không mang tín hiệu mới.
- **Trust anchor phải chọn theo hãng máy, không phải một root cố định.** Máy Huawei hậu 2019 không được Google chứng nhận nên attestation của nó gần như chắc chắn neo vào PKI của Huawei. Mọi thư viện verify Android sẵn có đều hard-code Google root và sẽ từ chối thẳng máy Huawei.

### Khoá sống được bao lâu

Danh tính gắn với **từng lần cài app**, không phải từng máy. Nhưng ba nền tảng hành xử khác nhau, và chỗ này quyết định bao nhiêu user bị đá về enroll lại một cách oan uổng:

- **Android/EMUI: gỡ app là mất khoá, chắc chắn.** Hệ thống chủ động xoá theo UID của app.
- **iOS: không đảm bảo, theo cả hai chiều.** Cài lại đúng version cũ thì khoá còn dùng được; cài lại sau khi app đã lên version mới thì hỏng (`invalidKey`, Apple đang chờ sửa); khôi phục máy mới từ backup thì `keyId` đi theo còn khoá thì không.

Nên **enroll lại phải là đường tự động, im lặng, rẻ** — không phải nhánh lỗi hiếm gặp. Và Apple đếm số khoá đã attest trên mỗi máy như tín hiệu gian lận, nên user hay cài lại app sẽ trông giống device farm; ngưỡng phải tính đến chuyện đó.

Chi tiết từng API, OID, root CA và những chỗ chưa xác minh được: [docs/01-platform-feasibility.md](docs/01-platform-feasibility.md).

## Nó KHÔNG giải quyết gì

Quan trọng ngang phần trên. Ba ảo tưởng cần tránh:

- **Không phải chống root.** Chỉ Android nói được máy có root hay không. iOS **mù với jailbreak** — chứng thực của Apple chỉ nói "khoá nằm trong chip máy Apple thật, đúng app", một chiếc máy jailbreak vẫn attest thành công bình thường. Huawei thì có API kiểm tra nhưng chạy ở local, app tự gọi tự đọc, attacker patch được. Xem bảng ở trên.

- **Không chặn được device farm máy thật.** Đây là bài toán kinh tế, không phải bài toán tuyệt đối: mục tiêu là giết đường tấn công rẻ-và-scale, ép attacker vào chi phí phần cứng thật. Rủi ro tồn dư chấp nhận được.

- **Không thay thế lớp định danh người dùng.** Attestation trả lời *"request từ app thật trên máy thật"*, không trả lời *"người thật, duy nhất"*. Backend khách vẫn cần eKYC/SĐT + rate-limit theo người.

Thêm một non-goal: **không đưa bất kỳ logic quyết định nào vào app.** App chỉ vận chuyển. Mọi phán quyết nằm ở server.

## Backend khách thấy gì

Gateway forward nguyên request, bơm thêm header. Đây là toàn bộ mặt tiếp xúc — backend khách không sửa gì khác:

```
X-BotGuard-Device-Id:    dev_01J8XK3M2P
X-BotGuard-Trust:        high | medium | low
X-BotGuard-Platform:     ios | android | huawei
X-BotGuard-Sec-Level:    secure_enclave | strongbox | tee | software
X-BotGuard-Verified:     true
```

Mô hình tham chiếu: AWS API Gateway bơm `x-amzn-*`.

## Phạm vi v1

**Trong:**

App phân phối dạng **APK**. Điều này quyết định luôn nhánh Huawei: máy HarmonyOS 5 (NEXT) không cài được APK, nên toàn bộ user Huawei nằm ở **EMUI / HarmonyOS ≤ 4** — nhánh có nhân AOSP.

- Backend Go: CA (enroll, renew, revoke) + Gateway (verify, forward).
- Verify iOS App Attest.
- Verify Android Key Attestation + Play Integrity.
- Verify máy Huawei EMUI: cùng API `AndroidKeyStore`, nhưng **trust anchor riêng** + HMS Safety Detect thay Play Integrity.
- Trust anchor chọn theo hãng máy: hai root CA của Google (RSA cũ + ECDSA P-384 mới — mốc chuyển đã qua từ 2026-04) và root của Huawei.
- Check CRL của Google (`android.googleapis.com/attestation/status`).
- Device certificate ngắn hạn + luồng gia hạn.
- Ký request phía client + chống replay.
- Enroll lại tự động khi khoá mất — đường thường xuyên, không phải nhánh lỗi.
- Policy theo security level + rate-limit theo device.
- Shadow mode (verify, log, vẫn cho qua) để rollout an toàn.
- SDK iOS (Swift), Android (Kotlin), Flutter (plugin bridge).

**Ngoài:**

| Hạng mục | Lý do |
|---|---|
| HarmonyOS NEXT (`anonAttestKeyItem`) | Không cài được APK. Muốn phủ nhóm này phải viết app ArkTS native — là một product riêng, không phải một verifier thêm |
| Use case offline (quét vé tại cổng) | Kiến trúc khác hẳn, là product riêng |
| Multi-tenant SaaS | Chốt sau; data model có sẵn cột `tenant_id` |
| Web / desktop | Cơ chế khác (WebAuthn, Private Access Tokens) |
| Dashboard UI | v1 dùng SQL + Grafana |
| ML risk scoring | v1 rule-based, giải thích được |

## Việc phải làm trước khi code

Một thứ chặn đường, không phải câu hỏi thiết kế: **cắm máy Huawei hậu 2019 (Mate 30 trở đi) và dump chain attestation ra xem.** Cần biết nó neo vào root nào và extension nằm ở OID nào — OID của AOSP hay OID riêng của Huawei. Nếu là cái sau thì phải viết parser riêng chứ không chỉ đổi trust anchor, và khối lượng việc cho nhánh Huawei đổi hẳn. Chi tiết: [docs/01 §3.1 và §6](docs/01-platform-feasibility.md).

Kèm theo, đo luôn trên máy Huawei tiền lệnh cấm (P30, Mate 20) — nhóm này từng được Google chứng nhận nên có thể vẫn chain lên Google root và chạy được Play Integrity, tức là đáng `trust: high` chứ không phải `medium`.

## Quyết định cần chốt trước khi code

| # | Câu hỏi | Đề xuất |
|---|---|---|
| Q1 | Định dạng device certificate: X.509 hay JWS/CWT? | **X.509**. Đúng mental model CA, dùng `crypto/x509` sẵn, mở đường mTLS sau này. Đổi lại cồng kềnh hơn (~1KB vs ~400B mỗi request). |
| Q2 | Cert đi kèm request qua HTTP header hay mTLS? | **Header** ở v1. mTLS trên mobile làm được nhưng đau, và load balancer phải passthrough TLS. Bảo mật tương đương vì đã có chữ ký lên request. |
| Q3 | TTL của device certificate? | **24 giờ**, tự gia hạn trong nền khi còn 6h. Ngắn = revocation gần như tức thời, khỏi làm CRL/OCSP. |
| Q4 | Chuẩn ký request? | **RFC 9421 (HTTP Message Signatures)**. Canonicalization là chỗ dễ sai nhất, đừng tự chế. Đổi lại phải tự implement bên client. |
| Q5 | Gateway chạy reverse proxy hay auth service? | **Cả hai**, reverse proxy trước. Auth-service để dành cho khách đã có Envoy/Kong. |
| Q6 | Có attest lại lúc gia hạn cert không? | **Android/Huawei: có** — đây là cách bắt máy bị root sau khi enroll, 1 lượt/máy/ngày, quota chịu được. **iOS: không làm được** (Apple giới hạn 1 lần/lần cài), chỉ có assertion + sign counter. |
| Q7 | iOS: khoá định danh là key App Attest hay key riêng trong Secure Enclave? | **Dùng luôn key App Attest.** Giữ được bất biến "key được attest = key ký request" trên cả ba nền tảng. Giá phải trả: gateway verify 2 định dạng chữ ký, **và** chịu chuyện key App Attest hỏng sau khi app lên version mới. Phương án key riêng cho chữ ký đồng nhất và bền hơn qua cài lại (keychain sống sót qua gỡ app), nhưng mất bảo chứng của Apple rằng key nằm trong Secure Enclave. Đánh đổi thật, không một chiều. |
| Q8 | Máy không có hardware attestation thì sao? | Cấp cert `trust: low`, vẫn forward, để backend tự quyết. **Không chặn cứng** — phải đo tỉ lệ thật trong shadow mode trước khi siết. |
| Q9 | Enroll fail thì sao? | Ba nhánh khác nhau: **server Apple/Google down** → fail-closed cho enroll mới, cert còn hạn vẫn chạy, gia hạn được grace tối đa 24h. **RKP hết pool key** (Android) → lỗi tạm thời, retry sau ~24h. **RKP từ chối máy** → lỗi vĩnh viễn, cần đường thoát nếu không nhóm user này không bao giờ enroll được. |
| Q10 | Ngưỡng risk metric của Apple? | Chưa có số. Apple đếm số key đã attest mỗi máy; user hay cài lại app sẽ trông giống device farm. Phải đo trong shadow mode. |
| Q11 | Hạ tầng | Go + Postgres (device, cert, audit) + Redis (nonce, rate-limit, cache). CA private key trong KMS/HSM, **không** để file trên đĩa. |

## Định nghĩa thành công

| Đường tấn công | Sau khi có service |
|---|---|
| Script/curl gọi thẳng API | **Bất khả** — không có device cert, không ký được |
| App repackage / re-sign | **Bất khả** — sai signing cert digest (cả 3 nền tảng đều đưa vào attestation) |
| Emulator farm | **Bất khả** — iOS không chạy Simulator, Android/Huawei không có key phần cứng nên không ra nổi attestation hợp lệ |
| Replay request đã bắt được | **Bất khả** — nonce one-time + TTL ngắn |
| Máy root + Frida | **Android: chặn được phần lớn**, rớt ở lần gia hạn. **iOS: không chặn được** — App Attest mù với jailbreak. **Huawei: yếu hơn Android** — có SysIntegrity nhưng không có verified boot state |
| Device farm máy thật | Làm được, nhưng $/đơn vị cao → **rủi ro chấp nhận được** |

Chỉ số nghiệm thu: bot bị chặn ≥ **95%** so với baseline đo trong shadow mode · false positive ≤ **0.5%** · latency gateway thêm vào p95 ≤ **15ms** · enroll p95 ≤ **1.5s**.

## Thuật ngữ

| Từ | Nghĩa |
|---|---|
| **Enrollment** | Đăng ký thiết bị, cấp cert. Một lần cho mỗi lần cài app. |
| **Attestation** | Bằng chứng do Apple/Google/Huawei ký, chứng minh key sinh từ phần cứng + app chính chủ. Chỉ dùng lúc enroll/renew. |
| **Enrollment request** | Payload app gửi lên để xin cert. Cố ý **không** gọi là CSR: trên iOS app không biết public key của chính mình nên không tạo được PKCS#10 thật. |
| **Device Certificate** | Cert do CA của ta cấp, chứa device_id + trust level + hạn dùng. |
| **Request signature** | Chữ ký của thiết bị lên chính request HTTP đang gửi. Mỗi request một chữ ký. |
| **Trust level** | `high` / `medium` / `low`, suy ra từ security level + verdict Play Integrity. Trần của iOS và Huawei là `medium`. |
| **Shadow mode** | Verify và log đầy đủ nhưng vẫn forward hết — để đo trước khi bật chặn. |

## Doc

| Doc | Nội dung |
|---|---|
| [docs/01-platform-feasibility.md](docs/01-platform-feasibility.md) | Điều tra khả thi iOS/Android/Huawei — API, OID, root CA, ràng buộc, cái làm được và không làm được |

Viết tiếp sau khi chốt các câu hỏi trên: kiến trúc chi tiết, protocol/API, spec verify từng nền tảng, thiết kế Go, SDK iOS/Android/Flutter, threat model, vận hành.
