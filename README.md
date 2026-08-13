# bot-guard

Microservice **độc lập** làm một việc: **cấp cert cho thiết bị**, sau khi phần cứng của máy đã chứng minh được nó là máy thật chạy đúng app.

Không đứng trong đường đi của traffic. Khách cầm public key của mình rồi tự verify ở API Gateway của họ.

Mục tiêu: đảm bảo request đến từ **máy thật, app chính chủ chưa bị sửa** — và cho backend biết **thiết bị nào** đang gọi. Không phải chặn 100%; đủ để giết đường tấn công rẻ-và-scale.

## Vấn đề

Backend không phân biệt được request đến từ app thật hay từ `curl`. Hệ quả: bot đăng ký hàng loạt, scalper gom vé, cào dữ liệu, brute-force OTP.

Các cách chống hiện tại đều thủng vì **kiểm tra ở phía client** — root detection, API key nhúng trong app, device fingerprint. Mà client thì attacker kiểm soát hoàn toàn. Bất cứ thứ gì app tự kiểm tra rồi tự báo cáo, attacker đều sửa được.

## Ý tưởng

Lôi bên thứ ba vào cuộc. **Apple, Google và Huawei đều đã có sẵn hạ tầng hardware attestation** — họ ký xác nhận rằng một khoá cụ thể được sinh ra trong chip bảo mật của một chiếc máy thật, thuộc về đúng app đó. Chữ ký của họ thì attacker không giả được.

Ta dựng một CA đứng trên nền đó:

1. **Thiết bị có identity mật mã học.** Keypair sinh trong phần cứng, private key không bao giờ rời chip. Attacker không copy được identity sang máy khác.

2. **Attestation của nhà sản xuất chỉ dùng một lần lúc cấp cert**, không dùng mỗi request. Runtime không gọi ra ngoài → nhanh, không tốn quota, không phụ thuộc uptime của họ.

3. **Cert ngắn hạn thay cho revocation list.** Hết hạn thì renew. Không cần CRL/OCSP, không cần query DB để biết cert còn sống.

4. **Verify stateless bằng một public key.** Không query DB, không gọi ra ngoài, không giữ state. Chỗ nào cũng verify được.

5. **Mình không đứng trong đường traffic.** Khách verify tại API Gateway của họ. Mình không thấy dữ liệu của họ, không thêm latency, không thành single point of failure.

## Mô hình

```
        ┌────────── ENROLL (1 lần / lần cài app) ───────────┐

   Mobile App                    BotGuard (CA)         Apple/Google/Huawei
        │                              │                        │
   B1   │── xin challenge ────────────►│                        │
        │◄── nonce, TTL ngắn ──────────│                        │
        │                              │                        │
   B2   │  sinh keypair TRONG phần cứng                         │
        │  private key không bao giờ rời chip                   │
        │                              │                        │
   B3   │── xin vendor attest ─────────────────────────────────►│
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
        │    ngắn hạn, chứa pubkey     │                        │
        │    thiết bị + thông tin máy  │                        │


        ┌──────────── RUNTIME (mỗi request) ──────────────┐

                          BotGuard KHÔNG có mặt ở đây

   Mobile App                                  API Gateway của khách
        │                                                │
        │─ request                                       │
        │  + cert                                        │
        │  + chữ ký lên (cert ‖ digest payload) ────────►│
        │                                                │ 1. verify cert
        │                                                │    bằng pubkey BotGuard
        │                                                │ 2. cert còn hạn?
        │                                                │ 3. verify chữ ký
        │                                                │    bằng pubkey trong cert
        │                                                │
        │◄─────────────── response ──────────────────────│ ✅ cho qua
```

Bước 1–3 là hai phép verify ECDSA và một phép so sánh thời gian. Không gọi mạng, không DB, không state. Public key của BotGuard là hằng số, nhúng thẳng vào code khách hoặc lấy từ JWKS lúc khởi động.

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
| Ký request | assertion, không ký được dữ liệu tuỳ ý | raw ECDSA | raw ECDSA |
| Attest lại lúc renew cert | ❌ giới hạn 1 lần/lần cài | ✅ | ✅ |
| Trust anchor | Apple root | Google root (2 cái) | ⚠️ nhiều khả năng Huawei PKI |
| Cap trust level | medium | high | medium |

Ba hệ quả:

- **iOS cần một khoá thứ hai.** Key App Attest không ký được dữ liệu tuỳ ý, chỉ ký qua `generateAssertion()`. Nên lúc enroll, ta dùng assertion để bind một khoá P-256 thường trong Secure Enclave vào khoá đã được Apple attest. Runtime từ đó cả ba nền tảng ký giống hệt nhau — khách chỉ verify một kiểu. Xem Q2.
- **Renew cert không phải lúc nào cũng là dịp attest lại.** Trên Android/Huawei thì có, và đó là cách bắt máy bị root *sau khi* enroll. Trên iOS thì không — cert ngắn hạn ở đây chỉ còn tác dụng revocation, không mang tín hiệu mới.
- **Trust anchor phải chọn theo hãng máy, không phải một root cố định.** Máy Huawei hậu 2019 không được Google GMS-certify nên attestation của nó gần như chắc chắn neo vào PKI của Huawei. Mọi thư viện verify Android sẵn có đều hard-code Google root và sẽ từ chối thẳng máy Huawei.

### Khoá sống được bao lâu

Identity gắn với **từng lần cài app**, không phải từng máy. Nhưng hai nền tảng hành xử khác nhau, và SDK khai thác đúng chỗ khác nhau đó:

- **iOS: giữ được khoá qua lần cài lại.** Khoá ký request nằm trong keychain, sống sót khi gỡ app. Cài lại thì đọc lại keychain, dùng luôn, **không gọi `attestKey()` lần nữa** — đúng chỗ Apple giới hạn. Đây là hành vi không có tài liệu bảo đảm (Apple từng thử đổi ở iOS 10.3 rồi rollback), nên vẫn phải có đường enroll lại, chỉ là hiếm khi chạy.
- **Android: gỡ app là mất khoá, chắc chắn** — hệ thống chủ động xoá theo UID. Không có cơ chế nào giữ lại được, và **cũng không cần**: Android không giới hạn số lần attestation, enroll lại chỉ tốn vài trăm ms im lặng.

Nên **enroll lại phải là đường tự động, im lặng, rẻ** trên cả hai. Riêng iOS, Apple còn đếm số khoá đã attest trên mỗi máy như tín hiệu gian lận — user hay cài lại app sẽ trông giống device farm, nên tiết kiệm được lần attest nào là quý lần đó.

Một thứ **không** làm được: device identifier ổn định. Không nền tảng nào cấp cho bên thứ ba. Nghĩa là *"máy bị chặn không rửa sạch được bằng cách cài lại app"* nằm ngoài tầm với ở v1 — cái làm được là reputation theo lần cài. Chi tiết: [docs/01 §4](docs/01-platform-feasibility.md).

Chi tiết từng API, OID, root CA và những chỗ chưa xác minh được: [docs/01-platform-feasibility.md](docs/01-platform-feasibility.md).

## Nó KHÔNG giải quyết gì

Quan trọng ngang phần trên. Ba ảo tưởng cần tránh:

- **Không phải chống root.** Chỉ Android nói được máy có root hay không. iOS **mù với jailbreak** — attestation của Apple chỉ nói "khoá nằm trong chip máy Apple thật, đúng app", một chiếc máy jailbreak vẫn attest thành công bình thường. Huawei thì có API kiểm tra nhưng chạy ở local, app tự gọi tự đọc, attacker patch được. Xem bảng ở trên.

- **Không chặn được device farm máy thật.** Đây là bài toán kinh tế, không phải bài toán tuyệt đối: mục tiêu là giết đường tấn công rẻ-và-scale, ép attacker vào chi phí phần cứng thật. Rủi ro tồn dư chấp nhận được.

- **Không thay thế lớp định danh người dùng.** Attestation trả lời *"request từ app thật trên máy thật"*, không trả lời *"người thật, duy nhất"*. Backend khách vẫn cần eKYC/SĐT + rate-limit theo người.

Thêm một non-goal: **không đưa bất kỳ logic quyết định nào vào app.** App chỉ vận chuyển. Mọi phán quyết nằm ở server.

## Cert trông như thế nào

Không dùng X.509 — cồng kềnh, và bắt khách kéo thư viện ASN.1 vào chỉ để đọc vài trường. Dùng **JWS compact, ES256**: ba đoạn base64url nối bằng dấu chấm, thư viện JWT nào cũng đọc được, không phải viết parser.

```json
{
  "iss": "https://botguard.example.com",
  "sub": "dev_01J8XK3M2P",
  "aud": "com.khach.app",
  "iat": 1786435200,
  "exp": 1786521600,

  "cnf": { "jwk": { "kty":"EC","crv":"P-256","x":"...","y":"..." } },

  "plat":  "android",
  "trust": "high",
  "sec":   "strongbox",
  "boot":  "green",
  "locked": true,
  "patch": "2026-07-05"
}
```

`cnf.jwk` là **public key của thiết bị** — chỗ này làm cert khác một bearer token. Mọi trường còn lại lấy từ dữ liệu do nhà sản xuất ký, không có gì app tự khai.

Lưu ý về `plat: ios`: **Apple không ký bất kỳ thông tin nào về thiết bị.** Không model, không OS version, không jailbreak. Cert iOS chỉ có `trust`, `sec: secure_enclave` và app ID — nghèo hơn Android, đó là cap của nền tảng.

## Khách verify thế nào

App gửi kèm mỗi request:

```
X-BotGuard-Cert: <JWS compact>
X-BotGuard-TS:   1786435612
X-BotGuard-Sig:  <ECDSA P-256, base64url>
```

Chữ ký lên canonical string, cố định và tối giản:

```
<method> ‖ "\n" ‖ <path + query> ‖ "\n" ‖ <ts> ‖ "\n" ‖ SHA256(body)
```

Phía khách, đủ trong khoảng 20 dòng:

1. Verify `X-BotGuard-Cert` bằng public key của BotGuard → lấy `cnf.jwk`.
2. `exp` chưa qua.
3. `ts` nằm trong verify window ±60 giây so với đồng hồ server.
4. Verify `X-BotGuard-Sig` trên canonical string bằng `cnf.jwk`.

Xong. Không state, không mạng, không DB.

**Một lưu ý về AWS:** Lambda authorizer kiểu REQUEST **không nhận được body** — đó là thiết kế của AWS. Nếu verify ở authorizer thì `SHA256(body)` phải đưa lên header và authorizer không tự kiểm được nó có khớp body thật không. Đơn giản nhất là verify ngay trong handler, chỗ đó có sẵn body.

Mình cũng host `/.well-known/jwks.json` để khách rotate khoá CA mà không phải deploy lại.

## Phạm vi v1

**Trong:**

App phân phối dạng **APK**. Điều này quyết định luôn nhánh Huawei: máy HarmonyOS 5 (NEXT) không cài được APK, nên toàn bộ user Huawei nằm ở **EMUI / HarmonyOS ≤ 4** — nhánh có nhân AOSP.

- Backend Go: CA — cấp cert, renew, revoke. Không có gateway, không đứng trong đường traffic.
- Verify iOS App Attest.
- Verify Android Key Attestation + Play Integrity.
- Verify máy Huawei EMUI: cùng API `AndroidKeyStore`, nhưng **trust anchor riêng** + HMS Safety Detect thay Play Integrity.
- Trust anchor chọn theo hãng máy: hai root CA của Google (RSA cũ + ECDSA P-384 mới — mốc chuyển đã qua từ 2026-04) và root của Huawei.
- Check CRL của Google (`android.googleapis.com/attestation/status`).
- Cert ngắn hạn + luồng renew background.
- Endpoint JWKS để khách lấy public key và rotate khoá.
- Enroll lại tự động khi khoá mất — đường thường xuyên, không phải nhánh lỗi.
- SDK iOS (Swift), Android (Kotlin), Flutter (plugin bridge): giữ khoá, enroll, renew, ký request. iOS tìm khoá trong keychain trước khi attest; Android cứ enroll lại.
- Thư viện verify mẫu cho khách: Go, Node, Python. Mỗi cái ~20 dòng, có test vector.

**Ngoài:**

| Hạng mục | Lý do |
|---|---|
| **Reverse proxy / gateway** | Khách tự verify. Mình không nhận traffic, không thấy dữ liệu của họ, không thành SPOF |
| **Rate-limit, policy engine** | Khách đã có sẵn ở API Gateway của họ. Cert cho họ `sub` và `trust` để tự áp |
| **Chống replay bằng nonce one-time** | Verify window ±60s là đủ. Nonce store nghĩa là bắt khách nuôi Redis — không xứng với mức đe doạ |
| **Reputation theo thiết bị** | Không nền tảng nào cấp device identifier ổn định cho bên thứ ba. Chỉ làm được reputation theo lần cài |
| HarmonyOS NEXT (`anonAttestKeyItem`) | Không cài được APK. Muốn phủ nhóm này phải viết app ArkTS native — là một product riêng, không phải một verifier thêm |
| Use case offline (quét vé tại cổng) | Kiến trúc khác hẳn, là product riêng |
| Multi-tenant SaaS | Chốt sau; data model có sẵn cột `tenant_id` |
| Web / desktop | Cơ chế khác (WebAuthn, Private Access Tokens) |
| Dashboard UI | v1 dùng SQL + Grafana |
| ML risk scoring | v1 rule-based, giải thích được |

## Việc phải làm trước khi code

Một blocker, không phải câu hỏi thiết kế: **cắm máy Huawei hậu 2019 (Mate 30 trở đi) và dump chain attestation ra xem.** Cần biết nó neo vào root nào và extension nằm ở OID nào — OID của AOSP hay OID riêng của Huawei. Nếu là cái sau thì phải viết parser riêng chứ không chỉ đổi trust anchor, và khối lượng việc cho nhánh Huawei đổi hẳn. Chi tiết: [docs/01 §3.1 và §6](docs/01-platform-feasibility.md).

Kèm theo, đo luôn trên máy Huawei tiền lệnh cấm (P30, Mate 20) — nhóm này từng được Google GMS-certify nên có thể vẫn chain lên Google root và chạy được Play Integrity, tức là đáng `trust: high` chứ không phải `medium`.

## Quyết định cần chốt trước khi code

| # | Câu hỏi | Đề xuất |
|---|---|---|
| Q1 | TTL của cert? | **24 giờ**, tự renew background khi còn 6h. Ngắn = revocation gần như tức thời, khỏi làm CRL/OCSP. Ngắn hơn nữa thì tốn enroll, dài hơn thì máy bị root lọt lâu. |
| Q2 | iOS: khoá ký request là key App Attest hay key riêng trong Secure Enclave? | **Key riêng.** Lúc enroll, attest key A bằng App Attest rồi dùng `generateAssertion(A, SHA256(pubkey B))` để bind B vào A — B vẫn được Apple bảo chứng gián tiếp. Đổi lại, runtime cả ba nền tảng đều là raw ECDSA P-256, khách chỉ verify một kiểu. Nếu dùng thẳng key App Attest thì khách phải parse `authenticatorData` và theo dõi sign counter, tức là phải giữ state — hỏng mất tính chất "verify 20 dòng, không state". Thêm điểm cộng: key keychain sống sót qua gỡ/cài lại app, key App Attest thì không. |
| Q3 | Có attest lại lúc renew cert không? | **Android/Huawei: có** — đây là cách bắt máy bị root sau khi enroll, 1 lượt/máy/ngày, quota chịu được. **iOS: không làm được** (Apple giới hạn 1 lần/lần cài), renew chỉ dựa trên assertion. |
| Q4 | Máy không có hardware attestation thì sao? | Vẫn cấp cert, `trust: low`, để khách tự quyết. **Không hard-block** — phải đo tỉ lệ thật trước khi siết. |
| Q5 | Enroll fail thì sao? | Ba nhánh: **server Apple/Google down** → fail-closed cho enroll mới, cert còn hạn vẫn chạy, renew được grace tối đa 24h. **RKP hết pool key** (Android) → lỗi transient, retry sau ~24h. **RKP từ chối máy** → lỗi permanent, cần đường thoát nếu không nhóm user này không bao giờ enroll được. |
| Q6 | Ngưỡng risk metric của Apple? | Chưa có số. Apple đếm số key đã attest mỗi máy; user hay cài lại app sẽ trông giống device farm. Phải đo thực tế trước khi dùng làm căn cứ chặn. |
| Q7 | Hạ tầng | Go + Postgres (device, cert, audit). Không cần Redis — không có nonce store, không có rate-limit ở phía mình. CA private key trong KMS/HSM, **không** để file trên đĩa. |

## Định nghĩa thành công

| Attack vector | Sau khi có service |
|---|---|
| Script/curl gọi thẳng API | **Bất khả** — không có cert, không ký được |
| App repackage / re-sign | **Bất khả** — sai signing cert digest (cả 3 nền tảng đều đưa vào attestation) |
| Emulator farm | **Bất khả** — iOS không chạy Simulator, Android/Huawei không có hardware-backed key nên không ra nổi attestation hợp lệ |
| Replay request đã bắt được | Verify window 60 giây, và chỉ replay lại **đúng request đó**. Chấp nhận được — bịt kín cần nonce store ở phía khách, không xứng công |
| Máy root + Frida | **Android: chặn được phần lớn**, rớt ở lần renew. **iOS: không chặn được** — App Attest mù với jailbreak. **Huawei: yếu hơn Android** — có SysIntegrity nhưng không có verified boot state |
| Máy root, trích được private key | Không thể trích — key nằm trong Secure Enclave/TEE. Attacker chỉ dùng được key **trên chính máy đó**, không nhân bản sang máy khác |
| Device farm máy thật | Làm được, nhưng $/đơn vị cao → **rủi ro chấp nhận được** |

Đây là bài toán kinh tế, không phải bài toán tuyệt đối. Chặn được **95%** là tốt lắm rồi; 5% còn lại đắt gấp nhiều lần để bịt và không đáng.

Chỉ số nghiệm thu: bot bị chặn ≥ **95%** so với baseline · false positive ≤ **0.5%** · chi phí verify phía khách ≤ **1ms/request** · enroll p95 ≤ **1.5s**.

## Thuật ngữ

Quy ước cho toàn bộ doc trong repo: thuật ngữ kỹ thuật **giữ nguyên tiếng Anh** — enroll, renew, revoke, attestation, transient/permanent, freshness, canonical string, hard-block, background, raw ECDSA, hardware-backed key, identity/identifier… Chỉ tiếng Việt phần diễn giải. Dịch thuật ngữ ra chỉ tổ khó tra và khó đọc.

| Từ | Nghĩa |
|---|---|
| **Enrollment** | Đăng ký thiết bị, cấp cert. Một lần cho mỗi lần cài app. |
| **Renew** | Cấp lại cert trước khi hết hạn. Trên Android/Huawei kèm attest lại; trên iOS thì không. |
| **Freshness** | Bằng chứng attestation *vừa mới sinh ra*, không phải hàng cũ đem replay — do challenge của mình được bind vào. Không nói gì về nội dung bên trong. |
| **Attestation** | Bằng chứng do Apple/Google/Huawei ký, chứng minh key sinh từ phần cứng + app chính chủ. Chỉ dùng lúc enroll/renew. |
| **Enrollment request** | Payload app gửi lên để xin cert. Cố ý **không** gọi là CSR: trên iOS app không biết public key của chính mình nên không tạo được PKCS#10 thật. |
| **Device Certificate** | JWS do CA của ta ký, chứa device_id, public key thiết bị, trust level, hạn dùng. Gọi là "cert" theo vai trò, không phải theo định dạng X.509. |
| **Request signature** | Chữ ký của thiết bị lên canonical string của request. Mỗi request một chữ ký. |
| **Trust level** | `high` / `medium` / `low`, suy ra từ security level + verdict Play Integrity. Cap của iOS và Huawei là `medium`. |

## Doc

| Doc | Nội dung |
|---|---|
| [docs/01-platform-feasibility.md](docs/01-platform-feasibility.md) | Điều tra khả thi iOS/Android/Huawei — API, OID, root CA, ràng buộc, cái làm được và không làm được |

Viết tiếp sau khi chốt các câu hỏi trên: kiến trúc chi tiết, protocol/API, spec verify từng nền tảng, thiết kế Go, SDK iOS/Android/Flutter, threat model, vận hành.
