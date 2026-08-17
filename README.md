# bot-guard

Microservice **độc lập** làm một việc: **cấp cert cho thiết bị**, sau khi phần cứng của máy đã chứng minh được nó là máy thật chạy đúng app.

Không đứng trong đường đi của traffic. Khách cầm public key của mình rồi tự verify ở API Gateway của họ.

## Mục tiêu ứng dụng

Bài toán cụ thể: **một hành động nhạy cảm chỉ được tính một lần cho một chiếc máy thật.** Đăng ký lottery, giành suất, tạo tài khoản, nhận ưu đãi — thứ mà giá trị nằm ở chỗ *đếm được đầu người*, không phải ở chỗ chặn được lưu lượng.

Nói cách khác, cái phải chặn là **Sybil**: một kẻ tạo ra nhiều identity. Không phải throughput, không phải lạm dụng API nói chung.

> **Đây là câu chốt định hướng toàn bộ thiết kế.** Mọi đánh đổi bên dưới đọc theo nó, và nhiều thứ trông như lỗ hổng bảo mật thì với mục tiêu này lại vô hại. Xem [§Vì sao trích được key vẫn không sao](#vì-sao-trích-được-key-vẫn-không-sao).

## Vấn đề

Backend không phân biệt được request đến từ app thật hay từ `curl`. Hệ quả: một người chạy script đăng ký mười nghìn suất.

Các cách chống hiện tại đều thủng vì **kiểm tra ở phía client** — root detection, API key nhúng trong app, device fingerprint. Mà client thì attacker kiểm soát hoàn toàn. Bất cứ thứ gì app tự kiểm tra rồi tự báo cáo, attacker đều sửa được.

## Ý tưởng

Lôi bên thứ ba vào cuộc. **Apple, Google và Huawei đều đã có sẵn hạ tầng hardware attestation** — họ ký xác nhận rằng một chiếc máy thật, chạy đúng app chưa bị sửa, đã nói ra một câu cụ thể. Chữ ký của họ thì attacker không giả được.

Ta dựng một CA đứng trên nền đó:

1. **Attestation chỉ dùng một lần lúc cấp cert**, không dùng mỗi request. Runtime không gọi ra ngoài → nhanh, không tốn quota, không phụ thuộc uptime của họ.
2. **Khoá ký request là khoá phần mềm do app tự giữ.** Phần cứng chỉ đứng ra bảo chứng nó *một lần* lúc enroll. Xem [§Hai vai, hai khoá](#hai-vai-hai-khoá).
3. **`sub` dẫn xuất từ máy, không phải từ khoá.** `sub = HMAC(k_sub, device_id ‖ app_id)` — một máy ra đúng một `sub`, dù có bao nhiêu bản sao khoá.
4. **Verify stateless bằng một public key.** Không query DB, không gọi ra ngoài, không giữ state. Chỗ nào cũng verify được.
5. **Mình không đứng trong đường traffic.** Khách verify tại API Gateway của họ. Mình không thấy dữ liệu của họ, không thêm latency, không thành SPOF.

## Mô hình

Enroll của hai nền tảng khác nhau về bản chất, vẽ chung một sơ đồ là sai. Runtime thì giống hệt nhau.

### Enroll — Android

```
   Mobile App                                  BotGuard (CA)               Google
        │                                            │                        │
   A1   │── xin challenge ──────────────────────────►│                        │
        │◄── nonce, TTL 300s ────────────────────────│                        │
        │                                            │                        │
   A2   │──┐ sinh keypair Ed25519 bằng software      │                        │
        │  │ device_id = ANDROID_ID (SSAID)          │                        │
        │◄─┘ chal_bind = H(nonce ‖ device_id ‖ pubEd)│                        │
        │                                            │                        │
   A3   │──┐ TEE sinh khoá tạm, tự ký attestation    │                        │
        │◄─┘ chain chứa chal_bind — KHÔNG ra mạng    │                        │
        │                                            │                        │
   A4   │── xin Play Integrity, nonce = chal_bind ───────────────────────────►│
        │◄── JWS token, server Google ký ─────────────────────────────────────│
        │                                            │                        │
   A5   │── enroll ─────────────────────────────────►│                        │
        │                                            │ verify chain (offline) │
        │                                            │ chal_bind khớp cả hai? │
        │                                            │ package + digest đúng? │
        │                                            │── decode PI token ────►│
        │                                            │── CRL check ──────────►│
        │                                            │◄── verdict + status ───│
        │                                            │ ──► trust              │
        │                                            │ ──► sub = HMAC(k_sub,…)│
        │                                            │                        │
        │◄── cert: sub, pubEd, trust ────────────────│ ✅ ký bằng CA key      │
```

**Hai tín hiệu độc lập, hai bên ký khác nhau.** Chain attestation do TEE của chính chiếc máy ký; Play Integrity token do server Google ký. Không cái nào chứa cái nào — verify riêng, rồi mới gộp lại tính `trust`.

**A3 không gọi mạng lần nào.** Attestation key đã nằm sẵn trong TEE từ trước, Google cấp cho máy qua RKP độc lập với enroll của mình. Hệ quả: Google không đếm được số lần attest, cũng không rate-limit được. Quota duy nhất phải để ý là Play Integrity ở A4 — **5 token/phút/instance**.

A5 gửi lên sáu thứ:

| Trường | Là gì | Ai ký |
|---|---|---|
| `nonce` | challenge lấy ở A1 | — |
| `device_id` | SSAID. Server cần nó để **tính lại `chal_bind`** | — app tự khai |
| `pubEd` | public key Ed25519 | — |
| `chain` | X.509 chain attestation | **TEE của máy** |
| `pi_token` | Play Integrity token | **Server Google** |
| `pop` | `Ed25519_sign(privEd, "botguard-pop-v1" ‖ nonce)` | app |

Server tự dựng lại `chal_bind = H(nonce ‖ device_id ‖ pubEd)` từ ba trường đầu, rồi đối chiếu với `attestationChallenge` trong chain **và** nonce trong `pi_token`. Khớp cả hai thì mới chắc `device_id` lẫn `pubEd` đúng là thứ chiếc máy đó công bố, không bị tráo trên đường truyền.

**PoP (Proof of Possession)** chứng minh app đang thực sự cầm `privEd`, chứ không phải nhặt đâu đó một public key rồi khai lên. Ở đây nó là lớp phụ — `pubEd` vốn đã nằm dưới chữ ký TEE qua `chal_bind` — nhưng giữ vì nó bắt được lỗi SDK gửi nhầm `pubEd` không khớp `privEd`. Không có nó thì cert vẫn cấp bình thường rồi **mọi request sau đó verify fail ở phía khách**, hỏng âm thầm và rất khó truy.

### Enroll — iOS

```
   Mobile App                                  BotGuard (CA)                Apple
        │                                            │                        │
   I1   │── xin challenge ──────────────────────────►│                        │
        │◄── nonce, TTL 300s ────────────────────────│                        │
        │                                            │                        │
   I2   │──┐ sinh keypair Ed25519 bằng software      │                        │
        │  │ KHÔNG có device_id nào ổn định          │                        │
        │◄─┘ chal_bind = H(nonce ‖ pubEd)            │                        │
        │                                            │                        │
   I3   │──┐ generateKey() → keyId                   │                        │
        │◄─┘ app KHÔNG biết pubkey của chính nó      │                        │
        │                                            │                        │
   I4   │── attestKey(keyId, chal_bind) ─────────────────────────────────────►│
        │◄── attestation CBOR: x5c, receipt, authData ────────────────────────│
        │                                            │                        │
   I5   │── enroll ─────────────────────────────────►│                        │
        │                                            │ verify x5c (offline)   │
        │                                            │ OID …100.8.2 == nonce? │
        │                                            │ SHA256(pub) == keyId?  │
        │                                            │ rpIdHash == App ID?    │
        │                                            │ counter == 0?          │
        │                                            │── receipt ────────────►│
        │                                            │◄── risk metric ────────│
        │                                            │ ──► trust ≤ medium     │
        │                                            │ ──► sub = ??? (Q3)     │
        │                                            │                        │
        │◄── cert: sub, pubEd, trust ────────────────│ ✅ ký bằng CA key      │
```

Bốn chỗ khác Android, và cả bốn đều là điểm yếu:

| | Android | iOS |
|---|---|---|
| Attestation có gọi mạng | ❌ local | ✅ `attestKey()` gọi server Apple |
| Giới hạn số lần attest | không có | **1 lần / lần cài**. Apple đếm, và coi số lớn là tín hiệu gian lận |
| Tín hiệu root/jailbreak | Play Integrity | **không có gì.** App Attest mù với jailbreak |
| `device_id` ổn định | SSAID | **không có** → `sub` chưa có lời giải, xem Q3 |

Một chỗ nữa dễ vấp ở I3: **app iOS không biết public key của chính nó**, `generateKey()` chỉ trả về `keyId`. Public key chỉ xuất hiện ở phía server, bên trong credCert. Nên payload enroll của iOS không phải CSR, và server phải tự ghép pubkey ra từ chain.

`receipt` là thứ duy nhất Apple cho thêm: CA đổi nó với server Apple lấy **risk metric** — số khoá đã attest của chiếc máy đó. Bất thường cao = tín hiệu device farm. Nhưng user hay gỡ/cài lại app cũng đẩy con số này lên, nên đây là tín hiệu yếu, không dùng làm căn cứ chặn.

Thiếu cả verified boot lẫn tín hiệu jailbreak, nên cap của iOS là `trust: medium`.

### Runtime — chung cho cả hai

**BotGuard không có mặt ở đây. Phần cứng cũng không.**

```
   Mobile App                                  API Gateway của khách
        │                                                │
        │─ request + cert + chữ ký Ed25519 ─────────────►│
        │                                                │ 1. verify cert bằng
        │                                                │    pubkey BotGuard
        │                                                │ 2. cert còn hạn?
        │                                                │ 3. verify chữ ký bằng
        │                                                │    pubEd trong cert
        │                                                │ 4. `sub` này lấy suất chưa?
        │◄─────────────── response ──────────────────────│ ✅ cho qua
```

Bước 1–3 là hai phép verify Ed25519 và một phép so sánh thời gian. Không gọi mạng, không DB, không state. Bước 4 là logic nghiệp vụ của khách, mình không đụng vào.

### `trust` — tín hiệu máy, và chỉ Android có đủ

Ở A5 / I5, CA đọc được trạng thái máy từ **dữ liệu do Apple/Google/Huawei ký**, không phải do app tự khai. Ba mức rời rạc, không phải điểm số 0–100 — để còn giải thích được vì sao một máy bị tụt hạng:

| `trust` | Điều kiện |
|---|---|
| `high` | `sec ∈ {tee, strongbox}` + `boot: green` + `locked: true` + Play Integrity `MEETS_DEVICE_INTEGRITY` trở lên |
| `medium` | Hardware attestation OK nhưng thiếu **một** tín hiệu. Đây là cap của iOS và Huawei — hai nền tảng này không có verified boot |
| `low` | `boot ≠ green`, hoặc Play Integrity rớt, hoặc `sec: software` |

Nó gánh hai việc, cả hai đều thiết yếu cho bài toán Sybil:

- **Quyết định `sub` có tin được không.** `device_id` là thứ app tự đọc rồi tự khai — bản thân nó vô giá trị. Chỉ khi boot xanh **và** Play Integrity đạt thì mới suy ra được không ai inject vào tiến trình → code app chạy nguyên vẹn → giá trị nó khai là thật. `trust: low` thì `sub` phải cấp random và khách từ chối cho lấy suất (Q4).
- **Bắt được máy bị root *sau* khi enroll.** Mỗi lần renew là một lần attest lại. Máy root giữa chừng thì lần renew kế tiếp tụt xuống `low`. Cửa sổ lọt = TTL cert. Đây là lý do renew phải attest lại chứ không chỉ kéo dài hạn dùng — và là lý do TTL 24h chứ không phải một tháng.

Chi tiết từng trường trong attestation và cách verify: [docs/01 §2](docs/01-platform-feasibility.md).

### `sub` phải ổn định qua các lần cấp

Enroll **tái diễn**: cert hết hạn thì xin lại, và cứ thế suốt đời máy. Nếu mỗi lần cấp ra một `sub` khác thì bài toán đếm đầu người sụp ngay — một máy tự đẻ ra vô số identity chỉ bằng cách chờ cert hết hạn.

Tính chất này có sẵn do `sub` là **hàm thuần**, không phải giá trị sinh ngẫu nhiên rồi lưu: cùng `device_id` thì ra cùng `sub`, mãi mãi, không cần DB tra cứu, không phụ thuộc khoá Ed25519. Gỡ app cài lại vẫn giữ nguyên vì SSAID sống sót.

Bốn thứ **làm đổi `sub`** — hai cái đầu đã biết, hai cái sau là bẫy vận hành:

| | Hậu quả | Xử lý |
|---|---|---|
| Factory reset | máy đó có `sub` mới | Cố ý. Đường rửa sạch duy nhất, ~10 phút |
| Dual-app / user phụ | thêm `sub` mới | ⚠️ Q3, chưa có lời giải |
| **Đổi app signing key** | **`sub` của MỌI máy đổi hết** | SSAID scope theo signing key. Coi như reset toàn bộ user base — đừng xoay khoá ký app |
| **Đổi `k_sub`** | **`sub` của MỌI máy đổi hết** | `k_sub` là khoá **vĩnh viễn**, không rotate được. Khác hẳn khoá ký CA vốn rotate thoải mái qua JWKS |

Kèm một ràng buộc dễ sót: `trust: low` thì cấp `sub` **random**, tức mỗi lần enroll ra một identity mới. Điều đó chỉ an toàn **khi và chỉ khi khách từ chối `low`** (Q4). Nếu khách quyết định nhận `low`, attacker chỉ cần ép Play Integrity rớt là đẻ identity vô hạn — hai quyết định này dính chặt nhau, không được tách ra xử lý riêng.

iOS chưa có lời giải cho `sub` ổn định (không có thứ tương đương SSAID) — tính sau, xem [docs/01 §4](docs/01-platform-feasibility.md).

## Hai vai, hai khoá

Hai khoá, hai vai hoàn toàn khác nhau. Đây là chỗ dễ hiểu nhầm nhất của thiết kế:

| | Khoá attestation | Khoá Ed25519 |
|---|---|---|
| Ai sinh | TEE / Secure Enclave | **App, bằng software** |
| Sống ở đâu | Trong chip, không lấy ra được | File của app |
| Dùng làm gì | Chỉ để **lấy được attestation** lúc enroll | Ký mọi request lúc runtime |
| Dùng bao nhiêu lần | Một lần, xong vứt | Mãi mãi, không cần đổi |
| Nằm trong cert? | ❌ | ✅ `cnf.jwk` |

Phần cứng **không ký request**. Nó chỉ làm đúng một việc: đặt chữ ký của Apple/Google/Huawei lên câu *"máy thật này, app thật này, vào lúc này, đã công bố `pubEd`"*. Cấp cert xong thì khoá attestation bỏ đi được.

Lý do phần cứng không nằm trên hot path:

- Ký bằng TEE tốn vài ms, bằng StrongBox tốn **hàng trăm ms** — secure element rời, bus chậm. Mà trust model của mình không cho StrongBox thêm điểm nào.
- Lời gọi xuống TEE bị serialize, request song song xếp hàng.
- Ed25519 chữ ký cố định 64 byte, không DER, không padding — bỏ được lớp bug r‖s ngắn vốn là lỗi hay gặp nhất.
- **Ba nền tảng ký giống hệt nhau.** Khách chỉ verify một kiểu, và iOS không cần đường vòng nào cho chuyện App Attest không ký được dữ liệu tuỳ ý.

## Vì sao trích được key vẫn không sao

Đây là câu hỏi đúng để hỏi, và câu trả lời phụ thuộc hoàn toàn vào [§Mục tiêu ứng dụng](#mục-tiêu-ứng-dụng).

Giả sử attacker root máy, moi được `privEd` và cert, đem lên server ký hàng loạt. Nó thu được gì?

> **Throughput. Không phải identity.**

Mọi request nó ký ra vẫn mang đúng một `sub` — vì `sub` dẫn xuất từ `device_id` của chiếc máy đó, không dẫn xuất từ khoá. Với bài toán "một máy một suất", nhân bản khoá **không** nhân được suất. Nó tốn công root một chiếc điện thoại để nhận đúng phần mà nó vốn đã được nhận.

Điều này sẽ **không** đúng nếu mục tiêu là chống scraping hay chống lạm dụng API — ở đó throughput chính là thứ đáng tiền, và lúc ấy phải quay lại khoá phần cứng. Nếu mục tiêu đổi, thiết kế này phải đổi theo.

## Sybil — đường thật sự phải chặn

Vì throughput vô hại, toàn bộ sự chú ý dồn vào một câu: **một người tạo thêm một identity tốn bao nhiêu?**

| Đường | Chi phí mỗi identity | Xử lý |
|---|---|---|
| Copy `privEd` sang máy khác | — | **Không ra identity mới.** Vẫn cùng `sub` |
| `curl` gọi thẳng | — | Không có cert |
| Repackage / re-sign APK | — | Sai digest app signing cert |
| Emulator | — | Không ra nổi attestation hợp lệ |
| Máy root khai `device_id` bịa | — | `boot ≠ green` hoặc Play Integrity rớt → `trust: low` → **từ chối** |
| **Dual-app / multi-user / work profile** | **~30 giây, miễn phí** | ⚠️ **Chưa có lời giải.** Xem dưới |
| Factory reset quay vòng | ~10 phút | Rate-limit enroll theo `device_id` ở CA |
| Mua thêm máy thật | giá một chiếc máy | Chấp nhận. Đây là sàn chi phí mong muốn |

**Lỗ hổng nghiêm trọng nhất hiện nay là dual-app.** `ANDROID_ID` scope theo *(app signing key, **user**, máy)*. Samsung Dual Messenger, Xiaomi Dual Apps, work profile — tất cả chạy **đúng package gốc, đúng signing cert**, chỉ khác Android user. Attestation pass sạch, `trust: high`, mà `device_id` lại khác → thành một `sub` mới trong 30 giây, không cần root.

Đây là câu hỏi mở quan trọng nhất của v1, không phải chuyện khoá phần cứng. Xem Q3.

## Ba nền tảng không giống nhau

Sơ đồ trên là mẫu số chung. Vì runtime đã đồng nhất, chỗ khác nhau chỉ còn nằm ở **chất lượng tín hiệu lúc enroll**:

| | iOS | Android (GMS) | Huawei (EMUI, app APK) |
|---|---|---|---|
| Biết bootloader khoá / verified boot | ❌ | ✅ trong chính cert | ❌ |
| Tín hiệu root/jailbreak do server ký | ❌ | ✅ Play Integrity | ⚠️ HMS Safety Detect, yếu hơn |
| Attest lại lúc renew cert | ❌ giới hạn 1 lần/lần cài | ✅ | ✅ |
| Trust anchor | Apple root | Google root (2 cái) | ⚠️ nhiều khả năng Huawei PKI |
| Cap trust level | medium | high | medium |

Hai hệ quả:

- **iOS không có đường phát hiện jailbreak.** Mà `device_id` chỉ tin được khi máy sạch — xem [§`trust`](#trust--tín-hiệu-máy-và-chỉ-android-có-đủ). Nghĩa là nhóm iOS luôn yếu hơn về chống Sybil, và cap ở `medium`.
- **Trust anchor phải chọn theo hãng máy, không phải một root cố định.** Máy Huawei hậu 2019 không được Google GMS-certify nên attestation của nó gần như chắc chắn neo vào PKI của Huawei. Mọi thư viện verify Android sẵn có đều hard-code Google root và sẽ từ chối thẳng máy Huawei.

Chi tiết từng API, OID, root CA và những chỗ chưa xác minh được: [docs/01-platform-feasibility.md](docs/01-platform-feasibility.md).

## Nó KHÔNG giải quyết gì

Quan trọng ngang phần trên:

- **Không phải chống root.** Chỉ Android nói được máy có root hay không. iOS **mù với jailbreak** — một chiếc máy jailbreak vẫn attest thành công bình thường. Huawei có API kiểm tra nhưng chạy ở local, attacker patch được.
- **Không chặn được throughput.** Khoá ký nằm trong software, trích ra được. Đã bàn ở trên — cố ý đánh đổi, không phải sơ suất.
- **Không chặn được device farm máy thật.** Một máy vẫn ra một suất. Đây là sàn chi phí, và là kết quả mong muốn chứ không phải thất bại.
- **Không thay thế lớp định danh người dùng.** Attestation trả lời *"request từ app thật trên máy thật"*, không trả lời *"người thật, duy nhất"*. Backend khách vẫn cần eKYC/SĐT.
- **Không có device identifier bền.** Factory reset là đường rửa sạch, không nền tảng nào bịt được cho bên thứ ba.

Thêm một non-goal: **không đưa bất kỳ logic quyết định nào vào app.** App chỉ vận chuyển. Mọi phán quyết nằm ở server.

## Cert trông như thế nào

Không dùng X.509 — cồng kềnh, và bắt khách kéo thư viện ASN.1 vào chỉ để đọc vài trường. Dùng **JWS compact, EdDSA**: ba đoạn base64url nối bằng dấu chấm, thư viện JWT nào cũng đọc được.

```json
{
  "iss": "https://botguard.example.com",
  "sub": "dev_01J8XK3M2P",
  "aud": "com.khach.app",
  "iat": 1786435200,
  "exp": 1786521600,

  "cnf": { "jwk": { "kty":"OKP","crv":"Ed25519","x":"..." } },

  "plat":  "android",
  "trust": "high",
  "sec":   "tee",
  "boot":  "green",
  "locked": true,
  "patch": "2026-07-05"
}
```

`cnf.jwk` là **public key phần mềm của app** — chỗ này làm cert khác một bearer token: cầm cert mà không có `privEd` thì không ký được. Mọi trường còn lại lấy từ dữ liệu do nhà sản xuất ký, không có gì app tự khai — **trừ `sub`**, vốn dẫn xuất từ `device_id` app khai, nên chỉ có giá trị khi `trust ≠ low`.

Lưu ý về `plat: ios`: **Apple không ký bất kỳ thông tin nào về thiết bị.** Cert iOS chỉ có `trust`, `sec: secure_enclave` và app ID — nghèo hơn Android, đó là cap của nền tảng.

## Khách verify thế nào

App gửi kèm mỗi request:

```
X-BotGuard-Cert: <JWS compact>
X-BotGuard-TS:   1786435612
X-BotGuard-Sig:  <Ed25519, 64 byte, base64url>
```

Chữ ký lên canonical string, cố định và tối giản:

```
<method> ‖ "\n" ‖ <path + query> ‖ "\n" ‖ <ts> ‖ "\n" ‖ SHA256(body)
```

Phía khách, đủ trong khoảng 20 dòng:

1. Verify `X-BotGuard-Cert` bằng public key của BotGuard → lấy `cnf.jwk` và `sub`.
2. `exp` chưa qua.
3. `ts` nằm trong verify window ±60 giây so với đồng hồ server.
4. Verify `X-BotGuard-Sig` trên canonical string bằng `cnf.jwk`.
5. Áp policy của mình theo `sub` và `trust` — vd một `sub` một suất.

Xong. Không state ở bước 1–4; state duy nhất là bảng "sub nào lấy suất rồi" của chính khách.

**Một lưu ý về AWS:** Lambda authorizer kiểu REQUEST **không nhận được body** — đó là thiết kế của AWS. Đơn giản nhất là verify ngay trong handler, chỗ đó có sẵn body.

Mình cũng host `/.well-known/jwks.json` để khách rotate khoá CA mà không phải deploy lại.

## Phạm vi v1

**Trong:**

App phân phối dạng **APK**. Điều này quyết định luôn nhánh Huawei: máy HarmonyOS 5 (NEXT) không cài được APK, nên toàn bộ user Huawei nằm ở **EMUI / HarmonyOS ≤ 4** — nhánh có nhân AOSP.

- Backend Go: CA — cấp cert, renew, revoke. Không có gateway, không đứng trong đường traffic.
- Verify iOS App Attest, Android Key Attestation + Play Integrity, Huawei EMUI + HMS Safety Detect.
- Trust anchor chọn theo hãng máy: hai root CA của Google (RSA cũ + ECDSA P-384 mới — mốc chuyển đã qua từ 2026-04) và root của Huawei.
- Check CRL của Google (`android.googleapis.com/attestation/status`).
- Rate-limit enroll theo `device_id`.
- Endpoint JWKS để khách lấy public key và rotate khoá.
- SDK iOS (Swift), Android (Kotlin), Flutter: sinh + giữ khoá Ed25519, enroll, renew, ký request.
- Thư viện verify mẫu cho khách: Go, Node, Python. Mỗi cái ~20 dòng, có test vector.

**Ngoài:**

| Hạng mục | Lý do |
|---|---|
| **Khoá ký request trong phần cứng** | Đắt trên hot path, và không mua thêm gì cho bài toán Sybil |
| **Reverse proxy / gateway** | Khách tự verify. Mình không nhận traffic, không thành SPOF |
| **Rate-limit, policy engine** | Khách đã có sẵn ở API Gateway của họ. Cert cho họ `sub` và `trust` để tự áp |
| **Chống replay bằng nonce one-time** | Verify window ±60s là đủ. Replay cùng `sub` không tạo thêm suất |
| **Reputation theo thiết bị** | Không nền tảng nào cấp device identifier ổn định cho bên thứ ba |
| HarmonyOS NEXT (`anonAttestKeyItem`) | Không cài được APK. Muốn phủ nhóm này phải viết app ArkTS native — là một product riêng |
| Multi-tenant SaaS | Chốt sau; data model có sẵn cột `tenant_id` |
| Web / desktop | Cơ chế khác (WebAuthn, Private Access Tokens) |
| Dashboard UI | v1 dùng SQL + Grafana |
| ML risk scoring | v1 rule-based, giải thích được |

## Việc phải làm trước khi code

Một blocker, không phải câu hỏi thiết kế: **cắm máy Huawei hậu 2019 (Mate 30 trở đi) và dump chain attestation ra xem.** Cần biết nó neo vào root nào và extension nằm ở OID nào — OID của AOSP hay OID riêng của Huawei. Nếu là cái sau thì phải viết parser riêng chứ không chỉ đổi trust anchor. Chi tiết: [docs/01 §3.1 và §6](docs/01-platform-feasibility.md).

Kèm theo, đo luôn trên máy Huawei tiền lệnh cấm (P30, Mate 20) — nhóm này từng được Google GMS-certify nên có thể vẫn chain lên Google root và chạy được Play Integrity.

## Quyết định cần chốt

| # | Câu hỏi | Đề xuất |
|---|---|---|
| Q1 | TTL của cert? | **24 giờ**, tự renew background khi còn 6h. Ngắn = revocation gần như tức thời, khỏi làm CRL/OCSP. |
| Q2 | Khoá ký request nằm ở đâu? | **Software, Ed25519, app tự giữ.** Xem [§Hai vai, hai khoá](#hai-vai-hai-khoá). Chỉ xem lại nếu mục tiêu đổi từ chống Sybil sang chống throughput. |
| Q3 | **Dual-app / multi-user tạo `sub` mới** | **Chưa có lời giải.** Ba hướng: (a) chấp nhận trần "N suất/máy vật lý"; (b) tìm tín hiệu phân biệt profile phụ; (c) ghép thêm định danh ngoài (SĐT) cho tầng chống Sybil. Phải chốt trước khi code. |
| Q4 | Máy `trust: low` thì sao? | Vẫn cấp cert nhưng **khách từ chối cho lấy suất**. `device_id` chỉ tin được khi máy sạch. |
| Q5 | Enroll fail thì sao? | **server Apple/Google down** → fail-closed cho enroll mới, cert còn hạn vẫn chạy. **RKP hết pool key** → lỗi transient, retry ~24h. **RKP từ chối máy** → lỗi permanent, cần đường thoát. |
| Q6 | Hạ tầng | Go + Postgres (device, cert, audit). CA private key trong KMS/HSM, **không** để file trên đĩa. |

## Định nghĩa thành công

Chỉ số duy nhất đáng đo: **chi phí tạo thêm một identity.**

| Đường | Trước | Sau |
|---|---|---|
| Script chạy trên VPS | ~0 | **Bất khả** |
| Emulator farm | ~0 | **Bất khả** |
| Repackage APK | ~0 | **Bất khả** |
| Trích khoá, ký ngoài máy | ~0 | **Vô ích** — vẫn một `sub` |
| Dual-app / multi-user | ~0 | ⚠️ ~30 giây — **lỗ hổng còn lại, xem Q3** |
| Factory reset | ~0 | ~10 phút + rate-limit |
| Máy thật | giá máy | giá máy |

Đây là bài toán kinh tế. Mục tiêu là kéo sàn chi phí từ *"một dòng bash"* lên *"một thao tác tay trên một chiếc máy thật"*.

Chỉ số nghiệm thu: false positive ≤ **0.5%** · chi phí verify phía khách ≤ **1ms/request** · enroll p95 ≤ **1.5s**.

## Thuật ngữ

Quy ước cho toàn bộ doc trong repo: thuật ngữ kỹ thuật **giữ nguyên tiếng Anh** — enroll, renew, revoke, attestation, transient/permanent, freshness, canonical string, background, identity/identifier… Chỉ tiếng Việt phần diễn giải.

| Từ | Nghĩa |
|---|---|
| **Enrollment** | Đăng ký thiết bị, cấp cert. Một lần cho mỗi lần cài app. |
| **Attestation** | Bằng chứng do Apple/Google/Huawei ký, chứng minh máy thật + app chính chủ đã công bố `pubEd`. Chỉ dùng lúc enroll/renew. |
| **Freshness** | Bằng chứng attestation *vừa mới sinh ra*, không phải hàng cũ đem replay — do challenge của mình được bind vào. |
| **`pubEd` / `privEd`** | Keypair Ed25519 do app sinh bằng software và tự giữ. Ký mọi request lúc runtime. |
| **Device Certificate** | JWS do CA của ta ký, chứa `sub`, `pubEd`, trust level, hạn dùng. Gọi là "cert" theo vai trò, không phải theo định dạng X.509. |
| **`sub`** | Identity của máy. `HMAC(k_sub, device_id ‖ app_id)`. Một máy một `sub`, không phụ thuộc số bản sao khoá. |
| **Sybil** | Một người tạo nhiều identity. Đây là mối đe doạ chính của product này. |
| **Trust level** | `high` / `medium` / `low`, suy ra từ security level + verdict Play Integrity. Cap của iOS và Huawei là `medium`. |

## Doc

| Doc | Nội dung |
|---|---|
| [docs/01-platform-feasibility.md](docs/01-platform-feasibility.md) | Điều tra khả thi iOS/Android/Huawei — API, OID, root CA, ràng buộc |

Viết tiếp sau khi chốt Q3: protocol/API, spec verify từng nền tảng, thiết kế Go, SDK, threat model.
