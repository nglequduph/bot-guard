# Android

Nháp để bàn, và là cơ sở viết SDK Android. Chỉ Android, không suy ra gì cho nền tảng khác.

Phạm vi: app phân phối dạng **APK**, máy có GMS. Máy Huawei hậu 2019 để riêng, không gộp vào đây.

> Quy ước: thuật ngữ kỹ thuật **giữ nguyên tiếng Anh** (freshness, state machine, backoff, single source of truth…), chỉ tiếng Việt phần diễn giải. Dịch ra chỉ tổ khó hiểu hơn.

## 1. Android cho mình những gì

Hai nguồn tín hiệu, độc lập nhau, ký bởi hai bên khác nhau:

| | Ai ký | Cần mạng lúc gọi | Cho biết |
|---|---|---|---|
| **Key Attestation** | TEE của máy, chain lên Google root | ❌ | Khoá sinh trong hardware, trạng thái boot, app nào gọi |
| **Play Integrity** | Server Google | ✅ | App có phải bản Play nhận diện, máy có đạt device integrity |

Cả hai đều bind được nonce của mình. Dùng cả hai, không thay thế nhau.

## 2. Luồng enroll

```kotlin
// 1. xin challenge từ CA
val nonce = api.challenge()                       // 32 byte, one-time, TTL 300s

// 2. đọc device_id
val deviceId = Settings.Secure.getString(cr, Settings.Secure.ANDROID_ID)

// 3. chal_bind — cái sẽ nằm dưới chữ ký của TEE
val chalBind = sha256("botguard-enroll-v1\n$nonce\n$deviceId")

// 4. sinh khoá + attest, một lời gọi
val spec = KeyGenParameterSpec.Builder(alias, PURPOSE_SIGN)
    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
    .setDigests(DIGEST_SHA256)
    .setAttestationChallenge(chalBind)             // ← bắt buộc, quên là hỏng hết
    .setIsStrongBoxBacked(true)                    // ← phải try/catch
    .build()
KeyPairGenerator.getInstance("EC", "AndroidKeyStore").run { initialize(spec); generateKeyPair() }

val chain = keyStore.getCertificateChain(alias)

// 5. Play Integrity, bind cùng chalBind
val token = integrityManager.requestIntegrityToken(chalBind)

// 6. PoP — chứng minh đang cầm private key, không phải replay chain bắt được
val pop = sign(K, "botguard-pop-v1\n$nonce\n${jkt(pubK)}")

// 7. gửi lên
api.enroll(nonce, deviceId, pubK, chain, token, pop)
```

Ba điểm về bước 4:

- **`build()` chưa làm gì cả** — chỉ tạo object cấu hình trong RAM. `generateKeyPair()` mới là lúc TEE sinh khoá và ký leaf cert **bằng attestation key**, không phải self-signed → nhờ vậy chain lên được Google root.
- **Không có lời gọi mạng nào.** Google không thấy challenge, không thấy app, không biết lời gọi này tồn tại. Nên nó không rate-limit được, và cũng không đếm được số khoá mỗi máy.
- **`StrongBoxUnavailableException`** ném trên phần lớn máy tầm trung. Bắt rồi sinh lại không có cờ đó → `sec: tee` thay vì `strongbox`.

## 3. Verify ở CA

> **CA = backend của bot-guard**, server mình tự vận hành (`caUrl` ở §14). Nó cấp challenge, verify attestation, giữ `k_sub`, ký cert. Ba bên đừng lẫn:
>
> | Bên | Là gì | Mình vận hành |
> |---|---|---|
> | **CA** | Backend bot-guard | ✅ |
> | **Google** | Root cert, Play Integrity server, CRL | ❌ chỉ verify/pin |
> | **Server khách** | Bên verify chữ ký request runtime (§10) bằng cert CA cấp | ❌ |
>
> Toàn bộ mục này chạy ở CA lúc `enroll`/`renew`, **không** nằm trên đường request runtime.

Thứ tự: rẻ trước, đắt sau, dừng ở lỗi đầu.

1. `nonce` còn sống & chưa dùng → consume.
2. Verify `pop` bằng `pubK`.
3. Verify chain lên Google root — **pin sẵn 2 root** (RSA cũ + ECDSA P-384 mới, mốc chuyển đã qua 2026-04), **vứt root app gửi lên**.
4. Đọc extension `1.3.6.1.4.1.11129.2.1.17`, lấy ở **lần xuất hiện đầu tiên khi duyệt từ root xuống**. Nằm ở tầng giữa là dấu hiệu tấn công.
5. `attestationChallenge == chalBind` — server tự tính lại từ `nonce` đã cấp + `device_id` app gửi.
6. `attestationApplicationId` khớp package + digest của app signing cert trong config.
7. `origin == GENERATED` (không phải `IMPORTED`).
8. `pubK == leaf.subjectPublicKeyInfo`.
9. CRL: `android.googleapis.com/attestation/status`.
10. Play Integrity verdict, nonce của token khớp `chalBind`.
11. Tính `trust`, sinh `sub`, ký cert.

**Bước 5** là chỗ `device_id` chui xuống dưới chữ ký TEE — không tráo được trên đường truyền.
**Bước 6** chặn repackage.
**Bước 9** chặn keybox rò rỉ. Không phải tuỳ chọn.

## 4. Nội dung attestation — tin được cái gì

| Trường | Ai điền | Tin được |
|---|---|---|
| `attestationChallenge` | App truyền vào, TEE chép nguyên xi | Chỉ tin **freshness**, không tin nội dung |
| `attestationApplicationId` | Keystore daemon tra UID → PackageManager | ✅ app không chạm được |
| `RootOfTrust.verifiedBootState` | TEE đọc trạng thái máy | ✅ |
| `RootOfTrust.deviceLocked` | TEE | ✅ |
| `attestationSecurityLevel` | TEE | ✅ |
| `osPatchLevel` | TEE | ✅ |
| `origin` | TEE | ✅ |
| `subjectPublicKeyInfo` | TEE | ✅ |

**Freshness** ở dòng đầu nghĩa là: 32 byte đó đúng là challenge CA vừa cấp và chưa ai dùng, nên cert này *mới sinh ra bây giờ*, không phải hàng cũ chụp lại. Chỉ có thế. Nó không nói gì về việc nội dung bên trong 32 byte đó có thật hay không.

Vì **TEE ký mù** (blind signing): nó chép 32 byte vào cert rồi ký, không kiểm nội dung. Chữ ký chứng minh *"một máy thật đã nói câu này, vừa mới nói"*, không chứng minh *"câu này đúng"*.

## 5. `device_id`

`Settings.Secure.ANDROID_ID` (SSAID). Scope theo *(app signing key, user, máy)* từ Android 8.

| | |
|---|---|
| Gỡ app rồi cài lại | ✅ giữ nguyên |
| Đổi máy | ✅ đổi |
| Factory reset | ⚠️ đổi — đường rửa sạch duy nhất |
| Khách khác đọc được | ❌ scope theo signing key, mỗi khách một không gian |
| Permission | không cần |

**Tự thân nó vô giá trị** — app tự đọc rồi tự khai, không ai ký, Frida sửa được. Nó chỉ tin được qua suy luận bắc cầu:

```
boot: green + locked  +  đúng digest app signing cert  +  Play Integrity đạt
        ⟹  không ai inject được vào tiến trình
        ⟹  code app chạy nguyên vẹn
        ⟹  giá trị nó báo là giá trị code gốc đọc được
```

Rớt vế nào → không kết luận được gì → vứt `device_id`, cấp `sub` random.

Đề xuất: `sub = "dev_" ‖ base32(HMAC(k_sub, device_id ‖ app_id))[:16]`. HMAC để không lộ SSAID ra cho khách và không cho hai khách correlate chéo user.

## 6. Trust level

| `trust` | Điều kiện |
|---|---|
| `high` | `securityLevel ∈ {TrustedEnvironment, StrongBox}` + `boot: green` + `locked: true` + Play Integrity `MEETS_DEVICE_INTEGRITY` trở lên |
| `medium` | Hardware attestation OK nhưng thiếu **một** tín hiệu (vd Play Integrity chỉ `MEETS_BASIC_INTEGRITY`) |
| `low` | `securityLevel: Software`, hoặc boot ≠ green, hoặc Play Integrity rớt |

`low` **vẫn cấp cert**, không hard-block ở CA. Khách tự quyết theo `trust`. Lý do: budget false positive ≤ 0.5%, mà tỉ lệ máy root thật ở một số thị trường cao hơn thế nhiều — hard-block là mình quyết thay khách trên dữ liệu mình không có.

## 7. Renew

**Không attest lại được khoá cũ.** Challenge chốt lúc sinh khoá, `getCertificateChain()` gọi bao nhiêu lần cũng trả lại đúng chain cũ. Muốn tín hiệu fresh thì phải sinh khoá mới.

Nên renew = enroll đầy đủ với khoá mới, cộng một chữ ký của khoá **cũ** để link hai đời với nhau:

```
link_input = "botguard-renew-v1\n" ‖ nonce ‖ "\n" ‖ jkt(K_mới)
```

Nếu `sub` dẫn xuất từ `device_id` thì nó tự nhất quán, `link` chỉ còn giá trị audit. Với nhóm `trust: low` (`sub` random) thì `link` là đường duy nhất giữ liên tục.

Đây là chỗ bắt được máy bị root **sau** khi enroll. Window bị lọt = TTL cert.

---

# SDK

## 8. State machine

```
        app khởi động / trước mỗi request
                    │
        ┌───────────▼────────────┐
        │ có khoá trong keystore?│
        └───┬────────────────┬───┘
         no │                │ yes
            ▼                ▼
        ENROLL      ┌────────────────┐
                    │ có cert còn hạn?│
                    └──┬──────────┬───┘
                    no │          │ yes
                       ▼          ▼
                    RENEW      qua renew_at? ──yes──► RENEW (background, không chặn request)
                                   │no
                                   ▼
                                 READY
```

| State | Nghĩa | Request đi ra được không |
|---|---|---|
| `NOT_ENROLLED` | Chưa có khoá | ❌ |
| `ENROLLING` | Đang enroll/renew | Queue lại, timeout thì hỏi host app |
| `READY` | Có khoá + cert còn hạn | ✅ |
| `FAILED_TEMPORARY` | Lỗi transient, có `retry_at` | ❌, tự retry |
| `FAILED_PERMANENT` | Máy này không enroll được | ❌, không retry |

`FAILED_PERMANENT` phải lộ ra cho host app. SDK **không** tự quyết fail-open hay fail-closed — đó là quyết định của app, không phải của thư viện.

**Gỡ app rồi cài lại là đường thường xuyên, không phải nhánh lỗi.** Keystore xoá khoá theo UID lúc gỡ app, chắc chắn mất. Enroll lại chỉ vài trăm ms, im lặng, không hiện gì cho user.

## 9. Lưu gì ở đâu

| Thứ | Chỗ | Ghi chú |
|---|---|---|
| Khoá K | AndroidKeyStore, **hai alias luân phiên** `bg_k_0` / `bg_k_1` | Xem dưới |
| Cert (JWS) | File thường / SharedPreferences | Dữ liệu công khai, không cần bảo vệ |
| `sub`, `exp`, `renew_at` | Đọc từ cert, không lưu riêng | Single source of truth |
| Chain attestation | **Không lưu** | Gửi xong vứt. Renew sinh chain mới |
| Clock offset | SharedPreferences | Xem §11 |
| `device_id` | **Không lưu** | Đọc lại mỗi lần, nó vốn ổn định |

**Vì sao hai alias:** renew sinh khoá mới, nhưng khoá cũ phải còn sống để (a) ký `link` và (b) tiếp tục ký request trong lúc chờ cert mới về. Chỉ xoá alias cũ **sau khi** cert mới đã lưu thành công. Process bị kill giữa chừng thì lần khởi động sau thấy hai khoá — chọn cái khớp `cnf.jwk` trong cert đang giữ, xoá cái kia.

## 10. Ký request lúc runtime

```
canonical = METHOD ‖ "\n" ‖ path+query ‖ "\n" ‖ ts ‖ "\n" ‖ hex(SHA256(body))
```

| Thành phần | Chính xác là |
|---|---|
| `METHOD` | Uppercase |
| `path+query` | **Đúng bytes sẽ nằm trên the wire**, tính cả `?`. Không normalize, không sort param, không decode `%XX`. Không có query thì bỏ luôn `?` |
| `ts` | Unix giây, thập phân, không zero-pad |
| body | Rỗng → `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

```
X-BotGuard-Cert: <JWS compact>
X-BotGuard-TS:   1786435612
X-BotGuard-Sig:  <base64url, raw r‖s 64 byte>
```

**`Signature` trả DER, phải convert sang raw r‖s.** DER là `SEQUENCE { INTEGER r, INTEGER s }`, mỗi số có thể có leading byte `0x00` (dấu) hoặc ngắn hơn 32 byte. Raw = `r` và `s` mỗi cái **đúng 32 byte big-endian, zero-pad bên trái**. Viết sai chỗ này là lỗi hay gặp nhất, và nó chỉ hỏng ngẫu nhiên (~1/256 request khi r hoặc s ngắn) nên rất khó bắt — **phải có unit test với test vector có r/s ngắn**.

`path+query` lấy **sau** mọi interceptor khác đã chạy xong. Nếu SDK cài dưới dạng OkHttp `Interceptor` thì nó phải là interceptor **cuối cùng** trong chain, nếu không cái interceptor sau nó viết lại URL là chữ ký hỏng.

## 11. Đồng hồ

Verify window là ±60s so với đồng hồ **server khách**. Đồng hồ máy user sai vài phút là chuyện thường → request rớt hàng loạt mà không hiểu vì sao.

SDK phải giữ clock offset:

- Mọi phản hồi từ CA đều có header `Date`. Lưu `offset = server_time − device_time`.
- `ts` khi ký = `device_time + offset`.
- Chưa enroll lần nào thì offset = 0.

Đây là lý do CA phải trả `Date` chuẩn, và là chỗ dễ quên nhất khi test trên máy dev (đồng hồ luôn đúng).

## 12. Lỗi và retry

| `error` | Loại | SDK làm gì |
|---|---|---|
| `challenge_expired` | transient | Xin challenge mới, retry **1 lần** |
| `challenge_used` | permanent | Bug hoặc bị replay. Không retry |
| `attestation_invalid` | permanent | `FAILED_PERMANENT` |
| `app_mismatch` | permanent | `FAILED_PERMANENT` |
| `pop_invalid` | permanent | Bug SDK. Log rõ |
| `cert_revoked` | permanent | Xoá khoá + cert, enroll lại từ đầu |
| `key_revoked_crl` | permanent | `FAILED_PERMANENT` |
| `rkp_pool_empty` | **transient** | Retry sau `retry_after` (~24h). Cert cũ vẫn dùng |
| `rkp_rejected` | permanent | `FAILED_PERMANENT` — xem A7 |
| `rate_limited` | transient | Backoff theo `retry_after` |
| `upstream_unavailable` | transient | Exponential backoff, cap 1h |

Lỗi phía máy, chưa kịp gọi lên CA:

| Ngoại lệ | Xử lý |
|---|---|
| `StrongBoxUnavailableException` | Sinh lại không cờ StrongBox. **Không phải lỗi** |
| `requestIntegrityToken` quá quota (5/phút) | Backoff, **đừng retry ngay** — retry gấp là tự đốt quota |
| `requestIntegrityToken` timeout | Classic API tính bằng **giây**. Timeout ≥ 30s, chạy off main thread |
| Attestation trả chain 1 cert self-signed | Máy không có hardware attestation → vẫn gửi lên, CA cấp `trust: low` |

**Backoff phải có jitter.** Không thì cả triệu máy cùng rớt mạng rồi cùng retry một lúc.

## 13. Concurrency

- **Enroll/renew phải single-flight.** Mười request cùng lúc thấy cert hết hạn thì chỉ một cái được đi enroll, chín cái kia chờ kết quả. Không thì đốt sạch quota Play Integrity và tạo chín `sub` rác.
- **Ký thì song song được.** `Signature` không thread-safe, mỗi lần ký tạo instance mới. Lời gọi xuống TEE bị serialize ở tầng dưới — đo latency thật trước khi ký trên hot path.
- Renew chạy background, **không chặn request**. Cert cũ còn hạn 6h, thừa thời gian.

## 14. API surface

```kotlin
BotGuard.init(context, appId = "com.khach.app", caUrl = "https://...")

// dạng 1: interceptor, đặt cuối chain
okHttpBuilder.addInterceptor(BotGuard.interceptor())

// dạng 2: tự gọi
val headers: Map<String, String> = BotGuard.sign(method, pathWithQuery, body)

BotGuard.state(): State           // NOT_ENROLLED | ENROLLING | READY | FAILED_*
BotGuard.reset()                  // xoá khoá + cert, enroll lại từ đầu
```

Không expose `device_id`, không expose khoá, không expose chain. Host app không cần và không nên thấy.

---

## 15. Chặn được gì, không chặn được gì

| Attack vector | Kết quả | Chặn ở đâu |
|---|---|---|
| `curl` gọi thẳng API | ❌ chết | Không có cert, không ký được |
| Repackage / re-sign APK | ❌ chết | Sai digest app signing cert (§3 bước 6) |
| Chạy trong container / app-cloner | ❌ chết | Sai UID → sai package |
| Emulator | ❌ chết | Không có hardware-backed key |
| Copy khoá sang máy khác | ❌ chết | Private key không rời TEE |
| Replay chain bắt được ở máy khác | ❌ chết | PoP + nonce one-time |
| **Frida trên app gốc, máy root** | ⚠️ làm được | Bị bắt qua `boot` + Play Integrity → `trust: low` |
| **Keybox rò rỉ** | ⚠️ làm được | Chỉ có CRL, và là cuộc rượt đuổi |
| Farm máy thật không root | ✅ sống | Chi phí một máy cho mỗi luồng — chấp nhận |

Rate limit chống churn `sub`: Play Integrity classic **5 token/phút/instance** → một máy không sinh quá ~5 identity/phút. Cộng rate-limit enroll ở CA.

## 16. Chỗ cần chốt

| # | Câu hỏi | Đề xuất |
|---|---|---|
| A1 | TTL cert | 24h, renew background khi còn 6h |
| A2 | `sub` dẫn xuất từ `device_id` hay random | HMAC khi `trust ≠ low`, random khi `low` |
| A3 | Máy `securityLevel: Software` | Vẫn cấp, `trust: low` |
| A4 | CRL fetch fail | Dùng cache gần nhất; quá cũ thì hạ `trust`, **không fail-open** |
| A5 | Play Integrity bắt buộc hay tuỳ chọn | Bắt buộc — nó gánh cả vai rate-limit, không chỉ tín hiệu root |
| A6 | RKP pool cạn | Lỗi transient, retry ~24h, cert cũ vẫn chạy |
| A7 | RKP từ chối máy | **Chưa có đường thoát.** Nhóm này vĩnh viễn không enroll được |
| A8 | Request lúc `NOT_ENROLLED` | SDK không tự quyết. Host app chọn chặn hay cho qua |
| A9 | minSdk | Attestation từ API 24, nhưng chỉ máy ra mắt với API 26+ mới **bắt buộc** có hardware. Chốt 26? |
