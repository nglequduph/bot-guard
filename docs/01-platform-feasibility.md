# 01 — Khả thi kỹ thuật trên iOS / Android / Huawei

Ngày điều tra: **2026-08-10**. Trả lời một câu hỏi: mô hình trong [../README.md](../README.md) có thật sự làm được trên cả ba nền tảng không, và làm được tới đâu.

Mọi kết luận dựa trên doc chính thức của Apple/Google/Huawei. Phần [§4](#4-đã-kiểm-chứng-bằng-tay) là những thứ tự tải về và chạy thật, không phải đọc rồi tin.

## 0. Kết luận nhanh

| | iOS | Android (GMS) | Huawei (HarmonyOS NEXT) |
|---|---|---|---|
| Sinh key trong phần cứng, private key không rời chip | ✅ | ✅ | ✅ |
| Bind challenge của mình vào attestation | ✅ | ✅ | ✅ |
| Attestation có chain lên root CA công khai, verify offline được | ✅ | ✅ | ✅ |
| Server lấy được public key từ attestation | ✅ | ✅ | ✅ |
| Chứng minh đúng app (bundle/package + signing cert) | ✅ | ✅ | ✅ |
| Biết bootloader khoá / verified boot | ❌ | ✅ | ❌ |
| Biết máy có root/jailbreak không | ❌ | ✅ (Play Integrity) | ⚠️ chỉ local check |
| Ký được request bằng chính key đó | ⚠️ chỉ qua assertion | ✅ ECDSA thô | ✅ ECDSA thô |
| Attest lại được lúc gia hạn cert | ❌ | ✅ | ✅ |

**Cả ba nền tảng đều làm được mô hình này.** Bốn hàng cuối là chỗ chúng khác nhau, và chênh lệch đó phải phản ánh vào trust level chứ không gộp làm một.

## 1. iOS — App Attest

### Làm được

`DCAppAttestService.shared.generateKey()` sinh keypair P-256 **trong Secure Enclave**, private key không trích xuất được. iOS 14+.

`attestKey(_:clientDataHash:)` gửi lên server Apple, trả về attestation object (CBOR, format WebAuthn `apple-appattest`) gồm `fmt`, `attStmt.x5c` (credCert + intermediate), `attStmt.receipt`, và `authData`.

Server verify theo đúng thứ tự Apple quy định:

1. Verify `x5c` chain lên **Apple App Attestation Root CA**.
2. `nonce = SHA256(authData ‖ clientDataHash)`.
3. Đọc extension OID **`1.2.840.113635.100.8.2`** trong credCert (DER SEQUENCE, bên trong 1 octet string) → phải bằng `nonce`. **Đây là chỗ challenge của mình được bind.** ✅
4. `SHA256(public key trong credCert)` phải bằng `keyId` app gửi lên.
5. `SHA256(App ID)` phải bằng `rpIdHash` trong authData → chứng minh đúng `TeamID.BundleID`. ✅
6. Counter trong authData phải **= 0** ở lần attest.

→ Public key **có** trong credCert (`subjectPublicKeyInfo`). Server lấy được. ✅

### Bốn ràng buộc phải thiết kế quanh

**(a) Key App Attest không ký được dữ liệu tuỳ ý.**

Không có ECDSA thô. API duy nhất là `generateAssertion(_:clientDataHash:)`, trả về `{authenticatorData, signature}` với signature là ECDSA-SHA256 trên `SHA256(authenticatorData ‖ clientDataHash)` — không phải trên dữ liệu mình đưa vào.

Hệ quả: gateway phải verify hai định dạng chữ ký, một cho iOS và một cho Android/Huawei.

**Nhưng không cần chữ ký PoP riêng lúc enroll.** Apple đã nhúng `nonce` (chứa `clientDataHash`) vào credCert và tự ký. Binding "key này ↔ enrollment request này" do Apple bảo chứng, nên bước app tự ký để chứng minh sở hữu khoá là thừa trên iOS.

**(b) App không biết public key của chính nó.**

`generateKey()` chỉ trả `keyId` (một string base64). Không có API nào lấy public key ra. Public key chỉ xuất hiện ở phía server, trong credCert.

Nghĩa là app iOS **không tạo được PKCS#10 CSR** (PKCS#10 bắt buộc chứa `subjectPublicKeyInfo`). Payload enroll của iOS chỉ là metadata + `keyId`; server tự ghép pubkey từ credCert. Đừng gọi nó là CSR — hai nền tảng làm khác hẳn nhau ở chỗ này.

**(c) Không attest lại được lúc gia hạn cert.**

Apple: `attestKey()` chỉ nên gọi **một lần cho mỗi lần cài app trên mỗi máy**. Rate limit không công bố; vượt thì trả `DCError.serverUnavailable`. Có khuyến nghị giữ tổng số lời gọi ở mức hai chữ số mỗi giây cho toàn app.

Lúc renew, iOS chỉ có `generateAssertion()` — chứng minh vẫn giữ key, cộng sign counter tăng đều (phát hiện clone). **Không có tín hiệu mới nào về sức khoẻ máy.** Trên iOS, cert ngắn hạn chỉ còn tác dụng revocation.

Kèm theo: key gắn với **từng lần cài**, gỡ app là mất. Cài lại = enroll lại từ đầu.

**(d) App Attest mù với jailbreak.**

Nó chứng minh: key nằm trong Secure Enclave của một máy Apple chính hãng, và app có đúng App ID. Một máy jailbreak vẫn attest thành công bình thường.

Cái duy nhất Apple cho thêm là `attStmt.receipt` — đổi với server Apple lấy được **risk metric** (số lượng key đã attest của máy đó). Nhiều key bất thường = tín hiệu device farm. Nên dùng, nhưng đó là tín hiệu gian lận, không phải root detection. Lưu ý ngưỡng: user thật hay gỡ/cài lại app cũng đẩy con số này lên.

### Ràng buộc vận hành

- Không chạy trên Simulator. `DCAppAttestService.isSupported` trả `false`.
- `attestKey` cần mạng, gọi ra server Apple.
- App phân phối qua TestFlight/App Store/Enterprise luôn dùng endpoint production, bỏ qua cấu hình môi trường.

## 2. Android — Key Attestation + Play Integrity

### Làm được

`KeyGenParameterSpec.Builder(...).setAttestationChallenge(SHA256(payload))` → `KeyStore.getCertificateChain(alias)` trả chain X.509 mà Google đã ký. API 24+; máy ra mắt với Android 8 (API 26) trở lên **bắt buộc** có hardware attestation.

Extension attestation chứa:

| Field | Dùng để |
|---|---|
| `attestationChallenge` | bind hash của enrollment request ✅ |
| `attestationSecurityLevel` | `TrustedEnvironment` \| `StrongBox` \| `Software` |
| `RootOfTrust.verifiedBootState` | GREEN / YELLOW / ORANGE / RED |
| `RootOfTrust.deviceLocked` | bootloader có khoá không |
| `attestationApplicationId` | package name + digest signing cert ✅ |

**Android là nền tảng duy nhất cho biết trạng thái verified boot trong chính cert.** Đây là ưu thế thật.

Lưu ý verify: chỉ tin **lần xuất hiện đầu tiên** của extension khi duyệt chain từ root xuống. Extension nằm ở leaf là dấu hiệu tấn công.

### Bốn thứ dễ bỏ sót

**(a) Root CA của Google đã đổi — và mốc đó đã qua rồi.**

- Root cũ: RSA, `SERIALNUMBER=f92009e853b6b045`, hiệu lực 2022→2042.
- Root mới: **ECDSA P-384**, `CN=Key Attestation CA 1, OU=Android, O=Google LLC, C=US`, hiệu lực 2025-07-17→2035-07-15.
- **Từ 2026-02-01** root mới là root chính. **Từ 2026-04-10** máy bật RKP chain lên root mới độc quyền.

Hôm nay là 2026-08-10 → **phải trust cả hai root ngay từ v1**, không phải việc để sau.

**(b) RKP (Remote Key Provisioning) là failure mode thật.**

Từ Android 12, attestation cert được cấp phát từ xa thay vì nhét sẵn lúc xuất xưởng. Android 16 bỏ hẳn factory key. Hệ quả: attestation **fail được**, với 2 nguyên nhân:

- Pool key trên máy cạn → **lỗi tạm thời**, retry sau được (job của hệ thống chạy ~24h/lần để nạp lại).
- Máy chưa đăng ký với server cấp phát, hoặc server từ chối → **lỗi vĩnh viễn**.

Đây không phải chuyện "server Google down". Máy user không lấy được attestation cert dù mạng bình thường. Không phân biệt hai loại lỗi này thì sẽ có một nhóm user không bao giờ enroll được.

**(c) `setIsStrongBoxBacked(true)` ném exception trên phần lớn máy.**

StrongBox là secure element rời (Titan M trên Pixel 3+, tương đương trên Samsung flagship). Máy tầm trung/giá rẻ không có → **`StrongBoxUnavailableException`**. SDK bắt buộc try/catch rồi sinh lại key không có cờ đó.

**(d) CRL phải check.**

`https://android.googleapis.com/attestation/status` — JSON, key là serial number cert, giá trị gồm `status` và `reason` (`KEY_COMPROMISE`, `SOFTWARE_FLAW`...). Đã kiểm chứng: endpoint sống, đang trả về danh sách key bị thu hồi. Tôn trọng header `Cache-Control`.

Google có sẵn thư viện verify (Kotlin): `github.com/android/keyattestation`. Mình viết Go nên phải tự implement, nhưng đây là tham chiếu để đối chiếu hành vi.

### Play Integrity — chọn nhánh classic

`requestIntegrityToken(nonce)` là **classic request**. Đặc tính:

- Chậm — tính bằng giây.
- Giới hạn **5 token/phút/app instance**.
- Quota tổng theo ngày ở mức app, mặc định phải xin tăng nếu vượt.

Nhánh **standard** (`prepareIntegrityToken()` + `StandardIntegrityTokenRequest.setRequestHash(...)`) nhanh hơn nhiều (hàng trăm ms) nhưng cần warm-up trước.

Với mô hình này — enroll 1 lần, renew 24h/lần — **classic là lựa chọn đúng**, không đụng giới hạn 5/phút. Chỉ cần chủ động xin nâng quota ngày.

Verdict dùng được: `appRecognitionVerdict = PLAY_RECOGNIZED`, `deviceRecognitionVerdict` chứa `MEETS_BASIC_INTEGRITY` / `MEETS_DEVICE_INTEGRITY` / `MEETS_STRONG_INTEGRITY`.

## 3. Huawei

Đường verify **gần như giống hệt Android** — không phải một kiến trúc khác. Huawei có doc chính thức mô tả đúng mô hình bot-guard đang làm.

### HarmonyOS NEXT (5.0, ra 2024-10-22)

Đây là hệ điều hành đã **bỏ hẳn nhân AOSP**, không chạy APK, dùng ArkTS + microkernel HongMeng. `AndroidKeyStore` không tồn tại. Nhưng có thứ thay thế đầy đủ:

**`huks.anonAttestKeyItem()`** — Universal Keystore Kit, **API 11+**, **không cần permission nào**, dùng được cho **mọi app bên thứ ba**.

> Đây là điểm quan trọng nhất. Bản không ẩn danh `attestKeyItem()` cần `ohos.permission.ATTEST_KEY` — **chỉ cấp cho system app**, mình không xin được. Nếu chỉ đọc doc của `attestKeyItem` sẽ kết luận nhầm là Huawei không làm được.

Huawei nói thẳng: *"To protect user device information, third-party applications can use anonymous attestation only."*

Trả về chain X.509 4 tầng: **key cert → device cert → device CA → root CA**.

Extension OID **`1.3.6.1.4.1.2011.2.376.1.3`**, ASN.1 DER, chứa các claim:

| OID | Nội dung | Dùng để |
|---|---|---|
| `...2011.2.376.2.1.4` | Challenge app truyền vào | **bind hash enrollment request** ✅ |
| `...2011.2.376.2.1.3.1` | JSON `{appId, bundleName, appIdentifier, appMode}` | đúng app + **appId chứa hash signing cert** → chống repackage ✅ |
| `...2011.2.376.2.1.5` | Key source: generated \| imported | **phải check = generated** ✅ |
| `...2011.2.376.2.2.2.6` | Key management component ID (cố định) | |
| `...2011.2.376.2.2.4.8` | Product model (API 20+) | risk control |

`appMode` phân biệt `debug` / `release` — dùng được để chặn bản debug.

`securityLevel`: `2` = REE (tầng hệ điều hành), `3` = TEE. Không có mức tương đương StrongBox.

Public key lấy từ `subjectPublicKeyInfo` của key cert. ✅

**Root CA công khai, tải trực tiếp:**
`https://pki.consumer.huawei.com/ca/cer/Huawei_CBG_ECC_Device_Attestation_Root_CA.cer`

Huawei nhấn mạnh: verify bằng **root CA**, tuyệt đối không dùng CA con làm trust anchor (CA con hết hạn/bị thu hồi thì đổi).

**Emulator tự động bị loại**: máy ảo trả về một chain giả cố định, không qua nổi verify root CA. Đúng thứ mình cần.

**Quota**: 35 request/giây/app cho `anonAttestKeyItem`.

Còn có **`anonAttestKeyItemOffline()`** — không cần mạng. Đáng xem xét cho nhánh xử lý khi enroll fail.

### Hai lỗ hổng thật của Huawei

**(a) Không có RootOfTrust.** Cert không hề chứa verified boot state hay `deviceLocked`. Không biết bootloader có mở không. Đây là khoảng cách thật so với Android — trust level của máy Huawei tối đa chỉ nên bằng `medium`.

**(b) Không có thứ tương đương Play Integrity.** Device Security Kit có `checkSysIntegrityOnLocal` phát hiện máy bị bẻ khoá — nhưng **check ở local, app tự gọi tự đọc kết quả**. Attacker patch được. Không phải token do server Huawei ký như Play Integrity. Không dùng làm căn cứ ra quyết định được.

Giảm nhẹ: hiện chưa có tool root nào cho HarmonyOS NEXT, Magisk tuyên bố không hỗ trợ, và chưa có exploit mở bootloader công khai. Nên rủi ro thực tế thấp — nhưng đó là "chưa ai làm", không phải "có cơ chế chặn".

### Máy Huawei chạy Android (EMUI / HarmonyOS ≤ 4, có HMS)

Nhóm này vẫn có nhân AOSP nên `AndroidKeyStore` + `setAttestationChallenge()` hoạt động. Nhưng:

- **Play Integrity không chạy** — không có GMS trên máy sau lệnh cấm 2019.
- Thay bằng **HMS Safety Detect `SysIntegrity`** — cấu trúc gần SafetyNet cũ, verify bằng **Huawei CBG Root CA**, domain `sysintegrity.platform.hicloud.com`. Cần HMS Core cài trên máy.
- ⚠️ **Chain của key attestation neo vào Huawei root hay Google root — chưa xác minh được chắc chắn.** Xem [§5](#5-chưa-chắc--phải-test-máy-thật). Đây là lý do nhóm máy này nằm ngoài v1.

## 4. Đã kiểm chứng bằng tay

Không chỉ đọc doc. Những thứ dưới đây đã tự chạy:

| Việc | Kết quả |
|---|---|
| Tải `Huawei_CBG_ECC_Device_Attestation_Root_CA.cer` | ✅ HTTP 200 — self-signed, ECDSA P-384, hạn 2023-11-30 → **2073-11-30** |
| Verify chain mẫu trong doc Huawei bằng root vừa tải | ✅ `openssl verify` → **OK** |
| So SHA-256 root tải về vs root trong chain mẫu | ✅ **trùng khít** |
| Parse extension `1.3.6.1.4.1.2011.2.376.1.3` của cert mẫu | ✅ đọc ra `appId`, `bundleName`, `appIdentifier`, `appMode:"debug"`, challenge `challenge_data`, model `CLS-AL00` |
| Tải `Apple_App_Attestation_Root_CA.pem` | ✅ HTTP 200 — hạn tới 2045-03-15 |
| Gọi `https://android.googleapis.com/attestation/status` | ✅ HTTP 200 — đang trả danh sách `KEY_COMPROMISE` |

Một chi tiết bắt được khi parse: **leaf cert của Huawei chỉ có hạn 7 ngày** (mẫu: 2025-05-13 → 2025-05-20). Phù hợp với mô hình cert ngắn hạn, nhưng nghĩa là **không cache chain attestation lâu được** — phải attest lại mỗi lần enroll/renew.

## 5. Chưa chắc — phải test máy thật

Bốn thứ **không** khẳng định được từ tài liệu:

1. **Máy Huawei chạy Android (Mate 30 trở đi, hậu lệnh cấm): `getCertificateChain()` neo vào root nào?** Có nguồn thứ cấp nói là Huawei Root CA chứ không phải Google. Hợp lý — máy không được GMS-certify thì không có lý do mang key của Google — nhưng **chưa tìm được doc chính thức của Huawei hay Google xác nhận**. Máy Huawei đời trước 2019 (P30, Mate 20) từng được GMS-certify nên nhiều khả năng vẫn chain lên Google root. **Phải cắm máy thật, dump chain ra xem.**

2. **Tỉ lệ máy Android thật sự có StrongBox** trong tập user của khách. Quyết định chính sách cho máy không có hardware attestation. Chỉ đo được trong shadow mode.

3. **Tần suất RKP fail thực tế.** Doc mô tả failure mode nhưng không có số.

4. **Ngưỡng risk metric của Apple.** Bao nhiêu key đã attest trên một máy thì đáng ngờ? Apple không công bố, và con số này lẫn giữa device farm với user hay cài lại app. Chỉ đo được trong shadow mode.

## 6. Bảng tra nhanh khi code

| | iOS | Android | Huawei NEXT |
|---|---|---|---|
| API sinh key | `DCAppAttestService.generateKey()` | `KeyGenParameterSpec` + `setAttestationChallenge()` | `huks.generateKeyItem()` |
| API attest | `attestKey(_:clientDataHash:)` | `KeyStore.getCertificateChain()` | `huks.anonAttestKeyItem()` |
| Bind challenge qua | `clientDataHash` | `setAttestationChallenge()` | `HUKS_TAG_ATTESTATION_CHALLENGE` |
| Định dạng | CBOR (WebAuthn) | X.509 chain | X.509 chain (4 tầng) |
| OID challenge | `1.2.840.113635.100.8.2` (là nonce) | trong KeyDescription | `1.3.6.1.4.1.2011.2.376.2.1.4` |
| OID ext gốc | — | `1.3.6.1.4.1.11129.2.1.17` | `1.3.6.1.4.1.2011.2.376.1.3` |
| Root CA | [Apple](https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem) | Google (RSA cũ + **ECDSA P-384 mới**) | [Huawei CBG](https://pki.consumer.huawei.com/ca/cer/Huawei_CBG_ECC_Device_Attestation_Root_CA.cer) |
| CRL | — | `android.googleapis.com/attestation/status` | Huawei PKI |
| Cần mạng lúc attest | ✅ | ✅ (RKP) | ✅ (có bản offline) |
| Chạy trên emulator | ❌ | ❌ | ❌ (chain giả, fail verify) |
| Số lần attest | **1 lần / lần cài** | thoải mái | 35/giây/app |
| Ký request | `generateAssertion()` | ECDSA thô | ECDSA thô |

## Nguồn

- [DCAppAttestService — Apple](https://developer.apple.com/documentation/devicecheck/dcappattestservice)
- [Validating apps that connect to your server — Apple](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server)
- [Verify hardware-backed key pairs with key attestation — Android](https://developer.android.com/privacy-and-security/security-key-attestation)
- [Key and ID attestation — AOSP](https://source.android.com/docs/security/features/keystore/attestation)
- [Remote Key Provisioning — AOSP](https://source.android.com/docs/core/ota/modular-system/remote-key-provisioning)
- [StrongBoxUnavailableException — Android](https://developer.android.com/reference/android/security/keystore/StrongBoxUnavailableException)
- [Make a classic API request — Play Integrity](https://developer.android.com/google/play/integrity/classic)
- [Integrity verdicts — Play Integrity](https://developer.android.com/google/play/integrity/verdicts)
- [Key Attestation Overview — OpenHarmony](https://gitee.com/openharmony/docs/blob/master/en/application-dev/security/UniversalKeystoreKit/huks-key-attestation-overview.md)
- [js-apis-huks — OpenHarmony](https://gitee.com/openharmony/docs/blob/master/en/application-dev/reference/apis-universal-keystore-kit/js-apis-huks.md)
- [About Application Attestation — Huawei](https://developer.huawei.com/consumer/en/doc/harmonyos-guides/device-attestation-intro)
- [Server Development (Application Attestation) — Huawei](https://developer.huawei.com/consumer/en/doc/harmonyos-guides/device-attestation-servers)
- [SysIntegrity API — Huawei Safety Detect](https://developer.huawei.com/consumer/en/doc/Security-Guides/dysintegritydevelopment-0000001050156331)
- [Key attestation root certificate change in 2026 — Jason Bayton](https://bayton.org/android/android-enterprise-faq/key-attestation-root-certificate-change/)
- [A first look at app security on HarmonyOS NEXT — Promon](https://promon.io/security-news/harmonyos-next)
