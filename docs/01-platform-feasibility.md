# 01 — Khả thi kỹ thuật trên iOS / Android / Huawei

Ngày điều tra: **2026-08-10**. Mục đích: xác minh từng dòng trong sơ đồ B2–B3 của [../README.md](../README.md) có thật sự làm được không, trước khi viết code.

Mọi kết luận dưới đây dựa trên doc chính thức của Apple/Google/Huawei. Phần "đã kiểm chứng bằng tay" là những thứ tôi tự tải về và chạy thật, không phải đọc rồi tin.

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

**Cả 3 nền tảng đều làm được mô hình này.** Nhưng có 4 chỗ trong README/scope đang sai hoặc thiếu, liệt kê ở §5.

## 1. iOS — App Attest

### Làm được

`DCAppAttestService.shared.generateKey()` sinh keypair P-256 **trong Secure Enclave**, private key không trích xuất được. iOS 14+. Đúng như README mô tả.

`attestKey(_:clientDataHash:)` gửi lên server Apple, trả về attestation object (CBOR, format WebAuthn `apple-appattest`) gồm `fmt`, `attStmt.x5c` (credCert + intermediate), `attStmt.receipt`, và `authData`.

Server verify theo đúng thứ tự Apple quy định:

1. Verify `x5c` chain lên **Apple App Attestation Root CA**.
2. `nonce = SHA256(authData ‖ clientDataHash)`.
3. Đọc extension OID **`1.2.840.113635.100.8.2`** trong credCert (DER SEQUENCE, bên trong 1 octet string) → phải bằng `nonce`. **Đây là chỗ challenge của mình được bind.** ✅
4. `SHA256(public key trong credCert)` phải bằng `keyId` app gửi lên.
5. `SHA256(App ID)` phải bằng `rpIdHash` trong authData → chứng minh đúng `TeamID.BundleID`. ✅
6. Counter trong authData phải **= 0** ở lần attest.

→ Public key **có** trong credCert (`subjectPublicKeyInfo`). Server lấy được. ✅

### Ba chỗ README đang sai

**(a) B4 "Ký CSR bằng chính private key vừa tạo" — không làm được.**

Key App Attest **không ký ECDSA thô được**. API duy nhất là `generateAssertion(_:clientDataHash:)`, trả về `{authenticatorData, signature}` với signature là ECDSA-SHA256 trên `SHA256(authenticatorData ‖ clientDataHash)` — không phải trên dữ liệu mình đưa vào.

Sơ đồ B4 trong README mâu thuẫn với chính cảnh báo ⚠️ và Q11 phía dưới. Phải sửa sơ đồ.

**Tin tốt: không cần chữ ký PoP riêng.** Apple đã nhúng `nonce` (chứa `clientDataHash` = `SHA256(csr)`) vào credCert và tự ký. Binding "key này ↔ CSR này" đã do Apple bảo chứng. Bước self-sign là thừa trên iOS.

**(b) App không biết public key của chính nó → "CSR" trên iOS không phải CSR.**

`generateKey()` chỉ trả `keyId` (một string base64). Không có API nào lấy public key ra. Public key chỉ xuất hiện ở phía server, trong credCert.

Nghĩa là app iOS **không tạo được PKCS#10 CSR** (PKCS#10 bắt buộc chứa `subjectPublicKeyInfo`). Cái gửi lên trong B4 chỉ là một struct metadata + `keyId`. Đây không phải hạn chế chặn đường — server vẫn ghép được pubkey từ credCert — nhưng thuật ngữ "CSR" trong doc đang gây hiểu nhầm là hai nền tảng làm giống nhau, trong khi thực tế khác hẳn.

**(c) Không attest lại được lúc gia hạn cert.**

Apple: `attestKey()` chỉ nên gọi **một lần cho mỗi lần cài app trên mỗi máy**. Rate limit không công bố; vượt thì trả `DCError.serverUnavailable`. Có khuyến nghị giữ tổng số lời gọi ở mức hai chữ số mỗi giây cho toàn app.

→ **Q7 (gọi lại attestation mỗi 24h lúc renew) không áp dụng được cho iOS.** Lúc renew, iOS chỉ có `generateAssertion()` — chứng minh vẫn giữ key, cộng sign counter tăng đều (phát hiện clone). Không có tín hiệu mới nào về sức khoẻ máy.

**(d) §8 scope ghi "Máy root + Frida: chặn được phần lớn" — trên iOS thì không.**

App Attest **không phát hiện jailbreak**. Nó chứng minh: key nằm trong Secure Enclave của một máy Apple chính hãng, và app có đúng App ID. Một máy jailbreak vẫn attest thành công bình thường. Bảng so sánh trong README ghi "⚠️ gián tiếp" là đúng, nhưng §8 của scope thì đang lạc quan quá.

Cái duy nhất Apple cho thêm là `attStmt.receipt` — đổi với server Apple lấy được **risk metric** (số lượng key đã attest của máy đó). Nhiều key bất thường = tín hiệu device farm. Nên dùng, nhưng đó là tín hiệu gian lận, không phải root detection.

### Ràng buộc vận hành

- Không chạy trên Simulator. `DCAppAttestService.isSupported` trả `false`.
- `attestKey` cần mạng, gọi ra server Apple.
- App phân phối qua TestFlight/App Store/Enterprise luôn dùng endpoint production, bỏ qua cấu hình môi trường.

## 2. Android — Key Attestation + Play Integrity

### Làm được, đúng như README

`KeyGenParameterSpec.Builder(...).setAttestationChallenge(SHA256(csr))` → `KeyStore.getCertificateChain(alias)` trả chain X.509 mà Google đã ký. API 24+; máy ra mắt với Android 8 (API 26) trở lên **bắt buộc** có hardware attestation.

Extension attestation chứa đủ những gì README liệt kê:

| Field | Dùng để |
|---|---|
| `attestationChallenge` | bind `SHA256(csr)` ✅ |
| `attestationSecurityLevel` | `TrustedEnvironment` \| `StrongBox` \| `Software` |
| `RootOfTrust.verifiedBootState` | GREEN / YELLOW / ORANGE / RED |
| `RootOfTrust.deviceLocked` | bootloader có khoá không |
| `attestationApplicationId` | package name + digest signing cert ✅ |

**Android là nền tảng duy nhất cho biết trạng thái verified boot trong chính cert.** Đây là ưu thế thật, không nên đánh đồng 3 nền tảng.

Lưu ý verify: chỉ tin **lần xuất hiện đầu tiên** của extension khi duyệt chain từ root xuống. Extension nằm ở leaf là dấu hiệu tấn công.

### Bốn thứ README chưa nhắc

**(a) Root CA của Google đã đổi — và mốc đó đã qua rồi.**

- Root cũ: RSA, `SERIALNUMBER=f92009e853b6b045`, hiệu lực 2022→2042.
- Root mới: **ECDSA P-384**, `CN=Key Attestation CA 1, OU=Android, O=Google LLC, C=US`, hiệu lực 2025-07-17→2035-07-15.
- **Từ 2026-02-01** root mới là root chính. **Từ 2026-04-10** máy bật RKP chain lên root mới độc quyền.

Hôm nay là 2026-08-10 → **phải trust cả hai root ngay từ v1**, không phải việc để sau.

**(b) RKP (Remote Key Provisioning) là failure mode thật.**

Từ Android 12, attestation cert được cấp phát từ xa thay vì nhét sẵn lúc xuất xưởng. Android 16 bỏ hẳn factory key. Hệ quả: attestation **fail được**, với 2 nguyên nhân:

- Pool key trên máy cạn → **lỗi tạm thời**, retry sau được (job của hệ thống chạy ~24h/lần để nạp lại).
- Máy chưa đăng ký với server cấp phát, hoặc server từ chối → **lỗi vĩnh viễn**.

Q9 trong scope ("Apple/Google down lúc enroll thì sao") mới chỉ tính tới trường hợp server mình gọi bị down. RKP là chuyện khác: máy user không lấy được attestation cert dù mạng bình thường. Cần phân biệt lỗi tạm/vĩnh viễn và có đường thoát, nếu không sẽ có một nhóm user không bao giờ enroll được.

**(c) `setIsStrongBoxBacked(true)` ném exception trên phần lớn máy.**

StrongBox là secure element rời (Titan M trên Pixel 3+, tương đương trên Samsung flagship). Máy tầm trung/giá rẻ không có → **`StrongBoxUnavailableException`**. Bắt buộc try/catch rồi sinh lại key không có cờ đó. Đoạn code trong README viết như thể luôn bật được.

**(d) CRL phải check.**

`https://android.googleapis.com/attestation/status` — JSON, key là serial number cert, giá trị gồm `status` và `reason` (`KEY_COMPROMISE`, `SOFTWARE_FLAW`...). Đã kiểm chứng: endpoint sống, đang trả về danh sách key bị thu hồi. Tôn trọng header `Cache-Control`.

Google có sẵn thư viện verify (Kotlin): `github.com/android/keyattestation`. Mình viết Go nên phải tự implement, nhưng đây là tham chiếu để đối chiếu hành vi.

### Play Integrity — README đang mô tả nhánh "classic"

`requestIntegrityToken(nonce)` là **classic request**. Đặc tính:

- Chậm — tính bằng giây.
- Giới hạn **5 token/phút/app instance**.
- Quota tổng theo ngày ở mức app, mặc định phải xin tăng nếu vượt.

Nhánh **standard** (`prepareIntegrityToken()` + `StandardIntegrityTokenRequest.setRequestHash(...)`) nhanh hơn nhiều (hàng trăm ms) nhưng cần warm-up trước.

Với mô hình này — enroll 1 lần, renew 24h/lần — **classic là lựa chọn đúng**, không đụng giới hạn 5/phút. Chỉ cần chủ động xin nâng quota ngày.

Verdict dùng được: `appRecognitionVerdict = PLAY_RECOGNIZED`, `deviceRecognitionVerdict` chứa `MEETS_BASIC_INTEGRITY` / `MEETS_DEVICE_INTEGRITY` / `MEETS_STRONG_INTEGRITY`.

## 3. Huawei — làm được, và §5 scope đang dựa trên tiền đề sai

Scope hiện loại Huawei ra với lý do *"Đường verify hoàn toàn khác"*. Điều tra cho thấy **đường verify gần như giống hệt Android**, và Huawei có doc chính thức mô tả đúng kiến trúc bot-guard đang làm.

### HarmonyOS NEXT (5.0, ra 2024-10-22)

Đây là hệ điều hành đã **bỏ hẳn nhân AOSP**, không chạy APK, dùng ArkTS + microkernel HongMeng. `AndroidKeyStore` không tồn tại. Nhưng có thứ thay thế đầy đủ:

**`huks.anonAttestKeyItem()`** — Universal Keystore Kit, **API 11+**, **không cần permission nào**, dùng được cho **mọi app bên thứ ba**.

> Đây là điểm quan trọng nhất. Bản không ẩn danh `attestKeyItem()` cần `ohos.permission.ATTEST_KEY` — **chỉ cấp cho system app**, mình không xin được. Nếu chỉ đọc doc của `attestKeyItem` sẽ kết luận nhầm là Huawei không làm được.

Huawei nói thẳng: *"To protect user device information, third-party applications can use anonymous attestation only."*

Trả về chain X.509 4 tầng: **key cert → device cert → device CA → root CA**.

Extension OID **`1.3.6.1.4.1.2011.2.376.1.3`**, ASN.1 DER, chứa các claim:

| OID | Nội dung | Dùng để |
|---|---|---|
| `...2011.2.376.2.1.4` | Challenge app truyền vào | **bind `SHA256(csr)`** ✅ |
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

**Quota**: 35 request/giây/app cho `anonAttestKeyItem`. Muốn hơn thì mở ticket.

Còn có **`anonAttestKeyItemOffline()`** — không cần mạng. Đáng xem xét cho Q9.

### Hai lỗ hổng thật của Huawei

**(a) Không có RootOfTrust.** Cert không hề chứa verified boot state hay `deviceLocked`. Không biết bootloader có mở không. Đây là khoảng cách thật so với Android — trust level của máy Huawei tối đa chỉ nên bằng `medium`.

**(b) Không có thứ tương đương Play Integrity.** Device Security Kit có `checkSysIntegrityOnLocal` phát hiện máy bị bẻ khoá — nhưng **check ở local, app tự gọi tự đọc kết quả**. Attacker patch được. Không phải token do server Huawei ký như Play Integrity. Không dùng làm căn cứ ra quyết định được.

Giảm nhẹ: hiện chưa có tool root nào cho HarmonyOS NEXT, Magisk tuyên bố không hỗ trợ, và chưa có exploit mở bootloader công khai. Nên rủi ro thực tế thấp — nhưng đó là "chưa ai làm", không phải "có cơ chế chặn".

### Máy Huawei chạy Android (EMUI / HarmonyOS ≤ 4, có HMS)

Nhóm này vẫn có nhân AOSP nên `AndroidKeyStore` + `setAttestationChallenge()` hoạt động. Nhưng:

- **Play Integrity không chạy** — không có GMS trên máy sau lệnh cấm 2019.
- Thay bằng **HMS Safety Detect `SysIntegrity`** — cấu trúc gần SafetyNet cũ, verify bằng **Huawei CBG Root CA**, domain `sysintegrity.platform.hicloud.com`. Cần HMS Core cài trên máy.
- ⚠️ **Chain của key attestation neo vào Huawei root hay Google root — tôi chưa xác minh được chắc chắn.** Xem §5.

## 4. Đã kiểm chứng bằng tay

Không chỉ đọc doc. Những thứ dưới đây tôi tự chạy:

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

Ba thứ tôi **không** khẳng định được từ tài liệu:

1. **Máy Huawei chạy Android (Mate 30 trở đi, hậu lệnh cấm): `getCertificateChain()` neo vào root nào?** Có nguồn thứ cấp nói là Huawei Root CA chứ không phải Google. Hợp lý — máy không được GMS-certify thì không có lý do mang key của Google — nhưng **tôi chưa tìm được doc chính thức của Huawei hay Google xác nhận**. Máy Huawei đời trước 2019 (P30, Mate 20) từng được GMS-certify nên nhiều khả năng vẫn chain lên Google root. **Phải cắm máy thật, dump chain ra xem.**

2. **Tỉ lệ máy Android thật sự có StrongBox** trong tập user của khách. Ảnh hưởng trực tiếp tới Q8 (chính sách cho máy không có hardware attestation). Chỉ đo được trong shadow mode.

3. **Tần suất RKP fail thật tế.** Doc mô tả failure mode nhưng không có số. Ảnh hưởng tới Q9.

## 6. Cần sửa gì

| Chỗ | Vấn đề | Sửa |
|---|---|---|
| README sơ đồ B4 | "Ký CSR bằng private key vừa tạo" — iOS không làm được | Tách nhánh iOS/Android trong sơ đồ; ghi rõ iOS không cần self-sign vì Apple đã bind |
| README + scope | Dùng chữ "CSR" cho cả 2 nền tảng | iOS không tạo được PKCS#10 (app không biết pubkey của mình). Đặt tên khác cho payload iOS |
| README code Android | `setIsStrongBoxBacked(true)` không có fallback | Thêm try/catch `StrongBoxUnavailableException` |
| Scope Q7 | "Gọi lại attestation lúc renew" | Chỉ đúng cho Android. iOS chỉ có assertion + sign counter |
| Scope Q9 | Mới tính server down | Thêm nhánh RKP fail (tạm thời vs vĩnh viễn) |
| Scope §8 | "Máy root + Frida: chặn được phần lớn" | Đúng cho Android, **sai cho iOS** — App Attest mù với jailbreak |
| Scope §5 | Loại Huawei vì "đường verify hoàn toàn khác" | Tiền đề sai. Đường verify ~85% giống Android. Cân nhắc đưa vào v1 |
| Chưa có | Google đổi root CA (mốc 02/2026 và 04/2026 đã qua) | Trust cả 2 root ngay từ v1 |

## 7. Bảng tra nhanh khi code

| | iOS | Android | Huawei NEXT |
|---|---|---|---|
| API sinh key | `DCAppAttestService.generateKey()` | `KeyGenParameterSpec` + `setAttestationChallenge()` | `huks.generateKeyItem()` |
| API attest | `attestKey(_:clientDataHash:)` | `KeyStore.getCertificateChain()` | `huks.anonAttestKeyItem()` |
| Bind challenge qua | `clientDataHash` | `setAttestationChallenge()` | `HUKS_TAG_ATTESTATION_CHALLENGE` |
| Định dạng | CBOR (WebAuthn) | X.509 chain | X.509 chain (4 tầng) |
| OID challenge | `1.2.840.113635.100.8.2` (là nonce) | trong KeyDescription | `1.3.6.1.4.1.2011.2.376.2.1.4` |
| OID ext gốc | — | `1.3.6.1.4.1.2011...` không áp dụng | `1.3.6.1.4.1.2011.2.376.1.3` |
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
