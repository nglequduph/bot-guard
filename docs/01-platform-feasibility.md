# 01 — Khả thi kỹ thuật trên iOS / Android / Huawei

Ngày điều tra: **2026-08-10**. Trả lời một câu hỏi: mô hình trong [../README.md](../README.md) có thật sự làm được trên cả ba nền tảng không, và làm được tới đâu.

Mọi kết luận dựa trên doc chính thức của Apple/Google/Huawei. Phần [§5](#5-đã-kiểm-chứng-bằng-tay) là những thứ tự tải về và chạy thật, không phải đọc rồi tin.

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
| Ký được request bằng chính key đó | ⚠️ chỉ qua assertion | ✅ raw ECDSA | ✅ raw ECDSA |
| Attest lại được lúc renew cert | ❌ | ✅ | ✅ |
| Khoá sống sót qua gỡ/cài lại app | ⚠️ không đảm bảo | ❌ mất chắc chắn | ❌ |

**Cả ba nền tảng đều làm được mô hình này.** Năm hàng cuối là chỗ chúng khác nhau, và chênh lệch đó phải phản ánh vào trust level chứ không gộp làm một.

⚠️ **Cột Huawei ở trên là HarmonyOS NEXT, chỉ chạm tới được bằng app ArkTS native.** App đóng gói dạng **APK** không cài được lên máy HarmonyOS NEXT, và user Huawei của nó nằm hết ở nhánh EMUI / HarmonyOS ≤ 4 — đường verify khác hẳn, đọc [§3](#3-huawei--hỏi-trước-app-đóng-gói-kiểu-gì) trước khi thiết kế bất cứ thứ gì cho Huawei.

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

Không có raw ECDSA. API duy nhất là `generateAssertion(_:clientDataHash:)`, trả về `{authenticatorData, signature}` với signature là ECDSA-SHA256 trên `SHA256(authenticatorData ‖ clientDataHash)` — không phải trên dữ liệu mình đưa vào.

Verify được chữ ký này thì bên verify phải parse `authenticatorData` và theo dõi sign counter tăng dần, tức là **phải giữ state**. Nếu bên verify là backend của khách thì đó là một đòi hỏi quá đáng.

Workaround: `clientDataHash` là 32 byte tuỳ ý mình chọn. Nên lúc enroll có thể attest key A, rồi gọi `generateAssertion(A, clientDataHash: SHA256(pubkey B))` để **bind key B vào A**. B là key P-256 thường trong Secure Enclave (`kSecAttrTokenIDSecureEnclave`), ký raw ECDSA được. Server verify assertion là tin được B, dù Apple không trực tiếp attest B. Runtime từ đó về sau cả ba nền tảng đều dùng raw ECDSA như nhau.

**Không cần chữ ký PoP riêng lúc enroll.** Apple đã nhúng `nonce` (chứa `clientDataHash`) vào credCert và tự ký. Binding "key này ↔ enrollment request này" do Apple bảo chứng, nên bước app tự ký để chứng minh sở hữu khoá là thừa trên iOS.

**(b) App không biết public key của chính nó.**

`generateKey()` chỉ trả `keyId` (một string base64). Không có API nào lấy public key ra. Public key chỉ xuất hiện ở phía server, trong credCert.

Nghĩa là app iOS **không tạo được PKCS#10 CSR** (PKCS#10 bắt buộc chứa `subjectPublicKeyInfo`). Payload enroll của iOS chỉ là metadata + `keyId`; server tự ghép pubkey từ credCert. Đừng gọi nó là CSR — hai nền tảng làm khác hẳn nhau ở chỗ này.

**(c) Không attest lại được lúc renew cert.**

Apple: `attestKey()` chỉ nên gọi **một lần cho mỗi lần cài app trên mỗi máy**. Rate limit không công bố; vượt thì trả `DCError.serverUnavailable`. Có khuyến nghị giữ tổng số lời gọi ở mức hai chữ số mỗi giây cho toàn app.

Lúc renew, iOS chỉ có `generateAssertion()` — chứng minh vẫn giữ key, cộng sign counter tăng đều (phát hiện clone). **Không có tín hiệu mới nào về device health.** Trên iOS, cert ngắn hạn chỉ còn tác dụng revocation.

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

- Pool key trên máy cạn → **lỗi transient**, retry sau được (job của hệ thống chạy ~24h/lần để nạp lại).
- Máy chưa đăng ký với server cấp phát, hoặc server từ chối → **lỗi permanent**.

Đây không phải chuyện "server Google down". Máy user không lấy được attestation cert dù mạng bình thường. Không phân biệt hai loại lỗi này thì sẽ có một nhóm user không bao giờ enroll được.

**(c) `setIsStrongBoxBacked(true)` ném exception trên phần lớn máy.**

StrongBox là secure element rời (Titan M trên Pixel 3+, tương đương trên Samsung flagship). Máy tầm trung/giá rẻ không có → **`StrongBoxUnavailableException`**. SDK bắt buộc try/catch rồi sinh lại key không có cờ đó.

**(d) CRL phải check.**

`https://android.googleapis.com/attestation/status` — JSON, key là serial number cert, giá trị gồm `status` và `reason` (`KEY_COMPROMISE`, `SOFTWARE_FLAW`...). Đã kiểm chứng: endpoint sống, đang trả về danh sách key bị revoke. Tôn trọng header `Cache-Control`.

Google có sẵn thư viện verify (Kotlin): `github.com/android/keyattestation`. Mình viết Go nên phải tự implement, nhưng đây là tham chiếu để đối chiếu hành vi.

### Play Integrity — chọn nhánh classic

`requestIntegrityToken(nonce)` là **classic request**. Đặc tính:

- Chậm — tính bằng giây.
- Giới hạn **5 token/phút/app instance**.
- Quota tổng theo ngày ở mức app, mặc định phải xin tăng nếu vượt.

Nhánh **standard** (`prepareIntegrityToken()` + `StandardIntegrityTokenRequest.setRequestHash(...)`) nhanh hơn nhiều (hàng trăm ms) nhưng cần warm-up trước.

Với mô hình này — enroll 1 lần, renew 24h/lần — **classic là lựa chọn đúng**, không đụng giới hạn 5/phút. Chỉ cần chủ động xin nâng quota ngày.

Verdict dùng được: `appRecognitionVerdict = PLAY_RECOGNIZED`, `deviceRecognitionVerdict` chứa `MEETS_BASIC_INTEGRITY` / `MEETS_DEVICE_INTEGRITY` / `MEETS_STRONG_INTEGRITY`.

## 3. Huawei — hỏi trước: app đóng gói kiểu gì?

Huawei tách làm **hai thế giới không giao nhau**, và định dạng gói app quyết định rơi vào cái nào:

| | Máy | Cài được gì | Đường attestation | HMS |
|---|---|---|---|---|
| **EMUI / HarmonyOS ≤ 4** | tới ~2024 | **APK** (có nhân AOSP + ART) | `AndroidKeyStore` + `setAttestationChallenge()` | có |
| **HarmonyOS 5 (NEXT)** | từ 2024-10 | chỉ `.hap` / ArkTS — **APK bị từ chối thẳng** | `huks.anonAttestKeyItem()` | có |

Không có lớp tương thích, không có cách nào "port" APK sang NEXT. Huawei bỏ hẳn AOSP khỏi NEXT và tuyên bố mọi máy mới ở Trung Quốc chỉ chạy NEXT, mở rộng quốc tế từ 2026.

**Hệ quả trực tiếp: nếu app phân phối dưới dạng APK thì toàn bộ user Huawei của app đó nằm ở nhóm trên — EMUI / HarmonyOS ≤ 4.** Nhánh `anonAttestKeyItem` không dùng được, vì nó là API của HarmonyOS native, muốn chạm tới phải có app ArkTS riêng. Máy HarmonyOS 5 thì đơn giản là không cài được app.

### 3.1 EMUI / HarmonyOS ≤ 4 — đường của app APK

Có nhân AOSP nên `AndroidKeyStore` + `setAttestationChallenge()` hoạt động. Nhưng backend keystore **không phải AOSP keymaster** — trên EMUI nó là HUKS. White paper bảo mật EMUI 11 của Huawei:

> *"The HUKS is a key and certificate management system based on the JCA/JCE architecture in the EMUI, and provides Keystore and Crypto APIs for apps."*
>
> *"The HUKS also provides a key attestation function. With this function, a Huawei device certificate injected by the production line can be used to authenticate keys in iTrustee. Each device has a unique device certificate."*
>
> *"A device certificate is issued by the Huawei public key infrastructure (PKI) system and contains a three-level certificate chain. […] A service certificate contains a four-level certificate chain."*

Bốn tầng — **khớp đúng chain 4 tầng của HarmonyOS NEXT** ở §3.2. Nói cách khác EMUI và NEXT dùng chung một hạ tầng PKI, chỉ khác API bên trên.

Ba hệ quả nặng cho bot-guard:

**(a) Chain gần như chắc chắn neo vào Huawei root, không phải Google root.** Máy Huawei hậu lệnh cấm 2019 không được GMS-certify, không có lý do gì mang key attestation của Google. Cộng với việc HUKS tự cấp device cert từ PKI của Huawei → mọi thứ chỉ về một hướng. **Nhưng vẫn là suy luận, chưa có doc nói thẳng "AndroidKeyStore.getCertificateChain() trên EMUI trả chain neo vào Huawei root".** Xem §6.

**(b) Mọi thư viện verify Android chuẩn sẽ reject máy Huawei.** `github.com/android/keyattestation` của Google lẫn `a-sit-plus/android-attestation` đều hard-code trust anchor là Google root, không có đường cấu hình root khác. Verifier của mình phải chọn trust anchor **theo manufacturer**, không phải một root cố định.

**(c) Máy Huawei tiền lệnh cấm là ngoại lệ.** P30, Mate 20 và cũ hơn từng được GMS-certify → nhiều khả năng chain lên Google root **và** có Play Integrity chạy được. Nghĩa là nhóm "Huawei chạy Android" tự nó đã chia làm hai, phải xử lý cả hai.

Về tín hiệu device health: **Play Integrity không chạy** (không GMS sau 2019). Thay bằng **HMS Safety Detect `SysIntegrity`** — cấu trúc gần SafetyNet cũ, trả JWS, verify bằng **Huawei CBG Root CA**, domain leaf phải là `sysintegrity.platform.hicloud.com`. Cần HMS Core cài sẵn trên máy.

### 3.2 HarmonyOS NEXT — chỉ chạm tới được nếu có app ArkTS riêng

Hệ điều hành **bỏ hẳn nhân AOSP**, dùng ArkTS + microkernel HongMeng. `AndroidKeyStore` không tồn tại. Có thứ thay thế đầy đủ, nhưng phải viết app native mới gọi được:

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

Huawei nhấn mạnh: verify bằng **root CA**, tuyệt đối không dùng CA con làm trust anchor (CA con hết hạn/bị revoke thì đổi).

**Emulator tự động bị loại**: máy ảo trả về một chain giả cố định, không qua nổi verify root CA. Đúng thứ mình cần.

**Quota**: 35 request/giây/app cho `anonAttestKeyItem`.

Còn có **`anonAttestKeyItemOffline()`** — không cần mạng. Đáng xem xét cho nhánh xử lý khi enroll fail.

### 3.3 Hai lỗ hổng đúng cho cả hai nhánh Huawei

**(a) Không có RootOfTrust.** Cert không hề chứa verified boot state hay `deviceLocked`. Không biết bootloader có mở không. Đây là khoảng cách thật so với Android — trust level của máy Huawei tối đa chỉ nên bằng `medium`.

**(b) Không có thứ tương đương Play Integrity do server ký.** Trên NEXT, Device Security Kit có `checkSysIntegrityOnLocal` phát hiện máy bị root/jailbreak — nhưng **check ở local, app tự gọi tự đọc kết quả**. Attacker patch được, không dùng làm căn cứ ra quyết định. Trên EMUI khá hơn một bậc: `SysIntegrity` của Safety Detect trả token do server Huawei ký, verify được ở backend — nhưng vẫn không có verified boot state như Play Integrity.

Mitigation cho NEXT: hiện chưa có tool root nào, Magisk tuyên bố không hỗ trợ, chưa có exploit mở bootloader công khai. Rủi ro thực tế thấp — nhưng đó là "chưa ai làm", không phải "có cơ chế chặn".

## 4. Vòng đời khoá — mất lúc nào

Câu hỏi quyết định chi phí vận hành: enroll lại tốn bao nhiêu, và có bao nhiêu user bị đá về enroll lại một cách oan uổng.

| Nền tảng | Gỡ app rồi cài lại | Cơ chế |
|---|---|---|
| **Android / EMUI** | **Mất, chắc chắn** | PackageManager báo UID cho keystore, keystore gọi `clear_uid()` xoá sạch key của UID đó. Cố ý — để app sau trùng UID không đọc được key cũ |
| **iOS — key App Attest** | **Không đảm bảo** (xem dưới) | Apple quy định 1 key/lần cài, nhưng hành vi thực tế không khớp |
| **iOS — key Keychain thường** | **KHÔNG mất** | Keychain item sống sót qua gỡ app. Apple thử đổi ở iOS 10.3 beta rồi **rollback** vì vỡ tương thích |
| **HarmonyOS NEXT (HUKS)** | Nhiều khả năng mất | HUKS ghi UID + signature + package lúc sinh key. Chưa tìm được statement chính thức về uninstall |

### Chỗ iOS lộn xộn nhất

Ba hành vi đã ghi nhận, không cái nào khớp hoàn toàn với doc:

1. **Cài lại đúng version cũ** → keyId cũ vẫn dùng được. Key không bị xoá theo app.
2. **Cài lại sau khi app đã lên version mới** → `DCError.invalidKey` (code 3). Apple DTS xác nhận đây là lỗi đã biết, đang chờ sửa. Cách xử lý duy nhất: sinh key mới rồi attest lại.
3. **Khôi phục máy mới từ backup** → `keyId` lưu trong file được backup thì đi theo, nhưng private key **không** migrate. App cầm một keyId trỏ vào hư không → `invalidKey`.

Ba ràng buộc rút ra cho SDK và server:

- **`keyId` phải lưu ở nơi không được backup** (`NSURLIsExcludedFromBackupKey` hoặc keychain với `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`). Nếu không sẽ tự tay tạo ra một lớp user hỏng sau mỗi lần đổi máy.
- **`invalidKey` phải là đường enroll lại tự động**, im lặng, không phải lỗi hiện ra cho user. Nó sẽ xảy ra thường xuyên, không phải ngoại lệ hiếm.
- **Không bind identity user vào key.** Key là identity *lần cài*, không phải identity user, và cũng không phải identity máy.

Điểm đáng chú ý cho lựa chọn thiết kế trên iOS: key Keychain thường **bền hơn** key App Attest qua chuyện gỡ/cài lại. Cộng với đường vòng ở §1(a) — dùng assertion để bind một key P-256 thường vào key App Attest — thì phương án "khoá ký request là key riêng trong Secure Enclave" thắng ở cả hai mặt: chữ ký đồng nhất với Android, và bền hơn qua cài lại.

### Giữ khoá qua lần cài lại — làm được tới đâu

Chỉ iOS làm được, và bất đối xứng này **không gây hại**, vì hai nền tảng có lý do khác nhau để quan tâm.

**iOS: giữ được, và đáng giữ.** Key ký request nằm trong keychain (`kSecAttrTokenIDSecureEnclave`), sống sót qua gỡ app. Cài lại thì đọc lại keychain, thấy key còn thì dùng luôn — **không gọi `attestKey()` lần nữa**. Đây đúng là chỗ Apple giới hạn nên tiết kiệm được là quý.

Ba ràng buộc:

- Hành vi này **không có tài liệu bảo đảm**. Apple thử đổi ở iOS 10.3 beta rồi rollback. Là chi tiết cài đặt, không phải hợp đồng — nên đường "không thấy key → enroll lại" vẫn phải có, chỉ là hiếm khi chạy.
- **Máy mới khôi phục từ backup thì key không đi theo**: key Secure Enclave gắn chết vào chip. Keychain item có thể tồn tại mà key không dùng được → phải bắt lỗi lúc ký, không chỉ lúc đọc.
- Đặt `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` để renew background vẫn chạy khi máy đang khoá.

**Android: không có cơ chế tương đương, và không cần.** `clear_uid()` xoá key lúc gỡ app, cố ý; private key lại không export được nên cũng chẳng có gì để đem cất chỗ khác. Ba thứ trông giống nhưng không thay thế được:

| | Sống qua gỡ app | Vì sao không dùng được |
|---|---|---|
| **Block Store** (Play Services) | ✅ nếu user bật Backup | Chỉ cất được **bytes**. Hardware-backed key không export ra được, nên chỉ cất được token — mà token trích ra được thì thành bearer secret, mất sạch hardware binding |
| **`ANDROID_ID`** | ✅ cùng signing key; chỉ đổi khi factory reset | Chỉ là **identifier**, không phải khoá. Không ký được gì, không ai attest |
| **Auto Backup** | ❌ | Keystore key không exportable nên không nằm trong backup |

Không cần, vì lý do phải né trên iOS — Apple giới hạn `attestKey()` một lần mỗi lần cài **và** đếm số khoá đã attest như tín hiệu gian lận — Android không có cái nào. Key attestation gọi thoải mái, Play Integrity classic một lượt mỗi enroll không chạm quota. Enroll lại trên Android là vài trăm ms im lặng.

→ **Chiến lược SDK:** iOS tìm khoá trong keychain trước, không có mới attest. Android cứ enroll lại, rẻ.

### Cái này KHÔNG cho mình device identifier

Nếu mục tiêu là *"máy bị chặn không rửa sạch được bằng cách cài lại app"* thì đó là bài toán khác — cần device identifier ổn định, không phải khoá bền. Không nền tảng nào cho thứ đó một cách tử tế:

- **Android:** `ANDROID_ID` là thứ gần nhất — ổn định theo signing key, đổi khi factory reset. Nhưng là identifier app tự đọc rồi tự khai, **không ai ký**, nên attacker sửa được. Chỉ dùng làm tín hiệu phụ, không làm căn cứ chặn.
- **iOS:** không có gì. Apple không cấp device identifier cho bên thứ ba. Khoá keychain sống sót là thứ gần nhất, mà đổi máy hoặc xoá keychain là mất.

Kết luận: **reputation theo thiết bị không làm được ở v1.** Cái làm được là reputation theo *lần cài*, cộng risk metric của Apple như tín hiệu yếu. Muốn hơn thì phải là quyết định riêng, và iOS sẽ yếu hơn Android rõ rệt.

## 5. Đã kiểm chứng bằng tay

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

## 6. Chưa chắc — phải test máy thật

Năm thứ **không** khẳng định được từ tài liệu. Mục 1 là blocker, phải làm trước khi code verifier:

1. **Máy Huawei hậu lệnh cấm (Mate 30 trở đi): `getCertificateChain()` neo vào root nào, và extension attestation ở định dạng nào?** Suy luận ở §3.1 chỉ về Huawei root, nhưng chưa có doc nói thẳng. Câu hỏi con, quan trọng ngang: chain đó dùng OID `1.3.6.1.4.1.11129.2.1.17` của AOSP hay OID `1.3.6.1.4.1.2011.2.376.1.3` của Huawei? Nếu là cái sau thì parser phải viết riêng, không chỉ đổi trust anchor. **Phải cắm máy thật, dump chain ra xem.**

2. **Máy Huawei tiền lệnh cấm (P30, Mate 20) có còn chain lên Google root và chạy được Play Integrity không.** Quyết định nhóm này được `trust: high` hay tụt xuống `medium` như phần còn lại của Huawei.

3. **Tỉ lệ máy Android thật sự có StrongBox** trong tập user của khách. Quyết định chính sách cho máy không có hardware attestation. Chỉ đo được trong shadow mode.

4. **Tần suất RKP fail thực tế.** Doc mô tả failure mode nhưng không có số.

5. **Ngưỡng risk metric của Apple.** Bao nhiêu key đã attest trên một máy thì đáng ngờ? Apple không công bố, và con số này lẫn giữa device farm với user hay cài lại app — mà §4 cho thấy cài lại là chuyện thường xuyên. Chỉ đo được trong shadow mode.

## 7. Bảng tra nhanh khi code

| | iOS | Android (GMS) | Huawei EMUI (APK) | Huawei NEXT (ArkTS) |
|---|---|---|---|---|
| API sinh key | `DCAppAttestService.generateKey()` | `KeyGenParameterSpec` + `setAttestationChallenge()` | như Android | `huks.generateKeyItem()` |
| API attest | `attestKey(_:clientDataHash:)` | `KeyStore.getCertificateChain()` | như Android | `huks.anonAttestKeyItem()` |
| Bind challenge qua | `clientDataHash` | `setAttestationChallenge()` | `setAttestationChallenge()` | `HUKS_TAG_ATTESTATION_CHALLENGE` |
| Định dạng | CBOR (WebAuthn) | X.509 chain | X.509 chain | X.509 chain (4 tầng) |
| OID challenge | `1.2.840.113635.100.8.2` (là nonce) | trong KeyDescription | ⚠️ chưa xác minh | `1.3.6.1.4.1.2011.2.376.2.1.4` |
| OID ext gốc | — | `1.3.6.1.4.1.11129.2.1.17` | ⚠️ chưa xác minh, xem §6 mục 1 | `1.3.6.1.4.1.2011.2.376.1.3` |
| Root CA | [Apple](https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem) | Google (RSA cũ + **ECDSA P-384 mới**) | ⚠️ nhiều khả năng Huawei PKI | [Huawei CBG](https://pki.consumer.huawei.com/ca/cer/Huawei_CBG_ECC_Device_Attestation_Root_CA.cer) |
| Tín hiệu device health | receipt (risk metric) | Play Integrity | HMS Safety Detect `SysIntegrity` | chỉ local check, không tin được |
| CRL | — | `android.googleapis.com/attestation/status` | Huawei PKI | Huawei PKI |
| Cần mạng lúc attest | ✅ | ✅ (RKP) | ✅ | ✅ (có bản offline) |
| Chạy trên emulator | ❌ | ❌ | ❌ | ❌ (chain giả, fail verify) |
| Số lần attest | **1 lần / lần cài** | thoải mái | thoải mái | 35/giây/app |
| Ký request | `generateAssertion()` | raw ECDSA | raw ECDSA | raw ECDSA |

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
- [EMUI 11.0 Security Technical White Paper — Huawei](https://consumer.huawei.com/content/dam/huawei-cbg-site/common/campaign/privacy/whitepaper/emui_11.0_security_technical_white_paper_v1.0.pdf) — nguồn cho §3.1: HUKS là keystore của EMUI, device cert do Huawei PKI cấp
- [HarmonyOS 5 — Wikipedia](https://en.wikipedia.org/wiki/HarmonyOS_5) — NEXT bỏ AOSP, không chạy app Android
- [Issue with DCAppAttestService for offloaded app — Apple Developer Forums](https://developer.apple.com/forums/thread/773767) — `invalidKey` sau khi cài lại qua version mới
- [iOS autodelete Keychain items after uninstall? — Apple Developer Forums](https://developer.apple.com/forums/thread/36442) — keychain sống sót qua gỡ app, iOS 10.3 rollback
- [Android keystore key leakage between security domains — jbp.io](https://jbp.io/2014/04/07/android-keystore-leak.html) — cơ chế `clear_uid()` lúc gỡ app
- [Hardware-backed Keystore — AOSP](https://source.android.com/docs/security/features/keystore)
- [Block Store — Android](https://developer.android.com/identity/block-store) — dữ liệu sống qua gỡ app nếu user bật Backup
- [Changes to Device Identifiers in Android O — Android Developers Blog](https://android-developers.googleblog.com/2017/04/changes-to-device-identifiers-in.html) — `ANDROID_ID` scoped theo signing key, bền qua cài lại
