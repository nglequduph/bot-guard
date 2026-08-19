# bot-guard

Microservice **độc lập** cấp cert cho thiết bị, sau khi phần cứng của máy chứng minh được nó là máy thật chạy đúng app.

Không đứng trong đường traffic. Khách cầm public key của mình rồi tự verify ở API Gateway của họ.

Doc này mô tả đúng ba luồng. Mọi thứ khác chốt sau.

| Luồng | Khi nào | Có gọi attestation không | Có ra mạng không |
|---|---|---|---|
| **Enroll** | lần đầu, hoặc mất khoá | ✅ | Android: **chỉ CA** · iOS: CA + `attestKey()` từ app |
| **Renew** | cert còn 6h thì tự chạy background | ✅ Android · ⚠️ iOS chỉ assertion | **chỉ CA**, cả hai |
| **Send request** | mỗi request | ❌ | ❌ chỉ đi tới server khách |

Cert TTL **24 giờ**, SDK tự renew background khi còn **6 giờ**. Qua mọi lần renew, ba thứ **không đổi**: `privEd`/`pubEd`, `sub`, `device_id`.

---

## 1. Android

### Enroll

```
   Mobile App                                  BotGuard (CA)
        │                                            │
   A1   │── xin challenge ──────────────────────────►│
        │◄── nonce, TTL 300s ────────────────────────│
        │                                            │
   A2   │──┐ sinh keypair Ed25519 bằng software      │
        │  │ device_id = ANDROID_ID (SSAID)          │
        │◄─┘ chal_bind = H(nonce ‖ device_id ‖ pubEd)│
        │                                            │
   A3   │──┐ TEE sinh khoá tạm, tự ký attestation    │
        │◄─┘ chain chứa chal_bind — KHÔNG ra mạng    │
        │                                            │
   A4   │── enroll ─────────────────────────────────►│
        │                                            │──┐ verify chain lên root Google — offline
        │                                            │  │ chal_bind khớp?
        │                                            │  │ package + digest đúng?
        │                                            │  │ CRL — đọc cache local
        │                                            │  │ trust
        │                                            │◄─┘ sub = H(device_id…)
        │                                            │
        │◄── cert: sub, pubEd, trust ────────────────│ ✅ ký bằng CA key
```

**Enroll Android không gọi ra ngoài lần nào** — chỉ hai lời gọi tới CA của mình. Attestation key nằm sẵn trong TEE, Google cấp qua [RKP](https://source.android.com/docs/core/ota/modular-system/remote-key-provisioning) độc lập với enroll.

Cơ chế A3: [`setAttestationChallenge(chal_bind)`](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setAttestationChallenge(byte[])) lúc sinh khoá → `getCertificateChain()` trả về leaf (extension `1.3.6.1.4.1.11129.2.1.17` chứa `chal_bind`, `sec`, `boot`, `locked`, `patch` — [schema đầy đủ](https://source.android.com/docs/security/features/keystore/attestation#schema)) → intermediate → **Google root**. Challenge đóng băng lúc sinh khoá, không sửa được sau.

Hệ quả: không quota, không rate limit, không phụ thuộc uptime của ai. Peak bao nhiêu enroll/giây cũng chịu được.

A4 gửi lên năm thứ:

| Trường | Là gì | Ai ký |
|---|---|---|
| `nonce` | challenge lấy ở A1 | — |
| `device_id` | [SSAID](https://developer.android.com/reference/android/provider/Settings.Secure#ANDROID_ID). Server cần để **tính lại `chal_bind`** | — app tự khai |
| `pubEd` | public key Ed25519 | — |
| `chain` | X.509 chain attestation | **TEE của máy** |
| `pop` | `Ed25519_sign(privEd, "botguard-pop-v1" ‖ nonce)` | app |

Server dựng lại `chal_bind` từ ba trường đầu rồi so với `attestationChallenge` trong chain. Khớp thì `device_id` lẫn `pubEd` mới chắc là thứ máy đó công bố.

`pop` là lớp phụ — `pubEd` vốn đã nằm dưới chữ ký TEE qua `chal_bind`. Giữ vì nó bắt được lỗi SDK gửi nhầm `pubEd` không khớp `privEd`; không có nó thì cert vẫn cấp rồi **mọi request sau đó fail ở phía khách**, hỏng âm thầm.

CA verify hoàn toàn offline:

| Việc | Cách |
|---|---|
| Verify chain | Root CA của Google pin sẵn trong binary. Toán chữ ký thuần, không hỏi ai |
| CRL | [`android.googleapis.com/attestation/status`](https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status) là file JSON tĩnh — kéo về cache, refresh nền theo lịch. **Google down không chặn enroll** |
| Tính `trust`, `sub` | input đã có đủ trong chain |

### Renew — cert hết hạn

**Giống hệt enroll, chỉ khác A2'** — đọc lại `privEd` cũ thay vì sinh mới. Khoá attestation vẫn phải sinh mới, vì challenge đóng băng lúc sinh khoá, không nhét nonce mới vào khoá cũ được.

```
   Mobile App                                  BotGuard (CA)
        │                                            │
   A1'  │── xin challenge renew ────────────────────►│
        │◄── nonce, TTL 300s ────────────────────────│
        │                                            │
   A2'  │──┐ đọc lại privEd cũ — KHÔNG sinh khoá mới │
        │◄─┘ chal_bind = H(nonce ‖ device_id ‖ pubEd)│
        │                                            │
   A3'  │──┐ TEE sinh khoá tạm MỚI, ký attestation   │
        │◄─┘ chain mới, chal_bind mới                │
        │                                            │
   A4'  │── renew ──────────────────────────────────►│
        │                                            │──┐ verify y hệt A4
        │                                            │  │ device_id có đúng máy đã enroll không?
        │                                            │◄─┘ trust TÍNH LẠI
        │◄── cert mới: cùng sub, cùng pubEd ─────────│
```

### Trust level

Ở A4 và A4', CA đọc trạng thái máy từ **dữ liệu do TEE ký**, không phải do app tự khai. Ba mức rời rạc, không phải điểm số 0–100 — để còn giải thích được vì sao một máy bị tụt hạng.

| `trust` | Điều kiện |
|---|---|
| `high` | `sec ∈ {tee, strongbox}` + `boot: green` + `locked: true` + `attestationApplicationId` khớp |
| `medium` | hardware-backed nhưng `boot: yellow`, hoặc keymaster cũ không có trường boot |
| `low` | `boot: orange/red`, `locked: false`, hoặc `sec: software` |

Lý do cụ thể đi kèm trong [`reasons`](#reasons).

Tên rút gọn trong doc ↔ tên thật trong [RootOfTrust](https://source.android.com/docs/security/features/keystore/attestation#schema):

| Doc | Trường ASN.1 | Nguồn |
|---|---|---|
| `sec` | `attestationSecurityLevel` | [schema](https://source.android.com/docs/security/features/keystore/attestation#schema) |
| `boot` | `verifiedBootState` — `Verified` / `SelfSigned` / `Unverified` / `Failed` | [verified boot](https://source.android.com/docs/security/features/verifiedboot) |
| `locked` | `deviceLocked` — bootloader còn khoá hay không | [schema](https://source.android.com/docs/security/features/keystore/attestation#schema) |
| `patch` | `osPatchLevel` | [schema](https://source.android.com/docs/security/features/keystore/attestation#schema) |

**Bắt được máy bị root *sau* khi enroll.** Mỗi lần renew là một lần đo lại, cửa sổ lọt tối đa = TTL cert. Đây là lý do TTL 24h chứ không phải một tháng.

### Khoá attestation bị trích

Đòn duy nhất phá được chain: attacker trích được khoá attestation của một TEE thật rồi **mint chain ngay trên server** — `boot: green`, `device_id` bịa tuỳ ý, không cần chiếc máy nào. Mỗi `device_id` bịa ra là một `sub` mới giá 0 đồng, tức vỡ toàn tập.

Lớp chặn ở v1 là **CRL**, và chỉ có nó — chỉ bắt được khoá Google đã biết là rò:

| | |
|---|---|
| Nguồn | [`android.googleapis.com/attestation/status`](https://developer.android.com/privacy-and-security/security-key-attestation#certificate_status) — JSON tĩnh, kéo về cache, refresh nền |
| Đối chiếu | theo **serial number**, trên **mọi cert trong chain trừ root** |
| Dính CRL | **hạ `trust: low`** + thêm code vào `reasons`. Vẫn cấp cert |
| Google down | dùng cache cũ, **không chặn enroll** |

Không từ chối enroll: một entry CRL là một **batch key**, đằng sau nó hàng trăm nghìn máy thật. Chặn hết là phạt user vì lỗi của OEM. Hạ `low` đã đủ — attacker cầm khoá rò cũng chỉ đẻ ra cert `low`, vô dụng cho Sybil.

Nhưng phải ghi lý do, vì cert lúc đó tự mâu thuẫn: `boot: green`, `locked: true`, `sec: tee` mà `trust: low`. Khách bỏ qua `trust` để tự đọc raw field sẽ tin nhầm. Lý do đi kèm trong [`reasons`](#reasons).

---

## 2. iOS

API: [`DCAppAttestService`](https://developer.apple.com/documentation/devicecheck/dcappattestservice).

### Enroll

```
   Mobile App                                  BotGuard (CA)                Apple
        │                                            │                        │
   I1   │── xin challenge ──────────────────────────►│                        │
        │◄── nonce, TTL 300s ────────────────────────│                        │
        │                                            │                        │
   I2   │──┐ sinh keypair Ed25519 bằng software      │                        │
        │  │ device_id = IDFV, giữ trong Keychain    │                        │
        │◄─┘ chal_bind = H(nonce ‖ device_id ‖ pubEd)│                        │
        │                                            │                        │
   I3   │──┐ generateKey() → keyId                   │                        │
        │◄─┘ app KHÔNG biết pubkey của chính nó      │                        │
        │                                            │                        │
   I4   │── attestKey(keyId, chal_bind) ─────────────────────────────────────►│
        │◄── attestation CBOR: x5c, receipt, authData ────────────────────────│
        │                                            │                        │
   I5   │── enroll ─────────────────────────────────►│                        │
        │                                            │──┐ verify x5c lên root │
        │                                            │  │ Apple — offline     │
        │                                            │  │ OID …8.2 == nonce?  │
        │                                            │  │ SHA256(pub)==keyId? │
        │                                            │  │ rpIdHash == App ID? │
        │                                            │  │ counter == 0?       │
        │                                            │  │ trust ≤ medium      │
        │                                            │◄─┘ sub = H(device_id…) │
        │                                            │                        │
        │◄── cert: sub, pubEd, trust ────────────────│ ✅ ký bằng CA key      │
```

Luồng gốc: [Establishing your app's integrity](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity). Bốn chỗ khác Android:

| | Android | iOS |
|---|---|---|
| Attestation có gọi mạng | ❌ local | ✅ `attestKey()` gọi server Apple |
| Số lần attest | không giới hạn | **1 lần / lần cài.** Apple đếm, coi số lớn là tín hiệu gian lận |
| Tín hiệu root/jailbreak | `boot` + `locked` do TEE ký | **không có gì** |
| `device_id` ổn định | SSAID, OS cấp | IDFV + Keychain, app tự giữ |

I5 gửi lên năm thứ:

| Trường | Là gì | Ai ký |
|---|---|---|
| `nonce` | challenge lấy ở I1 | — |
| `device_id` | IDFV lấy từ Keychain | — app tự khai |
| `pubEd` | public key Ed25519 | — |
| `keyId` | chuỗi `generateKey()` trả về | — |
| `attestation` | object CBOR từ `attestKey()`: `x5c`, `receipt`, `authData` | **Apple** |

Server không nhận `chal_bind` — nó tự dựng lại từ ba trường đầu rồi so với extension trong credCert:

```
chal_bind    = H(nonce ‖ device_id ‖ pubEd)
nonce_apple  = SHA256(authData ‖ chal_bind)
so với OID 1.2.840.113635.100.8.2 trong credCert
```

Khớp thì Apple đã ký xác nhận **đúng máy đó, đúng app đó, đã công bố `device_id` và `pubEd` này**. Hai check còn lại dùng `keyId` và `rpIdHash`: `SHA256(pubkey trong credCert) == keyId`, và `SHA256(App ID) == rpIdHash`.

**I5 không gọi Apple.** Verify `x5c` là offline, [root CA của Apple](https://www.apple.com/certificateauthority/private/) pin sẵn giống Android. Thứ tự verify sáu bước theo đúng [quy định của Apple](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server). Lời gọi ra ngoài duy nhất của cả luồng là `attestKey()` ở I4, và do **app** gọi.

**`device_id` trên iOS** — Apple không cấp device identifier, nên SDK tự dựng:

```
đọc Keychain  →  có   → dùng luôn
              →  không → lấy identifierForVendor, ghi vào Keychain
```

| Ràng buộc | |
|---|---|
| Keychain item phải là [`…ThisDeviceOnly`](https://developer.apple.com/documentation/security/ksecattraccessibleafterfirstunlockthisdeviceonly) | Không thì item theo backup sang máy mới → **hai máy vật lý cùng một `sub`** |
| [IDFV](https://developer.apple.com/documentation/uikit/uidevice/identifierforvendor) chỉ là hạt giống | Tự nó đổi khi user xoá hết app của vendor rồi cài lại. Keychain mới là nguồn |
| Không thấy Keychain → cấp mới, **im lặng** | Keychain sống sót qua gỡ app là hành vi **không có tài liệu bảo đảm** — Apple từng thử đổi ở iOS 10.3 beta rồi rollback |

Vòng đời kết quả ngang SSAID: giữ qua gỡ/cài lại, đổi khi factory reset, đổi khi restore sang máy mới.

`generateKey()` **luôn sinh key mới** mỗi lần gọi, không có API lấy key cũ. Nên gọi một lần cho mỗi lần cài rồi lưu `keyId` lại:

| | `generateKey` | `attestKey` | `generateAssertion` |
|---|---|---|---|
| Enroll lần đầu | ✅ | ✅ | — |
| **Renew** | ❌ | ❌ | ✅ |
| Re-enroll vì `invalidKey` | ✅ | ✅ | — |

**App iOS không biết public key của chính nó** — [`generateKey()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/generatekey(completionhandler:)) chỉ trả `keyId`. Public key chỉ xuất hiện phía server, trong credCert. Nên payload enroll của iOS không phải CSR; server tự ghép pubkey ra từ chain.

### Renew — không attest lại được

[`attestKey()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/attestkey(_:clientdatahash:completionhandler:)) chỉ gọi một lần cho mỗi lần cài. Renew dùng [`generateAssertion()`](https://developer.apple.com/documentation/devicecheck/dcappattestservice/generateassertion(_:clientdatahash:completionhandler:)) — **không giới hạn số lần, chạy local, không gọi server Apple**.

```
   Mobile App                                  BotGuard (CA)
        │                                            │
   I1'  │── xin challenge renew ────────────────────►│
        │◄── nonce ──────────────────────────────────│
        │                                            │
   I2'  │──┐ chal_bind = H(nonce ‖ pubEd)            │
        │  │ generateAssertion(keyId, chal_bind)     │
        │◄─┘ Secure Enclave ký — KHÔNG ra mạng       │
        │                                            │
   I3'  │── renew: assertion, keyId ────────────────►│
        │                                            │──┐ verify bằng pubkey lưu từ lúc enroll
        │                                            │  │ chal_bind khớp?
        │                                            │  │ counter > lần trước?
        │                                            │◄─┘ trust GIỮ NGUYÊN
        │◄── cert mới: cùng sub, cùng pubEd ─────────│
```

Assertion mua được hai thứ, và **không** mua được thứ thứ ba:

| | Có | Ghi chú |
|---|---|---|
| Khoá App Attest vẫn còn trên máy này | ✅ | `privEd` bị trích đem lên VPS thì tối đa 24h sau hết cửa |
| Sign counter tăng đều | ✅ | CA giữ state theo `keyId`. Rẻ — CA vốn đã có DB |
| Tín hiệu device health mới | ❌ | Apple không ký thông tin máy. `trust` iOS không đổi giữa các lần renew |

**Không mua freshness bằng cách attest lại key mới định kỳ.** `generateKey()` gọi nhiều lần được, nhưng Apple rate-limit `attestKey()` và đếm số key đã attest như tín hiệu gian lận. Đường cụt, đừng nghĩ lại.

Renew hai nền tảng khác hẳn nhau:

| | Android | iOS |
|---|---|---|
| Thao tác | sinh khoá TEE mới + attest | `generateAssertion()` |
| Có gọi Apple/Google | ❌ hoàn toàn local | ❌ hoàn toàn local |
| Quota | không có | không có |
| `trust` tính lại | ✅ | ❌ giữ nguyên từ enroll |
| Bắt được máy root giữa chừng | ✅ trong vòng 24h | ❌ không bao giờ |

### Trust level

**Cap là `medium`, và nằm nguyên đó suốt đời cert.** Không có verified boot, không có tín hiệu jailbreak → không bao giờ đủ điều kiện lên `high` như [bảng Android](#trust-level).

Cũng không bao giờ tụt xuống `low` sau enroll: renew không đo lại được gì. `trust` của một máy iOS cố định từ lúc enroll tới lúc mất khoá.

---

## 3. Re-enroll — mất khoá

Khác renew: đây là ca **mất khoá attestation**, không phải cert hết hạn. Chạy lại toàn bộ luồng enroll, im lặng, không hiện lỗi cho user.

| Ca | Nền tảng | Xử lý |
|---|---|---|
| Gỡ app rồi cài lại | Android | [keystore](https://source.android.com/docs/security/features/keystore) `clear_uid()` xoá khoá. Enroll lại, **`sub` không đổi** vì SSAID còn |
| `DCError.invalidKey` sau khi app lên version mới | iOS | `generateKey()` + `attestKey()` lại. **`sub` không đổi** vì `device_id` còn trong Keychain |
| Restore sang máy mới từ backup | iOS | `keyId` theo backup nhưng private key không migrate → `invalidKey`. `device_id` cũng mất → `sub` mới |
| Factory reset | cả hai | `sub` mới. Cố ý — đây là đường rửa sạch duy nhất |

Hai ràng buộc bắt buộc cho SDK iOS:

- **`keyId` lưu ở nơi không được backup** (`NSURLIsExcludedFromBackupKey`, hoặc keychain `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`). Không thì mỗi lần user đổi máy là một lớp user hỏng.
- **Bắt lỗi lúc ký, không chỉ lúc đọc khoá.** Keychain item tồn tại không có nghĩa là khoá dùng được.
- Đặt `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` để renew background chạy được khi máy đang khoá.

---

## 4. Send request

**BotGuard không có mặt ở đây. Phần cứng cũng không.**

```
   Mobile App                                  API Gateway của khách
        │                                            │
        │── request + cert + chữ ký Ed25519 ────────►│
        │                                            │ 1. verify cert bằng
        │                                            │    pubkey BotGuard
        │                                            │ 2. exp chưa qua?
        │                                            │ 3. ts trong ±60s?
        │                                            │ 4. verify sig bằng
        │                                            │    cnf.jwk trong cert
        │                                            │ 5. policy theo sub
        │◄────────────── response ───────────────────│ ✅ cho qua
```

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

Bước 1–4 là hai phép verify Ed25519 và một phép so thời gian: không gọi mạng, không DB, không state. Bước 5 là logic nghiệp vụ của khách — state duy nhất trong toàn hệ là bảng "`sub` nào lấy suất rồi" của chính họ.

**Lưu ý AWS:** Lambda authorizer kiểu REQUEST **không nhận được body**. Verify ngay trong handler, chỗ đó có sẵn body.

Mình host `/.well-known/jwks.json` để khách rotate khoá CA mà không phải deploy lại.

---

## Cert

JWS compact, [EdDSA](https://datatracker.ietf.org/doc/html/rfc8037). Không dùng X.509 — khách khỏi kéo thư viện ASN.1 vào chỉ để đọc vài trường.

```json
{
  "iss": "https://botguard.example.com",
  "sub": "dev_7QJ8M2XKPB4NRZ3TFH0V5W6YEC",
  "aud": "com.khach.app",
  "iat": 1786435200,
  "exp": 1786521600,

  "cnf": { "jwk": { "kty":"OKP","crv":"Ed25519","x":"..." } },

  "plat":  "android",
  "trust": "high",
  "reasons": ["ok"],
  "sec":   "tee",
  "boot":  "green",
  "locked": true,
  "patch": "2026-07-05"
}
```

`cnf.jwk` là `pubEd` — chỗ này làm cert khác một bearer token: cầm cert mà không có `privEd` thì không ký được.

Mọi trường còn lại lấy từ dữ liệu do nhà sản xuất ký, **trừ `sub`** — vốn dẫn xuất từ `device_id` do app khai.

`plat: ios` nghèo hơn hẳn: Apple không ký bất kỳ thông tin nào về thiết bị, nên cert iOS chỉ có `trust`, `reasons`, `sec: secure_enclave`, app ID.

### `sub`

Hash của `device_id` + `app_id`. Khách dùng nó để định danh **máy nào, ở app nào**.

`device_id` là [SSAID](https://developer.android.com/reference/android/provider/Settings.Secure#ANDROID_ID) trên Android, IDFV giữ trong Keychain trên iOS.

Ba thứ **làm đổi `sub`**, cái cuối là bẫy vận hành:

| | Hậu quả | Xử lý |
|---|---|---|
| Factory reset | máy đó có `sub` mới | Cố ý. Đường rửa sạch duy nhất |
| Dual-app / user phụ | thêm `sub` mới | ⚠️ **Chưa có lời giải.** SSAID scope thêm chiều Android user. iOS không dính vì không có multi-user |
| **Đổi khoá ký APK** | **`sub` của MỌI máy đổi hết** | SSAID scope theo *app-signing key*, không theo package. Coi như reset toàn bộ user base |

### `reasons`

`trust` nói **mức**, `reasons` nói **vì sao**. Luôn có mặt, luôn là mảng — một máy hỏng nhiều đường cùng lúc được.

```json
{ "trust": "high",   "reasons": ["ok"] }
{ "trust": "low",    "reasons": ["bootloader_unlocked", "key_revoked"] }
```

Danh sách code đầy đủ chốt lúc code, không chốt ở đây. Ba luật cho khách parse:

| | |
|---|---|
| Code là **enum ổn định** | snake_case, chỉ thêm mới, không bao giờ đổi nghĩa code cũ |
| Gặp code lạ → **coi là bất lợi** | Đừng bỏ qua. Code mới luôn là tín hiệu xấu vừa phát hiện ra |
| `trust` là tóm tắt của `reasons` | Khách muốn tự quyết thì đọc `reasons`, bỏ qua `trust` cũng được |


## Thuật ngữ

Thuật ngữ kỹ thuật **giữ nguyên tiếng Anh**, chỉ tiếng Việt phần diễn giải.

| Từ | Nghĩa |
|---|---|
| **Enroll** | Đăng ký thiết bị, cấp cert lần đầu. Một lần cho mỗi lần cài app |
| **Renew** | Xin cert mới khi cert cũ sắp hết hạn. Giữ nguyên `privEd` và `sub` |
| **Re-enroll** | Chạy lại enroll vì mất khoá attestation, không phải vì cert hết hạn |
| **Attestation** | Bằng chứng do Apple/Google ký, chứng minh máy thật + app chính chủ đã công bố `pubEd` |
| **Assertion** | iOS. Chữ ký Secure Enclave chứng minh khoá App Attest vẫn còn. Gọi bao nhiêu lần cũng được |
| **Freshness** | Attestation *vừa mới sinh*, không phải hàng cũ replay — do challenge của mình bind vào |
| **`pubEd` / `privEd`** | Keypair Ed25519 app sinh bằng software và tự giữ. Ký mọi request |
| **Device Certificate** | JWS do CA của ta ký, chứa `sub`, `pubEd`, trust level, hạn dùng. "Cert" theo vai trò, không phải theo X.509 |
| **`sub`** | Identity của máy. Hash của `device_id` + `app_id`. Một máy một `sub`, không phụ thuộc số bản sao khoá |
| **Trust level** | `high` / `medium` / `low`, suy ra từ security level + verified boot trong chain. Cap của iOS là `medium` |
| **Sybil** | Một người tạo nhiều identity. Mối đe doạ chính của product này |
