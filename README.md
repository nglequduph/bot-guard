# bot-protection

Microservice **độc lập** đóng 2 vai: **CA cấp chứng chỉ cho thiết bị** + **API Gateway verify chữ ký rồi forward request vào backend của khách**.

Mục tiêu duy nhất: đảm bảo request đi vào backend đến từ **máy thật, chính chủ, không root, app chưa bị sửa** — và cho backend biết **thiết bị nào** đang gọi.

Nền tảng lý thuyết: [../README.md](../README.md).

## Trạng thái

🟡 **DESIGN** — chưa có dòng code nào. Đang chốt scope.
Doc trong [docs/_superseded/](docs/_superseded/) là bản nháp theo mô hình cũ (sidecar verify API), **không dùng** — giữ lại chỉ để tham khảo phần verify Apple/Google.

## Mô hình

```
        ┌──────────── ĐĂNG KÝ (1 lần / thiết bị) ────────────┐
   Mobile App                       BotGuard (CA)            Apple / Google
        │                                 │                          │
  ─ B1 ─ Xin challenge ─────────────────────────────────────────────────
        │── GET /v1/enroll/challenge ────►│                          │
        │◄── nonce (32 bytes, TTL 120s) ──│                          │
        │                                 │                          │
  ─ B2 ─ Tạo keypair TRONG phần cứng (private key không bao giờ rời chip)
        │  iOS:     DCAppAttestService.generateKey()                 │
        │  Android: KeyGenParameterSpec(...)                         │
        │             .setAttestationChallenge(SHA256(csr))          │
        │             .setIsStrongBoxBacked(true)                    │
        │                                 │                          │
  ─ B3 ─ XIN APPLE / GOOGLE KÝ  ◄══ bước quyết định ═══════════════════
        │                                                            │
        │  iOS ── attestKey(keyId, clientDataHash: SHA256(csr)) ─────►│
        │         ◄── Apple trả attestation object, ký xác nhận:     │
        │             • key này sinh ra trong Secure Enclave THẬT    │
        │             • của đúng app <TeamID>.<BundleID>             │
        │             • trên máy Apple chính hãng                    │
        │             • gắn với đúng SHA256(csr) của mình            │
        │             kèm cert chain lên Apple App Attest Root CA    │
        │                                                            │
        │  Android ─① KeyStore.getCertificateChain(alias)            │
        │            ◄── Google đã ký sẵn lúc sinh key: chain X.509  │
        │                lên Google Hardware Attestation Root,       │
        │                bên trong ghi rõ:                           │
        │                • attestation challenge = SHA256(csr)       │
        │                • security level: StrongBox / TEE / Software│
        │                • package name + APK signing cert digest    │
        │                • Verified Boot state, bootloader locked?   │
        │           ② requestIntegrityToken(SHA256(csr)) ───────────►│
        │            ◄── Google ký token xác nhận:                   │
        │                • app do Play phát hành (PLAY_RECOGNIZED)   │
        │                • máy không root, không emulator            │
        │                  (MEETS_DEVICE_INTEGRITY)                  │
        │                                 │                          │
  ─ B4 ─ Ký CSR bằng chính private key vừa tạo (proof-of-possession)
        │                                 │                          │
        │── POST /v1/enroll ─────────────►│                          │
        │   {csr, self_sig, attestation}  │                          │
        │                                 │ ① verify cert chain lên  │
        │                                 │    Root CA Apple/Google  │
        │                                 │ ② challenge trong        │
        │                                 │    attestation == nonce  │
        │                                 │    ở B1  → chống replay  │
        │                                 │ ③ public key Apple/Google│
        │                                 │    đưa ra == pubkey CSR  │
        │                                 │ ④ bundle ID / package    │
        │                                 │    name + signing digest │
        │                                 │    khớp cấu hình         │
        │                                 │ ⑤ security level + Play  │
        │                                 │    Integrity → trust lvl │
        │                                 │ ⑥ verify self_sig        │
        │                                 │                          │
        │◄── Device Certificate ──────────│ ✅ đủ hết → ký cert bằng │
        │    TTL 24h, chứa device_id +    │    CA private key (KMS)  │
        │    trust level + security level │                          │


        ┌──────────── CHẠY THẬT (mỗi request) ────────────┐

   Mobile App              BotGuard (Gateway)          Backend của khách
        │                          │                            │
        │─ request + cert +        │                            │
        │  chữ ký lên request ────►│                            │
        │                          │ verify cert (CA của mình)  │
        │                          │ verify chữ ký lên request  │
        │                          │ chống replay (nonce+TTL)   │
        │                          │ áp policy / rate-limit     │
        │                          │                            │
        │                          │─ forward request ─────────►│
        │                          │  + X-Device-Id             │
        │                          │  + X-Device-Trust: high    │
        │                          │  + X-Attested: true        │
        │                          │                            │
        │◄─────────── response ────┤◄───────────────────────────│
```

## Bước 3 — Apple/Google ký cái gì, và nó chứng minh điều gì

Đây là thứ khiến toàn bộ hệ thống đứng vững. Không có bước này thì bất kỳ ai cũng tự tạo keypair rồi xin cert được.

| | **iOS — App Attest** | **Android — Key Attestation** | **Android — Play Integrity** |
|---|---|---|---|
| Ai ký | Apple | Google (ký sẵn trong chip lúc xuất xưởng) | Google (server, realtime) |
| Neo tin cậy | Apple App Attest Root CA | Google Hardware Attestation Root | Chữ ký của Google |
| Chứng minh **key thật** | ✅ key sinh trong Secure Enclave | ✅ key sinh trong StrongBox/TEE, ghi rõ mức nào | — |
| Chứng minh **app thật** | ✅ đúng `TeamID.BundleID` | ✅ package name + APK signing cert digest | ✅ `PLAY_RECOGNIZED` |
| Chứng minh **máy sạch** | ⚠️ gián tiếp (máy Apple chính hãng) | ✅ Verified Boot + bootloader locked | ✅ `MEETS_DEVICE_INTEGRITY` (không root, không emulator) |
| Gắn vào challenge của mình | ✅ qua `clientDataHash` | ✅ qua `attestationChallenge` | ✅ qua `requestHash` |

**Vì sao cả 3 đều phải bind vào `SHA256(csr)`:** nếu không bind, attacker chỉ cần lấy attestation hợp lệ của một thiết bị thật bất kỳ (mua 1 máy, dump 1 lần) rồi gắn vào CSR của mình. Bind vào CSR + nonce do server sinh làm cho mỗi attestation chỉ dùng được đúng một lần, cho đúng một khoá.

**Khác CSR đời thật một chỗ quan trọng:** public key **không phải do app tự khai** trong CSR. Nó do chính Apple/Google đưa ra bên trong attestation (iOS: trong `authData`; Android: trong leaf certificate). Server lấy pubkey từ đó và đối chiếu với CSR. Nhờ vậy không có khe hở "app khai một key nhưng attest một key khác".

> ⚠️ **Một khác biệt iOS vs Android cần chốt trước khi code.**
> Android cho phép app tự sinh key rồi Google attest đúng cái key đó — khớp hoàn toàn với mô hình CSR.
> iOS thì App Attest **tự sinh key của nó** và key đó chỉ ký được qua `generateAssertion()`, không ký ECDSA thô được. Nên có 2 lựa chọn:
> - **(A)** Dùng luôn key App Attest làm khoá định danh → không có khe hở giữa "key được attest" và "key ký request", lại được thêm sign counter miễn phí để phát hiện clone. Đổi lại gateway phải verify 2 định dạng chữ ký khác nhau.
> - **(B)** Sinh key riêng trong Secure Enclave qua Keychain, App Attest chỉ dùng để attest cái CSR chứa key đó → ký request đồng nhất ECDSA cả 2 nền tảng, nhưng có khe hở nhỏ: Apple không xác nhận key trong CSR nằm trong Secure Enclave.
>
> Tôi nghiêng về **(A)**. Đã ghi thành Q11 trong [docs/00-scope.md](docs/00-scope.md).

## Ý tưởng cốt lõi

1. **Thiết bị có danh tính mật mã học.** Keypair sinh trong phần cứng, private key không bao giờ rời chip.
2. **Attestation của Apple/Google chỉ dùng một lần lúc cấp chứng chỉ**, không dùng mỗi request → nhanh, không tốn quota.
3. **Chứng chỉ ngắn hạn** thay cho revocation list. Hết hạn thì gia hạn, gia hạn thì attest lại → máy bị root sau khi đăng ký sẽ rớt ở lần gia hạn.
4. **Gateway verify stateless** bằng public key của CA → scale ngang thoải mái, không query DB mỗi request.
5. **Backend của khách không phải sửa gì** ngoài việc đọc thêm vài HTTP header. Giống hệt cách API Gateway của AWS bơm `x-amzn-*` vào request.

## Điểm cần đọc kỹ

| Doc | Nội dung |
|---|---|
| [docs/00-scope.md](docs/00-scope.md) | Bài toán, phạm vi, quyết định thiết kế cần chốt |

Sau khi duyệt scope mới viết tiếp: kiến trúc chi tiết, protocol/API, spec verify Apple + Google, thiết kế Go, SDK iOS/Android/Flutter, threat model, vận hành.
