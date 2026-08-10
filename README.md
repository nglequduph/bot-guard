# bot-guard

Microservice **độc lập** đóng 2 vai: **CA cấp chứng chỉ cho thiết bị** + **API Gateway verify chữ ký rồi forward request vào backend của khách**.

Mục tiêu duy nhất: đảm bảo request đi vào backend đến từ **máy thật, app chính chủ chưa bị sửa** — và cho backend biết **thiết bị nào** đang gọi.

## Trạng thái

🟡 **DESIGN** — chưa có dòng code nào. Đang chốt scope.

Đây là tài liệu **ý tưởng**. Chi tiết kỹ thuật nằm trong [docs/](docs/).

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
        ┌──────────── ĐĂNG KÝ (1 lần / thiết bị) ────────────┐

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
        │  chữ ký lên request ────►│                            │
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

## Nó KHÔNG giải quyết gì

Quan trọng ngang phần trên. Ba ảo tưởng cần tránh:

- **Không phải chống root đồng đều trên mọi nền tảng.** Android biết được bootloader có khoá không và máy có root không. iOS thì **mù với jailbreak** — chứng thực của Apple chỉ nói "khoá nằm trong chip máy Apple thật, đúng app", không nói gì về jailbreak. Huawei cũng không cho biết trạng thái bootloader. Trust level phải phản ánh đúng chênh lệch này, đừng gộp làm một.

- **Không chặn được device farm máy thật.** Đây là bài toán kinh tế, không phải bài toán tuyệt đối: mục tiêu là giết đường tấn công rẻ-và-scale, ép attacker vào chi phí phần cứng thật. Rủi ro tồn dư chấp nhận được.

- **Không thay thế lớp định danh người dùng.** Attestation trả lời *"request từ app thật trên máy thật"*, không trả lời *"người thật, duy nhất"*. Backend khách vẫn cần eKYC/SĐT + rate-limit theo người.

Thêm một non-goal: **không đưa bất kỳ logic quyết định nào vào app.** App chỉ vận chuyển. Mọi phán quyết nằm ở server.

## Doc

| Doc | Nội dung |
|---|---|
| [docs/00-scope.md](docs/00-scope.md) | Phạm vi, hai luồng, quyết định thiết kế cần chốt |
| [docs/01-platform-feasibility.md](docs/01-platform-feasibility.md) | Điều tra khả thi iOS/Android/Huawei — API, ràng buộc, cái làm được và không làm được |

Sau khi duyệt scope mới viết tiếp: kiến trúc chi tiết, protocol/API, spec verify từng nền tảng, thiết kế Go, SDK iOS/Android/Flutter, threat model, vận hành.
