# CLAUDE.md

Quy tắc viết doc cho repo này. Áp cho mọi file `.md`.

Repo này là doc-only: không có code, mọi thứ là thiết kế để bàn.

## Năm nguyên tắc

1. **Một file < 500 dòng.** Quá thì tách, không cắt nội dung.
2. **Vẽ được thì vẽ.** Diagram và bảng thay cho đoạn văn.
3. **Giải thích cực ngắn.** Một câu nói được thì đừng viết ba. Không mở bài, không tổng kết.
4. **Một thiết kế duy nhất.** Doc mô tả trạng thái hiện tại, không kể lịch sử.
5. **Thuật ngữ giữ tiếng Anh**, diễn giải bằng tiếng Việt.

## Chọn hình thức

| Muốn nói | Dùng |
|---|---|
| Luồng, thứ tự, ai gọi ai | sequence diagram ASCII |
| So sánh nhiều chiều | bảng |
| Danh sách điều kiện | bảng, không phải bullet lồng nhau |
| Lý do một quyết định | 1–3 câu, đặt ngay dưới quyết định đó |
| Cảnh báo | **bold** một dòng |
| Định dạng dữ liệu | code block |

Đừng viết đoạn văn khi bảng nói được. Đừng viết bullet khi một câu nói được.

## Diagram

Sequence diagram ba bên — lifeline cố định ở **cột 8 / 53 / 78**:

```
   Bên trái                                    Bên giữa                Bên phải
        │                                            │                        │
   A1   │── gọi ────────────────────────────────────►│                        │
        │◄── trả về ─────────────────────────────────│                        │
        │                                            │                        │
   A2   │──┐ việc chạy ngay trong máy                │                        │
        │◄─┘ dòng hai của cùng việc đó               │                        │
        │                                            │                        │
   A3   │── gọi thẳng ra ngoài ─────────────────────────────────────────────►│
        │                                            │── bên giữa gọi ra ───►│
```

**Ba luật, cả ba đều từ lỗi đã mắc:**

1. **Thao tác cục bộ vẽ bằng self-loop `──┐ / ◄─┘`, giữ nguyên lifeline các bên khác.** Kéo ngang xoá mất lifeline thì người đọc tưởng ba bên cùng làm.
2. **Lời gọi mạng phải là mũi tên.** Viết thành chữ trong cột là giấu mất một round-trip — kể cả khi bên gọi là server của mình.
3. **Thao tác không ra mạng thì không được có mũi tên ra ngoài.** Vẽ ngược lại là sai về bản chất, không phải sai thẩm mỹ.

Còn lại:

- Đánh số bước theo nền tảng: `A1…An` cho Android, `I1…In` cho iOS.
- `✅ ❌ ⚠️` chiếm **2 cột** khi căn lề. Sinh bằng script rồi assert, đừng đếm tay.
- Không dùng box hở bụng kiểu `┌── TIÊU ĐỀ ──┐`. Dùng heading markdown.
- Vẽ xong rà lại từng mũi tên: **ai gọi, ai ký, có ra mạng không.** Diagram sai tệ hơn không có diagram.

## Khi nào tách file

- File chạm 500 dòng.
- Hai chủ đề độc lập nhau.
- Một phần chỉ đúng cho một nền tảng.

Đặt tên `docs/NN-chu-de.md`, thêm một dòng vào bảng §Doc của README.

Nội dung trùng nhau giữa hai file thì **giữ một chỗ, chỗ kia link sang** — kèm số mục, ví dụ `[docs/01 §3.1](docs/01-platform-feasibility.md)`.

## Thuật ngữ

Giữ nguyên tiếng Anh: enroll, renew, revoke, attestation, freshness, transient/permanent, canonical string, background, identity/identifier, hard-block, raw ECDSA, hardware-backed key, state machine, backoff.

Dịch ra chỉ tổ khó tra cứu. Chỉ tiếng Việt phần diễn giải.

Danh sách đầy đủ ở [README §Thuật ngữ](README.md).

## Cấm

| | Thay bằng |
|---|---|
| "Trong phần này chúng ta sẽ…" | vào thẳng nội dung |
| "Như đã đề cập ở trên…" | link tới mục đó |
| "Bản trước", "trước đây", "đã đổi thành" | mô tả trạng thái hiện tại |
| Lặp nội dung file khác | link |
| Emoji trang trí | không dùng. `✅ ❌ ⚠️` chỉ làm dấu trạng thái trong bảng |
| Đoạn văn ba câu giải thích một bảng | một câu, hoặc bỏ |

## Chỗ chưa chốt

Ghi thẳng vào doc, đừng giấu. Dùng `⚠️` + link tới câu hỏi tương ứng (`Q3`, `A7`…), và nếu là ô trong diagram thì để `???` cho thấy nó là lỗ chứ không phải quên.
