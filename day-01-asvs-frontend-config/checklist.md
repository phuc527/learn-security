# Day 1 · ASVS Audit Checklist: ShopLite

**Phiên bản chuẩn:** OWASP ASVS 5.0 · **Mục tiêu:** Level 2
**Người audit:** · **Ngày:**

Cách ghi: **Pass** / **Fail** / **N/A**. Cột *Bằng chứng* ghi lệnh đã chạy và kết quả thấy được (header, response, ảnh Burp).

## Level 1

| Mã | Yêu cầu | Kết quả | Bằng chứng | Sau khi sửa (SECURE=1) |
|---|---|---|---|---|
| 3.3.1 | Cookie có `Secure` / tiền tố `__Host-` hoặc `__Secure-` | | | |
| 3.4.1 | Có `Strict-Transport-Security` (max-age ≥ 1 năm) | | | |
| 3.4.2 | CORS Allow-Origin cố định hoặc theo allowlist | | | |
| 6.3.1 | Chống brute force / credential stuffing | | | |
| 9.2.1 | Token có `exp` và được kiểm tra | | | |
| 11.4.1 | Không dùng hàm hash bị cấm (MD5…) | | | |

## Level 2

| Mã | Yêu cầu | Kết quả | Bằng chứng | Sau khi sửa (SECURE=1) |
|---|---|---|---|---|
| 3.3.2 | Cookie có `SameSite` phù hợp | | | |
| 3.3.3 | Cookie dùng tiền tố `__Host-` | | | |
| 3.3.4 | Cookie phiên có `HttpOnly` | | | |
| 3.4.3 | CSP có `object-src 'none'`, `base-uri 'none'` | | | |
| 3.4.4 | `X-Content-Type-Options: nosniff` | | | |
| 3.4.5 | Có `Referrer-Policy` | | | |
| 3.4.6 | CSP có `frame-ancestors` | | | |
| 11.4.2 | Mật khẩu hash bằng KDF chậm | | | |
| 13.4.2 | Tắt debug ở production | | | |
| 16.5.1 | Lỗi trả thông báo chung, không lộ stack trace | | | |

## Bonus

| Mã | Yêu cầu | Kết quả | Bằng chứng |
|---|---|---|---|
| 13.4.6 (L3) | Không lộ version backend | | |
| 6.3.8 (L3) | Không đoán được username qua lỗi | | |
| ngoài ASVS | Token không chứa dữ liệu nhạy cảm | | |

## Tổng kết

- L1 đạt: __ / 6 · L2 đạt: __ / 10
- ShopLite có đạt ASVS Level 1 không? Vì sao?
- 3 lỗi nguy hiểm nhất, theo thứ tự cần sửa:
  1.
  2.
  3.

## Dự án thật của tôi

| Mã | Kết quả | Bằng chứng | Kế hoạch sửa |
|---|---|---|---|
| | | | |
| | | | |
| | | | |
