# Day 1 · ASVS V3 Web Frontend + cấu hình và xử lý lỗi

**Thời lượng:** khoảng 3,5 giờ
**Chapter ASVS:** V3 Web Frontend Security · V6.3 Authentication · V9.2 Tokens · V11.4 Hashing · V13.4 Configuration · V16.5 Error Handling
**Cuối ngày bạn sẽ:** audit app ShopLite theo ASVS Level 1 và Level 2, mỗi yêu cầu có kết luận Pass/Fail kèm bằng chứng trong [checklist.md](checklist.md).

---

## 1. Chuẩn bị (15 phút)

```bash
cd lab
node server.js
```
- ShopLite: http://localhost:3000 (tài khoản `alice / alice123`)
- Trang của attacker: http://localhost:4000

Burp: **Proxy → Intercept → Open browser**, rồi mở `http://127.0.0.1.nip.io:3000` để request đi qua proxy.

---

## 2. Lý thuyết (60 phút)

Đọc các mục ASVS dưới đây trên [OWASP/ASVS 5.0](https://github.com/OWASP/ASVS/tree/master/5.0/en). Với mỗi mục, tự trả lời: *yêu cầu này chặn loại tấn công nào?*

| Chapter | File | Đọc mục |
|---|---|---|
| V3 Web Frontend Security | [0x12-V3-Web-Frontend-Security.md](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x12-V3-Web-Frontend-Security.md) | 3.3 Cookie Setup, 3.4 Browser Security Mechanism Headers |
| V6 Authentication | [0x15-V6-Authentication.md](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x15-V6-Authentication.md) | 6.3 General Authentication Security |
| V9 Self-contained Tokens | [0x18-V9-Self-contained-Tokens.md](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x18-V9-Self-contained-Tokens.md) | 9.1, 9.2 |
| V11 Cryptography | [0x20-V11-Cryptography.md](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x20-V11-Cryptography.md) | 11.4 Hashing |
| V13 Configuration | [0x22-V13-Configuration.md](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x22-V13-Configuration.md) | 13.4 Unintended Information Leakage |
| V16 Logging & Error Handling | [0x25-V16-Security-Logging-and-Error-Handling.md](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md) | 16.5 Error Handling |

Đọc thêm để hiểu cơ chế: [MDN: Cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies) · [MDN: Same-origin policy](https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy) · [PortSwigger: CORS](https://portswigger.net/web-security/cors)

---

## 3. Audit ShopLite theo ASVS (90 phút)

Tự kiểm tra, **đừng đọc `server.js` hay `check.js`**. Với mỗi yêu cầu, ghi **Pass/Fail và bằng chứng** (lệnh đã chạy, header hoặc response thấy được) vào [checklist.md](checklist.md).

### Level 1: mức tối thiểu

| Mã | Yêu cầu | Cách kiểm tra |
|---|---|---|
| **3.3.1** | Cookie có `Secure` (hoặc tiền tố `__Host-`/`__Secure-`) | Đăng nhập, xem `Set-Cookie` trong Burp HTTP history |
| **3.4.1** | Có `Strict-Transport-Security` | `curl -sI http://localhost:3000/`. Lab chạy HTTP nên ghi **N/A**, nhưng giải thích vì sao production bắt buộc phải có |
| **3.4.2** | CORS `Access-Control-Allow-Origin` cố định hoặc theo allowlist | `curl -sI http://localhost:3000/api/me -H "Origin: https://evil.example"`. Sau đó đăng nhập ở :3000 rồi mở http://localhost:4000 |
| **6.3.1** | Chống brute force / credential stuffing | Gửi `POST /api/login` sai mật khẩu 10 lần trong Repeater hoặc Intruder |
| **9.2.1** | Token có hạn (`exp`) và hạn được kiểm tra | Decode cookie `sid` bằng Burp Decoder hoặc jwt.io |
| **11.4.1** | Không dùng hàm hash bị cấm như MD5 | Trong payload token có gì giống hash mật khẩu không? Hash dài bao nhiêu ký tự? |

### Level 2: mức khuyến nghị cho app thật

| Mã | Yêu cầu | Cách kiểm tra |
|---|---|---|
| **3.3.2** | Cookie có `SameSite` phù hợp mục đích | `Set-Cookie` |
| **3.3.3** | Cookie dùng tiền tố `__Host-` | Tên cookie |
| **3.3.4** | Cookie phiên có `HttpOnly` | `Set-Cookie`. Thử `document.cookie` trong DevTools Console |
| **3.4.3** | Có CSP với `object-src 'none'` và `base-uri 'none'` | `curl -sI` |
| **3.4.4** | `X-Content-Type-Options: nosniff` | `curl -sI` |
| **3.4.5** | Có `Referrer-Policy` | `curl -sI` |
| **3.4.6** | CSP có `frame-ancestors` | `curl -sI` |
| **11.4.2** | Mật khẩu hash bằng KDF chậm (argon2id, scrypt, bcrypt, PBKDF2) | Suy ra từ 11.4.1 |
| **13.4.2** | Tắt debug ở production | Đọc http://localhost:3000/app.js, dev có để quên gì không? |
| **16.5.1** | Lỗi bất ngờ trả thông báo chung, không lộ stack trace | `curl http://localhost:3000/api/products?id=abc` |

### Bonus: Level 3 và ngoài ASVS

| Mã | Yêu cầu | Gợi ý |
|---|---|---|
| 13.4.6 (L3) | Không lộ version backend | Header `Server`, `X-Powered-By` |
| 6.3.8 (L3) | Không đoán được user tồn tại qua thông báo lỗi | So sánh lỗi khi dùng user `nobody` và khi dùng `alice` với sai mật khẩu |
| (ngoài ASVS) | Token không chứa dữ liệu nhạy cảm | Payload có API key không? |

---

## 4. So sánh với bản đã sửa (30 phút)

```bash
SECURE=1 node server.js          # bash / Git Bash
$env:SECURE=1; node server.js    # PowerShell
```
1. Lặp lại các bước kiểm tra. Ghi kết quả vào cột "Sau khi sửa" trong checklist.
2. Mở `server.js`. Mỗi chỗ sửa đều có comment ghi mã ASVS, ví dụ `// 3.4.2 (L1) allowlist`.
3. Chạy đáp án và so với checklist của bạn:
   ```bash
   node check.js
   ```

---

## 5. Áp dụng vào dự án thật (15 phút)

Chạy cùng các lệnh kiểm tra trên một app bạn đang làm (môi trường dev/staging):
```bash
curl -sI https://<app-cua-ban>/
curl -sI https://<app-cua-ban>/api/<endpoint> -H "Origin: https://evil.example"
```
Ghi 3 yêu cầu L1/L2 mà app của bạn đang Fail vào cuối checklist.md.

---

## Tự kiểm tra cuối ngày

- [ ] Giải thích được L1 và L2 khác nhau thế nào, app của bạn nên đạt level nào
- [ ] Hoàn thành checklist L1 (6 mục) và L2 (10 mục), mỗi mục có bằng chứng
- [ ] Giải thích được vì sao trang ở `localhost:4000` đọc được dữ liệu của alice (3.4.2)
- [ ] Nêu được tác dụng của `Secure`, `HttpOnly`, `SameSite`, `__Host-`
- [ ] Đúng ít nhất 12/14 mục L1+L2 mà `check.js` chấm (3.4.1 và 11.4.2 tự đối chiếu)
- [ ] Có 3 mục Fail của dự án thật
