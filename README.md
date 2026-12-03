# Security 7 ngày theo OWASP ASVS 5.0 (Level 1 & 2)

Học security bằng cách **audit một app theo chuẩn OWASP ASVS 5.0**. Mỗi ngày phủ một nhóm chapter của ASVS. Lab của mỗi ngày là một app cố ý vi phạm các yêu cầu Level 1 và Level 2. Nhiệm vụ của bạn là tìm lỗi, ghi bằng chứng vào checklist, rồi so với bản đã sửa.

## ASVS là gì, Level 1 và 2 khác gì

[OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) (Application Security Verification Standard) là danh sách yêu cầu bảo mật dùng để thiết kế, review và kiểm thử app. Mỗi yêu cầu có mã dạng `chapter.section.số`, ví dụ `3.3.1`, và một level:

| Level | Dành cho | Ý nghĩa |
|---|---|---|
| **L1** | Mọi app | Mức tối thiểu. Lỗi ở đây thường dễ khai thác từ bên ngoài. |
| **L2** | App có dữ liệu nhạy cảm, phần lớn app doanh nghiệp | Mức khuyến nghị cho hầu hết sản phẩm thật. Bao gồm cả L1. |
| L3 | App quan trọng (ngân hàng, y tế, hạ tầng) | Ngoài phạm vi 7 ngày, chỉ nhắc khi có liên quan. |

Mã yêu cầu trong khóa học này lấy từ ASVS 5.0 trên repo [OWASP/ASVS](https://github.com/OWASP/ASVS/tree/master/5.0/en).

## Lộ trình

| Ngày | Folder | Chapter ASVS | Trọng tâm |
|---|---|---|---|
| 1 | [day-01-asvs-frontend-config](day-01-asvs-frontend-config/README.md) | V3 Web Frontend, V6.3, V11.4, V13.4, V16.5 | Header, cookie, CORS, cấu hình, lỗi, brute force |
| 2 | _sắp có_ | V1 Encoding & Sanitization, V2 Validation | Injection, XSS |
| 3 | _sắp có_ | V6 Authentication, V7 Session, V8 Authorization, V9 Tokens | Đăng nhập, phiên, phân quyền, IDOR, JWT |
| 4 | _sắp có_ | V4 API, V5 File Handling, V12 Secure Communication | API, mass assignment, SSRF, upload, TLS |
| 5 | _sắp có_ | V13 Configuration, V15 Secure Coding & Architecture | Secret, dependency, CI/CD |
| 6 | _sắp có_ | Ngoài ASVS: OWASP Top 10 for LLM Apps | Prompt injection, AI agent, code do AI sinh |
| 7 | _sắp có_ | V14 Data Protection, V16 Logging | Logging, phát hiện tấn công, audit ASVS L1 cho dự án thật |

## Cấu trúc mỗi ngày

```
day-0X-.../
  README.md       bài học: lý thuyết + bài tập theo từng mã ASVS
  checklist.md    bảng audit ASVS: Pass / Fail / bằng chứng (bạn điền)
  lab/
    server.js     app cố ý có lỗi; SECURE=1 để chạy bản đã sửa
    check.js      đáp án, chạy sau khi tự làm
```

## Yêu cầu

- Node.js 18 trở lên (lab không cần `npm install`)
- [Burp Suite Community](https://portswigger.net/burp/communitydownload)
- Docker (tùy chọn, cho các lab mở rộng)
