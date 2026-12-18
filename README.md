# Server Pusat Seliho Kayo

Backend Node.js tanpa dependensi eksternal (butuh **Node >= 22.5** untuk `node:sqlite`).

## Menjalankan

```bash
cd server
cp .env.example .env   # isi AUTH_SECRET (wajib) dan kredensial layanan
npm start              # default http://localhost:8787
```

Di aplikasi: **Profil → Pengaturan → Server & Layanan**, isi alamat server (contoh `https://api.domainanda.id`), lalu **Simpan & Uji Koneksi**.

## Status layanan (jujur, dibaca dari `GET /api/config`)

| Layanan | Syarat aktif | Jika belum diset |
|---|---|---|
| Login/daftar & sesi (scrypt + token HMAC) | `AUTH_SECRET` | server tidak mau start |
| OTP email + lupa password | `RESEND_API_KEY`, `EMAIL_FROM` | `POST /api/auth/otp/request` menjawab `503 email_not_configured` |
| QRIS resmi (Midtrans Core `payment_type=qris`) | `MIDTRANS_SERVER_KEY`, `MIDTRANS_CLIENT_KEY`, `MIDTRANS_IS_PRODUCTION` | `POST /api/payments/qris` menjawab `503 qris_not_configured`; opsi QRIS di aplikasi berlabel "Belum aktif" |
| Webhook status pembayaran | server publik + set URL di dashboard Midtrans: `https://<domain>/api/payments/midtrans/webhook` | status QRIS tidak berubah ke Berhasil |
| OTP SMS (verifikasi nomor HP terpisah) | `SMS_API_URL`, `SMS_API_KEY` | `POST /api/auth/phone/otp/request` menjawab `503 sms_not_configured` |
| Notifikasi push FCM | `FIREBASE_SERVICE_ACCOUNT` | `POST /api/push/send` menjawab `503 push_not_configured`; token tetap tersimpan |
| Refund QRIS otomatis (Midtrans) | `MIDTRANS_SERVER_KEY`, `MIDTRANS_CLIENT_KEY` | `POST /api/payments/refund` untuk QRIS menjawab `503 refund_not_configured`; refund transfer/COD diverifikasi manual oleh admin |
| Sinkronisasi snapshot multiperangkat | `AUTH_SECRET` + alamat server diisi di aplikasi | aplikasi berjalan mode lokal di perangkat |
| Penyimpanan foto server | `AUTH_SECRET` + alamat server | foto base64 diunggah otomatis ke `/uploads` saat sinkronisasi |
| Akun admin awal | `ADMIN_EMAIL`, `ADMIN_PASSWORD` (min. 8 karakter), opsional `ADMIN_PHONE` | tidak ada akun admin yang dibuat otomatis |

## Endpoint

- `GET /api/health`, `GET /api/config`
- `POST /api/auth/register` `{name,email,phone,kecamatan,password}`
- `POST /api/auth/login` `{identifier,password}` (email atau HP; 5x gagal → kunci 15 menit)
- `GET /api/auth/me` (Bearer token)
- `POST /api/auth/otp/request` `{email,purpose:'verify'|'reset'}`
- `POST /api/auth/otp/verify` `{email,purpose,code}`
- `POST /api/auth/phone/otp/request` (Bearer) `{phone}` dan `POST /api/auth/phone/otp/verify` (Bearer) `{phone,code}`
- `POST /api/auth/password/reset` `{email,code,password}`
- `POST /api/payments/qris` (Bearer) `{orderId,amount}` → QR asli + batas waktu + ID transaksi
- `GET /api/payments/qris/:orderId/status` (Bearer) → status yang hanya diubah webhook
- `POST /api/payments/midtrans/webhook` → verifikasi SHA512(`order_id+status_code+gross_amount+ServerKey`), idempoten
- `POST /api/payments/refund` (Bearer) `{orderId,amount,reason}` → refund QRIS via Midtrans; `503` bila belum dikonfigurasi
- `GET/PUT /api/sync/state` (Bearer) → snapshot state aplikasi dengan `rev`; server memeriksa otorisasi perubahan (peran admin, verifikasi kontak, kepemilikan toko) dan menyaring `passwordHash`
- `POST /api/uploads` (Bearer) `{dataUrl}` → URL foto (gambar divalidasi & dibatasi ukuran); `GET /uploads/<file>`
- `POST /api/push/register` (Bearer) `{token,platform}`; `POST /api/push/send` (Bearer) `{userId,title,body,link,type}`

## Catatan keamanan

- Password disimpan sebagai hash **scrypt + salt** (bukan plaintext).
- Token sesi ditandatangani HMAC-SHA256, berlaku 30 hari.
- OTP disimpan sebagai hash SHA-256, berlaku 10 menit, maksimal 5 percobaan, jeda kirim 60 detik.
- Webhook menolak signature yang tidak cocok dan tidak menimpa status final.
- Aplikasi tidak pernah menandai QRIS berhasil dari klaim pengguna; hanya webhook yang mengubah status menjadi Berhasil.

## Sinkronisasi & autentikasi

- Bila alamat server diisi di **Pengaturan → Server & Layanan**, login/daftar diverifikasi server (`/api/auth/login|register`), perubahan data dikirim ke `/api/sync/state` (debounce 700 ms + polling 8 detik), dan foto base64 diunggah otomatis ke `/uploads`. Status sinkronisasi tampil di Pengaturan.
- Tanpa alamat server, aplikasi berjalan dalam mode lokal (data di perangkat) dan menampilkan status itu dengan jujur. Build produksi mulai kosong tanpa akun atau data contoh; data contoh hanya ada di mode pengembangan (`DEV` atau `VITE_SEED_DEMO=true`).
- Peran, status akun, verifikasi email/HP, dan refund tidak dipercaya dari perangkat: server memeriksa setiap perubahan snapshot dan endpoint sensitif memakai token Bearer.

## Batasan integrasi saat ini

- Kredensial Midtrans, Resend, SMS, dan Firebase belum tersedia saat audit. Karena itu QRIS, OTP email, OTP SMS, push FCM, dan refund QRIS otomatis berstatus **belum aktif** (jujur ditampilkan di aplikasi) sampai kredensial diisi di `.env` server. Sinkronisasi snapshot, unggah foto, login server, verifikasi transfer manual, dan refund manual oleh admin sudah berfungsi tanpa kredensial pihak ketiga.
- Backend harus di-deploy ke URL HTTPS publik, lalu alamat itu diisi di Pengaturan agar fitur multiperangkat aktif di APK.
