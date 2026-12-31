# 🛡️ QR Guardian

**Check a QR code or link before you open it.**

QR codes are everywhere — on tables, posters, parking meters and packages. Attackers know it too. A fake QR code can send you to a page that looks like your bank, PayPal or Israel Post, and steal your password before you notice.

QR Guardian checks the link first and warns you about phishing signs, with a clear risk score from **0 to 100**.

## ▶️ Try it live

**https://qr-guardian.streamlit.app/**

Works from your phone. No installation, no account. Hebrew, Arabic and English.

## ✨ Features

- 📷 Scan a QR code with your phone camera
- 🖼️ Upload a QR image, or paste a link directly
- 🎯 Risk score 0–100 with a clear verdict: likely safe, suspicious, or dangerous
- 🎭 Fake brand detection (PayPal, banks, Israel Post and more), including look-alike domains
- 🔗 Shortened-link, raw-IP, `@`-trick and punycode detection
- 🌐 Live checks: DNS, domain age, redirects, page content, SSL certificate
- 📱 All QR types: links, WiFi, phone, SMS, email, location, contacts, crypto payments
- 🌍 Hebrew, Arabic and English interface

## 🎬 Demo

Video: https://youtu.be/MAWXRmHUa-4

## 🚀 Run it yourself

pip install -r requirements.txt
streamlit run app.py

Or from the terminal:

python project.py demo_qr.png
python project.py "https://www.paypal.com"

## 🧪 Tests

pytest test_project.py -v

## 🎓 About

Built by **Muhammad Heikel**, a penetration testing student from Jerusalem, as the final project for Harvard's **CS50P — Introduction to Programming with Python** (completed December 2026).

Certificate: https://cs50.harvard.edu/certificates/318bd027-0332-4e56-a615-c39c369583da

## ⚠️ Disclaimer

QR Guardian helps you spot phishing signs, but no tool can guarantee a link is safe. A low score is not a promise. Always stay alert, and never enter passwords or payment details on a page you do not fully trust.

## 📄 License

MIT — see [LICENSE](LICENSE).
