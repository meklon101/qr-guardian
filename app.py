"""QR Guardian web panel.

Run with: streamlit run app.py
"""

import base64
import os

import cv2
import numpy as np
import streamlit as st
import streamlit.components.v1 as components

rear_camera = components.declare_component(
    "rear_camera",
    path=os.path.join(os.path.dirname(__file__), "camera_component"),
)

from project import (
    analyze_content,
    calculate_risk_score,
    check_online,
    verdict,
)

TEXT = {
    "English": {
        "subtitle": "Check the QR code before you open it — and spot fakes in time.",
        "camera": "Camera",
        "upload": "Upload image",
        "link": "Paste link",
        "take_photo": "Take a photo of the QR code",
        "choose_image": "Choose a QR image",
        "paste": "Paste a link or QR text",
        "live": "Live online checks",
        "check": "Check",
        "found": "QR code contains",
        "score": "Risk score",
        "no_qr": "No QR code found. Try a clearer photo.",
        "empty": "Add a photo, image or link first.",
        "safe": "LIKELY SAFE",
        "suspicious": "SUSPICIOUS",
        "dangerous": "DANGEROUS",
        "no_signs": "No phishing signs found.",
        "warning": "Do not enter passwords or payment details unless you trust this link.",
        "listen": "🔊 Listen to result",
        "big_text": "Big text",
    },
    "עברית": {
        "subtitle": "בודקים את קוד ה־⁦QR⁩ לפני שפותחים אותו, ומגלים זיופים בזמן.",
        "camera": "מצלמה",
        "upload": "העלאת תמונה",
        "link": "הדבקת קישור",
        "take_photo": "צלם את קוד ה־QR",
        "choose_image": "בחר תמונת QR",
        "paste": "הדבק קישור או טקסט QR",
        "live": "בדיקות חיות באינטרנט",
        "check": "בדוק",
        "found": "הקוד מכיל",
        "score": "ציון סיכון",
        "no_qr": "לא נמצא קוד QR. נסה תמונה ברורה יותר.",
        "empty": "הוסף קודם תמונה או קישור.",
        "safe": "כנראה בטוח",
        "suspicious": "חשוד",
        "dangerous": "מסוכן",
        "no_signs": "לא נמצאו סימני פישינג.",
        "warning": "אל תזין סיסמה או פרטי תשלום אם אינך סומך על הקישור.",
        "listen": "🔊 הקראת התוצאה",
        "big_text": "טקסט גדול",
    },
    "العربية": {
        "subtitle": "افحص رمز QR قبل فتحه — واكتشف التزييف في الوقت المناسب.",
        "camera": "الكاميرا",
        "upload": "رفع صورة",
        "link": "لصق رابط",
        "take_photo": "صوّر رمز QR",
        "choose_image": "اختر صورة QR",
        "paste": "الصق رابطًا أو نص QR",
        "live": "فحوصات مباشرة عبر الإنترنت",
        "check": "افحص",
        "found": "يحتوي الرمز على",
        "score": "درجة الخطر",
        "no_qr": "لم يتم العثور على رمز QR. جرّب صورة أوضح.",
        "empty": "أضف صورة أو رابطًا أولًا.",
        "safe": "آمن على الأرجح",
        "suspicious": "مشبوه",
        "dangerous": "خطير",
        "no_signs": "لم يتم العثور على علامات تصيّد.",
        "warning": "لا تدخل كلمة مرور أو بيانات دفع إذا لم تثق بالرابط.",
        "listen": "🔊 استمع إلى النتيجة",
        "big_text": "نص كبير",
    },
}


def decode_bytes(raw):
    """Decode QR text from raw image bytes."""
    data = np.frombuffer(raw, dtype=np.uint8)
    image = cv2.imdecode(data, cv2.IMREAD_COLOR)
    if image is None:
        return ""
    text, _, _ = cv2.QRCodeDetector().detectAndDecode(image)
    return text.strip()


def decode_image(uploaded_file):
    """Decode QR text from an uploaded or camera image."""
    data = np.frombuffer(uploaded_file.getvalue(), dtype=np.uint8)
    image = cv2.imdecode(data, cv2.IMREAD_COLOR)
    if image is None:
        return ""
    text, _, _ = cv2.QRCodeDetector().detectAndDecode(image)
    return text.strip()


FINDING_TITLES = {
    "עברית": {
        "No HTTPS encryption": "אין הצפנת HTTPS",
        "IP address instead of domain": "כתובת IP במקום דומיין",
        "@ trick in URL": "טריק @ בקישור",
        "Punycode domain": "דומיין Punycode מתחזה",
        "Shortened link": "קישור מקוצר מסתיר יעד",
        "Suspicious words in link": "מילים חשודות בקישור",
        "Many subdomains": "הרבה תת־דומיינים",
        "Risky domain ending": "סיומת דומיין מסוכנת",
        "Unusual port": "פורט לא רגיל",
        "Long or encoded link": "קישור ארוך או מקודד",
        "Messy domain name": "שם דומיין מבולגן",
        "Not a web link": "לא קישור לאתר",
    },
    "العربية": {
        "No HTTPS encryption": "لا يوجد تشفير HTTPS",
        "IP address instead of domain": "عنوان IP بدل النطاق",
        "@ trick in URL": "خدعة @ في الرابط",
        "Punycode domain": "نطاق Punycode متنكر",
        "Shortened link": "رابط مختصر يخفي الوجهة",
        "Suspicious words in link": "كلمات مشبوهة في الرابط",
        "Many subdomains": "نطاقات فرعية كثيرة",
        "Risky domain ending": "نهاية نطاق خطيرة",
        "Unusual port": "منفذ غير عادي",
        "Long or encoded link": "رابط طويل أو مشفر",
        "Messy domain name": "اسم نطاق فوضوي",
        "Not a web link": "ليس رابط موقع",
    },
}


def show_result(text, live, words, language="English"):
    findings = analyze_content(text)
    if live and text.lower().startswith(("http://", "https://")):
        with st.spinner("..."):
            findings.extend(check_online(text))

    score = calculate_risk_score(findings)
    result = verdict(score)
    label = {
        "LIKELY SAFE": words["safe"],
        "SUSPICIOUS": words["suspicious"],
        "DANGEROUS": words["dangerous"],
    }[result]

    st.write(f"**{words['found']}:** `{text}`")
    st.metric(words["score"], f"{score}/100")

    if result == "DANGEROUS":
        st.error(label)
    elif result == "SUSPICIOUS":
        st.warning(label)
    else:
        st.success(label)

    lang_code = {"עברית": "he-IL", "English": "en-US", "العربية": "ar-SA"}[language]
    speak_text = f"{label}. {words['score']}: {score} / 100."
    components.html(
        f"""
        <button onclick="speak()" style="width:100%;padding:12px;border:0;border-radius:12px;
        background:#123;color:#fff;font-size:17px;font-weight:700;cursor:pointer;">
        {words['listen']}</button>
        <script>
        function speak() {{
          const u = new SpeechSynthesisUtterance({speak_text!r});
          u.lang = "{lang_code}";
          speechSynthesis.cancel();
          speechSynthesis.speak(u);
        }}
        </script>
        """,
        height=55,
    )

    real_findings = [f for f in findings if f["severity"] != "info"]
    if not real_findings:
        st.write(words["no_signs"])

    icons = {"high": "🔴", "medium": "🟠", "low": "🟡", "info": "🔵"}
    for finding in findings:
        icon = icons.get(finding["severity"], "•")
        title = FINDING_TITLES.get(language, {}).get(finding["title"], finding["title"])
        st.write(f"{icon} **{title}**")
        st.caption(finding["detail"])

    st.info(words["warning"])


def main():
    st.set_page_config(page_title="QR Guardian", page_icon="🛡️")
    language = st.session_state.get("language", "English")
    words = TEXT[language]

    st.markdown(
        """
        <style>
        .stApp { background: linear-gradient(160deg, #eef6ff 0%, #ffffff 55%, #eafff3 100%); color: #123; }
        .stApp p, .stApp h1, .stApp label, .stApp span { color: #123 !important; }
        h1 { font-size: 2.6rem !important; letter-spacing: .5px; }
        .block-container { max-width: 720px; padding-top: 2rem; }
        .stButton > button {
            width: 100%; padding: 0.8rem; font-size: 1.15rem; font-weight: 700;
            border-radius: 14px; background: #1a9e54; color: white; border: 0;
        }
        .stButton > button:hover { background: #22c063; color: white; }
        [data-testid="stMetricValue"] { font-size: 2.4rem; }
        #MainMenu, footer { visibility: hidden; }
        </style>
        """,
        unsafe_allow_html=True,
    )
    col1, col2, col3 = st.columns([1, 1, 1])
    with col2:
        st.image("logo.png", width=130)
    st.markdown(
        "<h1 style='text-align:center; margin-top:0;'>🛡️ QR Guardian</h1>",
        unsafe_allow_html=True,
    )
    st.markdown(
        f"<p dir='auto' style='text-align:center; font-size:1.1rem;'>{words['subtitle']}</p>",
        unsafe_allow_html=True,
    )
    language = st.selectbox(
        "lang", ["English", "עברית", "العربية"],
        index=["English", "עברית", "العربية"].index(language),
        label_visibility="collapsed", key="language",
    )
    words = TEXT[language]
    live = st.toggle(words["live"], value=True)
    if st.toggle(words["big_text"], value=False):
        st.markdown(
            "<style>.stApp p, .stApp label, .stApp span, .stButton > button "
            "{ font-size: 1.35rem !important; }</style>",
            unsafe_allow_html=True,
        )

    camera_tab, upload_tab, link_tab = st.tabs(
        [words["camera"], words["upload"], words["link"]]
    )

    with camera_tab:
        st.write(words["take_photo"])
        photo_data = rear_camera(key="rear_camera")
        if photo_data:
            raw = base64.b64decode(photo_data.split(",", 1)[1])
            text = decode_bytes(raw)
            if text:
                show_result(text, live, words, language)
            else:
                st.error(words["no_qr"])

    with upload_tab:
        image = st.file_uploader(
            words["choose_image"], type=["png", "jpg", "jpeg", "bmp"]
        )
        if image and st.button(words["check"], key="check_upload"):
            text = decode_image(image)
            if text:
                show_result(text, live, words, language)
            else:
                st.error(words["no_qr"])

    with link_tab:
        link = st.text_input(words["paste"])
        if st.button(words["check"], key="check_link"):
            if link.strip():
                show_result(link.strip(), live, words, language)
            else:
                st.error(words["empty"])
        st.caption("Demo / דוגמה / مثال:")
        c1, c2 = st.columns(2)
        if c1.button("🔴 Fake PayPal", key="demo_bad"):
            show_result(
                "http://paypal-secure-login.verify-account.xyz/login",
                live, words, language,
            )
        if c2.button("🟢 paypal.com", key="demo_good"):
            show_result("https://www.paypal.com", live, words, language)

    st.divider()
    st.caption("QR Guardian · Muhammad Heikel · Harvard CS50P Final Project")


if __name__ == "__main__":
    main()
