#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import csv
import datetime as dt
import hashlib
import html
import json
import os
import re
import shutil
import socket
import ssl
import sys
import textwrap
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from xml.etree import ElementTree

APP_NAME = "Hax203"
DEVELOPER = "مشتعل"
VERSION = "1.0.0"
TIMEOUT = 12
MAX_DOWNLOAD = 8 * 1024 * 1024

DEVELOPER_INFO = {
    "description_en": "A channel by an Arab Muslim Ethical hacker seeking to spread goodness and sound technology among you, to steer clear of the children of the clowns.",
    "description_ar": "قناة يديرها هاكر أخلاقي عربي مسلم يسعى لنشر الخير والتكنولوجيا السليمة بينكم، لتجنب أبناء المهرجين.",
    "Telegram": "https://t.me/X909L",
    "YouTube": "https://www.youtube.com/@Q1_X23",
    "GitHub": "https://github.com/DEVFID12",
    "Facebook": "https://www.facebook.com/share/1CY3erqFJ9/",
}

RISK_WORDS = {
    "high": [
        "keylogger", "stealer", "credential", "password", "wallet.dat",
        "ransom", "encryptfiles", "screen_capture", "screenshot",
        "mic_record", "audio_record", "camera", "webcam", "telegram bot token",
        "discord.com/api/webhooks", "pastebin.com/raw"
    ],
    "medium": [
        "powershell -enc", "frombase64string", "virtualalloc", "writeprocessmemory",
        "createremotethread", "schtasks", "startup", "runonce", "appdata",
        "accessibilityservice", "deviceadmin", "boot_completed",
        "getdeviceid", "getaccounts", "getcontacts", "record_audio",
        "read_sms", "send_sms", "requestinstallpackages"
    ],
}

SUSPICIOUS_PERMISSIONS = {
    "android.permission.READ_SMS": "قراءة الرسائل النصية",
    "android.permission.RECEIVE_SMS": "استقبال الرسائل النصية",
    "android.permission.SEND_SMS": "إرسال الرسائل النصية",
    "android.permission.READ_CALL_LOG": "قراءة سجل المكالمات",
    "android.permission.WRITE_CALL_LOG": "تعديل سجل المكالمات",
    "android.permission.READ_CONTACTS": "قراءة جهات الاتصال",
    "android.permission.RECORD_AUDIO": "تسجيل الصوت",
    "android.permission.CAMERA": "استخدام الكاميرا",
    "android.permission.ACCESS_FINE_LOCATION": "الوصول الدقيق للموقع",
    "android.permission.ACCESS_COARSE_LOCATION": "الوصول التقريبي للموقع",
    "android.permission.READ_PHONE_STATE": "قراءة حالة/معرّفات الهاتف",
    "android.permission.REQUEST_INSTALL_PACKAGES": "طلب تثبيت تطبيقات أخرى",
    "android.permission.SYSTEM_ALERT_WINDOW": "عرض نوافذ فوق التطبيقات",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "خدمة إمكانية الوصول",
    "android.permission.RECEIVE_BOOT_COMPLETED": "العمل بعد إعادة تشغيل الجهاز",
    "android.permission.BIND_DEVICE_ADMIN": "صلاحيات مسؤول الجهاز",
}

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "Content Security Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}

def now_iso():
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")

def banner():
    print(r"""
 _   _ ____  ___ ____  ___ _____
| | | |  _ \|_ _|___ \/ _ \___ /
| |_| | |_) || |  __) | | | ||_ \
|  _  |  __/ | | / __/| |_| |__) |
|_| |_|_|   |___|_____|\___/____/
""")
    print(f"{APP_NAME}  |  White Hat Security Toolkit  |  v{VERSION}")
    print(f"Developer: {DEVELOPER}")
    print("-" * 64)

def normalize_url(value):
    value = value.strip()
    if not value:
        raise ValueError("لم يتم إدخال رابط.")
    if "://" not in value:
        value = "https://" + value
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("الرابط غير صالح. استخدم http أو https.")
    return value

def request_url(url, method="GET", headers=None, max_bytes=MAX_DOWNLOAD):
    req_headers = {"User-Agent": f"{APP_NAME}/{VERSION} (security-audit; contact: local-user)"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ssl.create_default_context()) as response:
            body = response.read(max_bytes)
            return {
                "status": response.status,
                "headers": dict(response.headers.items()),
                "final_url": response.geturl(),
                "body": body,
            }
    except urllib.error.HTTPError as exc:
        body = exc.read(max_bytes)
        return {"status": exc.code, "headers": dict(exc.headers.items()), "final_url": exc.geturl(), "body": body}
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}

def score_findings(findings):
    score = 0
    for item in findings:
        severity = item.get("severity", "info")
        score += {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}.get(severity, 0)
    score = min(score, 100)
    level = "منخفض" if score < 20 else "متوسط" if score < 45 else "مرتفع" if score < 70 else "حرج"
    return score, level

def scan_url(url):
    result = {"tool": "URL Security Check", "target": url, "created_at": now_iso(), "findings": [], "details": {}}
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    if parsed.scheme != "https":
        result["findings"].append({"severity": "medium", "title": "الاتصال لا يستخدم HTTPS", "detail": "البيانات قد تنتقل دون تشفير."})
    else:
        result["findings"].append({"severity": "info", "title": "استخدام HTTPS", "detail": "تم طلب الرابط عبر HTTPS؛ هذا لا يثبت أن الموقع موثوق."})
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        ips = sorted({entry[4][0] for entry in infos})
        result["details"]["resolved_ips"] = ips
    except Exception as exc:
        result["findings"].append({"severity": "low", "title": "تعذر حل DNS", "detail": str(exc)})
    if parsed.username or parsed.password:
        result["findings"].append({"severity": "high", "title": "بيانات دخول داخل الرابط", "detail": "الرابط يحتوي على اسم مستخدم أو كلمة مرور ضمن العنوان."})
    if host and host.startswith("xn--"):
        result["findings"].append({"severity": "medium", "title": "نطاق بصيغة Punycode", "detail": "تحقق من احتمال تشابه الأحرف في اسم النطاق."})
    if host and re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
        result["findings"].append({"severity": "medium", "title": "الرابط يستخدم عنوان IP مباشرة", "detail": "تحقق من هوية الخادم قبل إدخال أي بيانات."})
    response = request_url(url, method="GET", headers={"Range": "bytes=0-65535"}, max_bytes=65536)
    if "error" in response:
        result["findings"].append({"severity": "low", "title": "تعذر جلب الصفحة", "detail": response["error"]})
    else:
        result["details"].update({
            "http_status": response["status"],
            "final_url": response["final_url"],
            "server_header": response["headers"].get("Server", ""),
            "content_type": response["headers"].get("Content-Type", ""),
        })
        if urllib.parse.urlparse(response["final_url"]).hostname != host:
            result["findings"].append({"severity": "medium", "title": "إعادة توجيه إلى نطاق آخر", "detail": f"الوجهة النهائية: {response['final_url']}"})
        body_text = response["body"].decode("utf-8", "ignore").lower()
        if any(term in body_text for term in ("verify your account", "confirm your password", "أدخل كلمة المرور", "تأكيد حسابك")):
            result["findings"].append({"severity": "info", "title": "نص يطلب التحقق من الحساب", "detail": "هذه إشارة للمراجعة فقط وليست دليلاً على التصيد."})
    if parsed.scheme == "https":
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, parsed.port or 443), timeout=TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    cert = tls.getpeercert()
                    result["details"]["tls"] = {
                        "version": tls.version(),
                        "issuer": cert.get("issuer"),
                        "not_after": cert.get("notAfter"),
                    }
        except Exception as exc:
            result["findings"].append({"severity": "high", "title": "تعذر التحقق من شهادة TLS", "detail": str(exc)})
    score, level = score_findings(result["findings"])
    result["risk_score"], result["risk_level"] = score, level
    result["summary"] = "نتيجة إرشادية؛ لا تعتمد على هذا الفحص وحده لاتخاذ قرار أمني."
    return result

def audit_website(url, authorized=False):
    if not authorized:
        raise PermissionError("يتطلب اختبار الموقع تأكيد امتلاكك له أو حصولك على تصريح مكتوب.")
    result = {"tool": "Authorized Website Security Audit", "target": url, "created_at": now_iso(), "findings": [], "details": {}}
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    response = request_url(url)
    if "error" in response:
        result["findings"].append({"severity": "low", "title": "تعذر الوصول للموقع", "detail": response["error"]})
    else:
        result["details"].update({"status": response["status"], "final_url": response["final_url"]})
        headers = {k.lower(): v for k, v in response["headers"].items()}
        for key, label in SECURITY_HEADERS.items():
            if key not in headers:
                result["findings"].append({"severity": "low", "title": f"ترويسة حماية غير موجودة: {label}", "detail": f"لم يتم العثور على {label} في الاستجابة."})
            else:
                result["findings"].append({"severity": "info", "title": f"ترويسة موجودة: {label}", "detail": headers[key][:300]})
        if "server" in headers:
            result["details"]["server_banner"] = headers["server"][:200]
            result["findings"].append({"severity": "info", "title": "الخادم يكشف ترويسة Server", "detail": "راجع ما إذا كان كشف تفاصيل الإصدار ضرورياً."})
    for path in ("/robots.txt", "/.well-known/security.txt"):
        probe = urllib.parse.urljoin(url.rstrip("/") + "/", path.lstrip("/"))
        check = request_url(probe, max_bytes=32768)
        if "error" not in check and check["status"] == 200:
            result["details"][path] = check["body"].decode("utf-8", "replace")[:4000]
            result["findings"].append({"severity": "info", "title": f"تم العثور على {path}", "detail": "تم حفظ مقتطف من الملف في تفاصيل التقرير."})
    try:
        result["details"]["dns"] = sorted({x[4][0] for x in socket.getaddrinfo(host, None)})
    except Exception as exc:
        result["findings"].append({"severity": "low", "title": "تعذر فحص DNS", "detail": str(exc)})
    if parsed.scheme == "https":
        try:
            with socket.create_connection((host, parsed.port or 443), timeout=TIMEOUT) as sock:
                with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
                    result["details"]["tls"] = {"version": tls.version(), "cipher": tls.cipher()[0] if tls.cipher() else None}
        except Exception as exc:
            result["findings"].append({"severity": "high", "title": "مشكلة في TLS", "detail": str(exc)})
    score, level = score_findings(result["findings"])
    result["risk_score"], result["risk_level"] = score, level
    result["scope_note"] = "فحص سلبي محدود: لا يستغل الثغرات ولا يرسل حمولات هجومية ولا يجري تخمين كلمات مرور."
    return result

def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def printable_strings(data, min_len=5):
    pattern = rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}"
    return [x.decode("ascii", "ignore") for x in re.findall(pattern, data)]

def analyze_file(path):
    path = Path(path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"الملف غير موجود: {path}")
    ext = path.suffix.lower()
    if ext not in (".exe", ".apk"):
        raise ValueError("الامتدادات المدعومة حالياً: EXE وAPK.")
    if path.stat().st_size > 250 * 1024 * 1024:
        raise ValueError("حجم الملف أكبر من الحد الآمن للتحليل (250MB).")
    raw = path.read_bytes()
    strings = printable_strings(raw)
    lower_strings = [s.lower() for s in strings]
    result = {
        "tool": "Static EXE/APK Analyzer",
        "target": str(path),
        "created_at": now_iso(),
        "file": {"name": path.name, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "extension": ext},
        "findings": [],
        "details": {"urls": sorted({s for s in strings if re.match(r"https?://", s, re.I)})[:200]},
        "analysis_mode": "static_only",
    }
    joined = "\n".join(lower_strings)
    for level, words in RISK_WORDS.items():
        for word in words:
            if word in joined:
                result["findings"].append({"severity": "high" if level == "high" else "medium", "title": f"مؤشر نصي مشبوه: {word}", "detail": "ظهور هذا النص لا يثبت وجود برمجية خبيثة؛ يلزم فحص سياقه."})
    if ext == ".apk":
        try:
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
                result["details"]["apk_entries"] = names[:300]
                if "AndroidManifest.xml" in names:
                    manifest = archive.read("AndroidManifest.xml")
                    # Android binary XML is not decoded by ElementTree; search permission strings in raw bytes.
                    manifest_text = manifest.decode("utf-8", "ignore")
                    found = []
                    for perm, label in SUSPICIOUS_PERMISSIONS.items():
                        if perm.encode() in manifest or perm in manifest_text:
                            found.append({"permission": perm, "meaning": label})
                            result["findings"].append({"severity": "medium", "title": f"صلاحية حساسة: {perm}", "detail": label})
                    result["details"]["sensitive_permissions"] = found
                else:
                    result["findings"].append({"severity": "low", "title": "ملف Manifest غير موجود", "detail": "تعذر تحليل صلاحيات التطبيق."})
                dex_files = [n for n in names if n.endswith(".dex")]
                result["details"]["dex_files"] = dex_files
                if any("lib/" in n and n.endswith(".so") for n in names):
                    result["findings"].append({"severity": "info", "title": "يحتوي على مكتبات أصلية", "detail": "راجع المكتبات الأصلية عند إجراء تحليل أعمق."})
        except zipfile.BadZipFile:
            result["findings"].append({"severity": "high", "title": "بنية APK غير صالحة", "detail": "الملف لا يبدو أرشيف APK/ZIP سليماً."})
    else:
        if raw[:2] == b"MZ":
            result["details"]["pe_header"] = "MZ header present"
        else:
            result["findings"].append({"severity": "medium", "title": "ترويسة EXE غير معتادة", "detail": "الملف لا يبدأ بتوقيع MZ المعتاد."})
        if b"UPX" in raw[:1024 * 1024]:
            result["findings"].append({"severity": "medium", "title": "مؤشر ضغط UPX", "detail": "قد يكون الملف مضغوطاً؛ الضغط ليس دليلاً على الضرر."})
    result["details"]["interesting_strings"] = [s[:250] for s in strings if any(k in s.lower() for k in ("http", "powershell", "cmd.exe", "appdata", "camera", "microphone", "location", "sms", "password", "token"))][:150]
    score, level = score_findings(result["findings"])
    result["risk_score"], result["risk_level"] = score, level
    result["summary"] = "تحليل ثابت فقط. لم يتم تشغيل الملف أو تثبيته. لا يمكن الجزم بخلوه من التجسس."
    return result

def flatten_findings(report):
    rows = []
    for item in report.get("findings", []):
        rows.append({
            "severity": item.get("severity", ""),
            "title": item.get("title", ""),
            "detail": item.get("detail", ""),
        })
    return rows

def save_report(report, formats, output_dir="reports"):
    outdir = Path(output_dir)
    outdir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(report.get("target", "report")))[-45:]
    base = outdir / f"hax203_{safe_target}_{stamp}"
    saved = []
    for fmt in formats:
        fmt = fmt.lower().strip()
        dest = Path(str(base) + "." + fmt)
        if fmt == "json":
            dest.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        elif fmt == "txt":
            lines = [
                f"{APP_NAME} - {report.get('tool')}",
                f"Target: {report.get('target')}",
                f"Created: {report.get('created_at')}",
                f"Risk: {report.get('risk_level', 'غير محدد')} ({report.get('risk_score', 0)}/100)",
                "=" * 72,
            ]
            for item in report.get("findings", []):
                lines.extend([f"[{item.get('severity','info').upper()}] {item.get('title','')}", item.get("detail", ""), ""])
            lines.extend(["", "DETAILS:", json.dumps(report.get("details", {}), ensure_ascii=False, indent=2)])
            dest.write_text("\n".join(lines), encoding="utf-8")
        elif fmt == "html":
            findings = "".join(
                f"<tr><td>{html.escape(str(x.get('severity','')))}</td><td>{html.escape(str(x.get('title','')))}</td><td>{html.escape(str(x.get('detail','')))}</td></tr>"
                for x in report.get("findings", [])
            )
            details = html.escape(json.dumps(report.get("details", {}), ensure_ascii=False, indent=2))
            page = f"""<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><title>Hax203 Report</title>
<style>body{{font-family:Arial,sans-serif;background:#101827;color:#e8eef8;margin:32px}}main{{max-width:1100px;margin:auto}}section{{background:#1b2940;padding:20px;border-radius:12px;margin:16px 0}}table{{width:100%;border-collapse:collapse}}td,th{{padding:10px;border-bottom:1px solid #40516b;text-align:right}}code,pre{{white-space:pre-wrap;overflow-wrap:anywhere}}.muted{{color:#aab8cc}}</style>
<main><h1>Hax203 — تقرير أمني</h1><p class="muted">المطور: مشتعل | {html.escape(str(report.get('created_at')))}</p>
<section><h2>{html.escape(str(report.get('tool')))}</h2><p>الهدف: {html.escape(str(report.get('target')))}</p><h3>مستوى الخطورة: {html.escape(str(report.get('risk_level','غير محدد')))} — {report.get('risk_score',0)}/100</h3></section>
<section><h2>النتائج</h2><table><tr><th>الخطورة</th><th>العنوان</th><th>التفاصيل</th></tr>{findings}</table></section>
<section><h2>تفاصيل إضافية</h2><pre>{details}</pre></section><p class="muted">هذا التقرير آلي وإرشادي ولا يمثل ضماناً أمنياً.</p></main></html>"""
            dest.write_text(page, encoding="utf-8")
        elif fmt == "csv":
            with dest.open("w", newline="", encoding="utf-8-sig") as f:
                writer = csv.DictWriter(f, fieldnames=["severity", "title", "detail"])
                writer.writeheader()
                writer.writerows(flatten_findings(report))
        else:
            continue
        saved.append(str(dest.resolve()))
    return saved

def print_report(report):
    print("\n" + "=" * 64)
    print(f"الهدف: {report.get('target')}")
    print(f"درجة الخطورة: {report.get('risk_score', 0)}/100 — {report.get('risk_level', 'غير محدد')}")
    print("-" * 64)
    if not report.get("findings"):
        print("لم يتم العثور على مؤشرات ضمن نطاق الفحص.")
    for item in report.get("findings", []):
        print(f"[{item.get('severity','INFO').upper()}] {item.get('title','')}")
        print(textwrap.fill(str(item.get("detail", "")), width=76))
        print()
    print("=" * 64)

def ask_export(report):
    print("\nصيغ التقرير المتاحة: json, html, txt, csv")
    raw = input("اختر الصيغ مفصولة بفواصل (الافتراضي: html,json,txt): ").strip()
    formats = [x.strip() for x in raw.split(",") if x.strip()] if raw else ["html", "json", "txt"]
    saved = save_report(report, formats)
    for item in saved:
        print(f"[+] تم حفظ التقرير: {item}")
    if not saved:
        print("لم يتم حفظ أي تقرير. الصيغ المدعومة: html,json,txt,csv")

def developer_section():
    print("\n" + "=" * 64)
    print("قسم المطور — مشتعل")
    print(DEVELOPER_INFO["description_en"])
    print("\n" + DEVELOPER_INFO["description_ar"])
    for name in ("Telegram", "YouTube", "GitHub", "Facebook"):
        print(f"{name}: {DEVELOPER_INFO[name]}")
    print("=" * 64)

def menu():
    while True:
        banner()
        print("[1] فحص أمان رابط")
        print("[2] تدقيق أمني لموقع (بتصريح فقط)")
        print("[3] تحليل ملف EXE / APK")
        print("[4] قسم المطور")
        print("[5] خروج")
        choice = input("\nHax203 > ").strip()
        try:
            if choice == "1":
                target = normalize_url(input("أدخل الرابط: "))
                report = scan_url(target)
                print_report(report)
                ask_export(report)
            elif choice == "2":
                target = normalize_url(input("أدخل رابط الموقع: "))
                confirm = input("هل تملك الموقع أو لديك تصريح مكتوب لاختباره؟ اكتب YES للمتابعة: ").strip()
                if confirm != "YES":
                    print("تم الإلغاء. لا تختبر مواقع دون تصريح.")
                    input("\nاضغط Enter للمتابعة...")
                    continue
                report = audit_website(target, authorized=True)
                print_report(report)
                ask_export(report)
            elif choice == "3":
                path = input("مسار ملف EXE أو APK: ").strip().strip('"')
                report = analyze_file(path)
                print_report(report)
                ask_export(report)
            elif choice == "4":
                developer_section()
            elif choice == "5":
                print("شكراً لاستخدام Hax203.")
                break
            else:
                print("اختيار غير صحيح.")
        except KeyboardInterrupt:
            print("\nتم إيقاف العملية.")
        except Exception as exc:
            print(f"[!] خطأ: {type(exc).__name__}: {exc}")
        input("\nاضغط Enter للعودة للقائمة...")

def main():
    parser = argparse.ArgumentParser(description=f"{APP_NAME} - White Hat Security Toolkit")
    parser.add_argument("--url", help="فحص أمان رابط")
    parser.add_argument("--website", help="تدقيق سلبي لموقع تملك تصريحاً لاختباره")
    parser.add_argument("--authorized", action="store_true", help="تأكيد امتلاك تصريح اختبار الموقع")
    parser.add_argument("--file", help="تحليل ملف EXE أو APK")
    parser.add_argument("--formats", default="html,json,txt", help="صيغ التقارير: html,json,txt,csv")
    parser.add_argument("--output", default="reports", help="مجلد حفظ التقارير")
    parser.add_argument("--developer", action="store_true", help="عرض قسم المطور")
    args = parser.parse_args()
    try:
        if args.developer:
            developer_section()
            return
        report = None
        if args.url:
            report = scan_url(normalize_url(args.url))
        elif args.website:
            report = audit_website(normalize_url(args.website), authorized=args.authorized)
        elif args.file:
            report = analyze_file(args.file)
        else:
            menu()
            return
        print_report(report)
        formats = [x.strip() for x in args.formats.split(",") if x.strip()]
        for saved in save_report(report, formats, args.output):
            print(f"[+] Report saved: {saved}")
    except Exception as exc:
        print(f"[!] {type(exc).__name__}: {exc}")
        sys.exit(2)

if __name__ == "__main__":
    main()
