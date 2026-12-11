
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import csv
import datetime
import hashlib
import html
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

APP = "Hax203"
VERSION = "2.1.0"
DEVELOPER = "مشتعل"
TIMEOUT = 12
MAX_FILE_SIZE = 300 * 1024 * 1024
MAX_RESPONSE = 512 * 1024

WEIGHT = {
    "critical": 40,
    "high": 25,
    "medium": 12,
    "low": 5,
    "info": 0
}

HEADERS = {
    "strict-transport-security": (
        "HSTS",
        "medium",
        "فعّل HSTS بعد التأكد من أن جميع صفحات الموقع تعمل عبر HTTPS."
    ),
    "content-security-policy": (
        "CSP",
        "medium",
        "أضف سياسة CSP مناسبة، واختبرها أولاً بوضع Report-Only."
    ),
    "x-content-type-options": (
        "X-Content-Type-Options",
        "low",
        "أضف X-Content-Type-Options: nosniff."
    ),
    "referrer-policy": (
        "Referrer-Policy",
        "low",
        "اضبط Referrer-Policy بما يناسب التطبيق."
    ),
    "permissions-policy": (
        "Permissions-Policy",
        "low",
        "قيّد صلاحيات المتصفح التي لا يحتاجها الموقع."
    )
}

SENSITIVE_PATHS = [
    ("/.env", "ملف إعدادات قد يحتوي مفاتيح وأسراراً", "critical"),
    ("/.git/HEAD", "بيانات مستودع Git", "high"),
    ("/.svn/entries", "بيانات مستودع SVN", "high"),
    ("/backup.zip", "نسخة احتياطية محتملة", "critical"),
    ("/backup.tar.gz", "نسخة احتياطية محتملة", "critical"),
    ("/site-backup.zip", "نسخة احتياطية محتملة", "critical"),
    ("/database.sql", "نسخة قاعدة بيانات", "critical"),
    ("/db.sql", "نسخة قاعدة بيانات", "critical"),
    ("/dump.sql", "تفريغ قاعدة بيانات", "critical"),
    ("/config.php.bak", "نسخة احتياطية من الإعدادات", "critical"),
    ("/config.yml", "ملف إعدادات محتمل", "high"),
    ("/web.config", "ملف إعدادات خادم", "high"),
    ("/id_rsa", "مفتاح SSH خاص محتمل", "critical"),
    ("/.DS_Store", "ملف بيانات مجلدات", "low"),
    ("/phpinfo.php", "صفحة معلومات PHP", "medium"),
    ("/server-status", "صفحة حالة الخادم", "medium"),
    ("/composer.lock", "ملف اعتماديات مكشوف", "info"),
    ("/package-lock.json", "ملف اعتماديات مكشوف", "info"),
    ("/.npmrc", "إعدادات npm قد تحتوي رمز وصول", "high"),
    ("/.htpasswd", "ملف بيانات مصادقة محتمل", "critical"),
    ("/wp-config.php.bak", "نسخة احتياطية لإعدادات WordPress", "critical"),
    ("/wp-config.php.old", "نسخة قديمة لإعدادات WordPress", "critical"),
    ("/backup.sql", "نسخة قاعدة بيانات", "critical")
]

ANDROID_PERMISSIONS = {
    "android.permission.READ_SMS": "قراءة الرسائل",
    "android.permission.RECEIVE_SMS": "استقبال الرسائل",
    "android.permission.SEND_SMS": "إرسال الرسائل",
    "android.permission.READ_CALL_LOG": "قراءة سجل المكالمات",
    "android.permission.WRITE_CALL_LOG": "تعديل سجل المكالمات",
    "android.permission.READ_CONTACTS": "قراءة جهات الاتصال",
    "android.permission.WRITE_CONTACTS": "تعديل جهات الاتصال",
    "android.permission.RECORD_AUDIO": "تسجيل الصوت",
    "android.permission.CAMERA": "استخدام الكاميرا",
    "android.permission.ACCESS_FINE_LOCATION": "الوصول الدقيق للموقع",
    "android.permission.ACCESS_COARSE_LOCATION": "الوصول التقريبي للموقع",
    "android.permission.READ_PHONE_STATE": "قراءة حالة الهاتف",
    "android.permission.READ_EXTERNAL_STORAGE": "قراءة الملفات",
    "android.permission.WRITE_EXTERNAL_STORAGE": "تعديل الملفات",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "إدارة ملفات الجهاز",
    "android.permission.REQUEST_INSTALL_PACKAGES": "طلب تثبيت تطبيقات أخرى",
    "android.permission.SYSTEM_ALERT_WINDOW": "عرض نوافذ فوق التطبيقات",
    "android.permission.RECEIVE_BOOT_COMPLETED": "العمل بعد إعادة التشغيل",
    "android.permission.QUERY_ALL_PACKAGES": "استعلام واسع عن التطبيقات",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "خدمة إمكانية الوصول",
    "android.permission.BIND_DEVICE_ADMIN": "مسؤول الجهاز"
}

INDICATORS = {
    "high": [
        "keylogger",
        "credentialstealer",
        "ransomware",
        "stealer",
        "wallet.dat",
        "createremotethread",
        "writeprocessmemory",
        "setwindowshookex",
        "getasynckeystate",
        "encryptfiles"
    ],
    "medium": [
        "powershell -enc",
        "frombase64string",
        "virtualalloc",
        "schtasks",
        "currentversion\\run",
        "runonce",
        "getdeviceid",
        "getcontacts",
        "getaccounts",
        "accessibilityservice",
        "requestinstallpackages",
        "boot_completed"
    ]
}


def timestamp():
    return datetime.datetime.now(
        datetime.timezone.utc
    ).astimezone().isoformat(timespec="seconds")


def report_new(tool, target):
    return {
        "tool": tool,
        "version": VERSION,
        "target": str(target),
        "created_at": timestamp(),
        "findings": [],
        "details": {}
    }


def add(report, severity, title, evidence,
        impact="", fix="", confidence="متوسط",
        reference=""):

    report["findings"].append({
        "severity": severity,
        "title": title,
        "evidence": str(evidence)[:1500],
        "impact": impact,
        "remediation": fix,
        "confidence": confidence,
        "reference": reference
    })


def finish(report):
    findings = report["findings"]

    report["finding_count"] = len(findings)

    report["risk_score"] = min(
        100,
        sum(WEIGHT.get(x["severity"], 0) for x in findings)
    )

    highest = max(
        findings,
        key=lambda x: WEIGHT.get(x["severity"], 0),
        default=None
    )

    report["highest_severity"] = (
        highest["severity"] if highest else "info"
    )

    names = {
        "critical": "حرج",
        "high": "مرتفع",
        "medium": "متوسط",
        "low": "منخفض",
        "info": "معلومات"
    }

    report["risk_level_ar"] = names[
        report["highest_severity"]
    ]

    if findings:
        report["verdict"] = "تم رصد نتائج تحتاج مراجعة."
    else:
        report["verdict"] = (
            "لم يتم رصد نتائج ضمن الاختبارات المنفذة. "
            "هذا لا يثبت أن الهدف آمن."
        )

    return report


def normalize_url(value):
    value = value.strip()

    if not value:
        raise ValueError("الرابط فارغ.")

    if "://" not in value:
        value = "https://" + value

    parsed = urllib.parse.urlsplit(value)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("المسموح HTTP أو HTTPS فقط.")

    if not parsed.hostname:
        raise ValueError("اسم النطاق غير صالح.")

    if parsed.username or parsed.password:
        raise ValueError("لا تضع بيانات دخول داخل الرابط.")

    try:
        parsed.port
    except ValueError:
        raise ValueError("منفذ الاتصال غير صالح.")

    return urllib.parse.urlunsplit((
        parsed.scheme.lower(),
        parsed.netloc,
        parsed.path or "/",
        parsed.query,
        ""
    ))


def resolve_host(host):
    try:
        return sorted({
            x[4][0]
            for x in socket.getaddrinfo(
                host, None,
                type=socket.SOCK_STREAM
            )
        })
    except Exception:
        return []


class NoRedirect(urllib.request.HTTPRedirectHandler):

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_url(url, method="GET", max_bytes=MAX_RESPONSE,
                same_host=None, headers=None):

    current = url
    redirects = []

    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(
            context=ssl.create_default_context()
        ),
        NoRedirect()
    )

    for _ in range(6):

        request_headers = {
            "User-Agent": "Hax203/2.1 authorized-security-audit",
            "Accept": "*/*"
        }

        if headers:
            request_headers.update(headers)

        req = urllib.request.Request(
            current,
            headers=request_headers,
            method=method
        )

        try:
            response = opener.open(req, timeout=TIMEOUT)
            status = response.status
            response_headers = dict(response.headers.items())
            final_url = response.geturl()

            body = (
                response.read(max_bytes)
                if method != "HEAD"
                else b""
            )

            response.close()

        except urllib.error.HTTPError as exc:
            status = exc.code
            response_headers = dict(exc.headers.items())
            final_url = exc.geturl()

            body = (
                exc.read(max_bytes)
                if method != "HEAD"
                else b""
            )

            exc.close()

        except Exception as exc:
            return {
                "error": f"{type(exc).__name__}: {exc}",
                "redirects": redirects
            }

        location = next(
            (
                v for k, v in response_headers.items()
                if k.lower() == "location"
            ),
            None
        )

        if status in (301, 302, 303, 307, 308) and location:

            next_url = urllib.parse.urljoin(
                current, location
            )

            next_host = urllib.parse.urlsplit(
                next_url
            ).hostname

            if same_host and (
                not next_host
                or next_host.lower() != same_host.lower()
            ):
                return {
                    "status": status,
                    "headers": response_headers,
                    "final_url": current,
                    "body": body,
                    "redirects": redirects,
                    "external_redirect": next_url
                }

            redirects.append(next_url)
            current = next_url
            continue

        return {
            "status": status,
            "headers": response_headers,
            "final_url": final_url,
            "body": body,
            "redirects": redirects
        }

    return {"error": "تجاوز حد إعادة التوجيه."}


def scan_url(url):
    report = report_new("URL Safety Analysis", url)

    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname

    report["details"]["host"] = host
    report["details"]["dns"] = resolve_host(host)
    report["details"]["scheme"] = parsed.scheme

    if parsed.scheme != "https":
        add(
            report,
            "medium",
            "الاتصال غير مشفر",
            "الرابط يستخدم HTTP.",
            "يمكن اعتراض البيانات أثناء النقل.",
            "استخدم HTTPS.",
            "عالٍ"
        )

    try:
        ipaddress.ip_address(host)

        add(
            report,
            "low",
            "الرابط يستخدم عنوان IP مباشرة",
            host,
            "يصعب التحقق من هوية الجهة المالكة.",
            "تحقق من مصدر الرابط.",
            "عالٍ"
        )

    except ValueError:
        pass

    if host.startswith("xn--") or ".xn--" in host:
        add(
            report,
            "medium",
            "اسم نطاق Punycode",
            host,
            "قد يخفي تشابهاً بصرياً مع نطاق معروف.",
            "تحقق من الاسم الحقيقي للنطاق.",
            "متوسط"
        )

    decoded = urllib.parse.unquote(url).lower()

    terms = [
        "login", "verify", "secure", "account",
        "wallet", "password", "signin",
        "confirm", "billing", "auth"
    ]

    matches = [x for x in terms if x in decoded]

    if matches:
        add(
            report,
            "info",
            "كلمات مرتبطة بتسجيل الدخول",
            ", ".join(matches),
            "وجود هذه الكلمات لا يثبت التصيد.",
            "تحقق من النطاق والجهة المرسلة.",
            "منخفض"
        )

    if len(url) > 180:
        add(
            report,
            "low",
            "رابط طويل بشكل غير معتاد",
            f"الطول: {len(url)}",
            "قد يصعب التحقق من وجهته.",
            "افحص النطاق والمعلمات.",
            "منخفض"
        )

    response = request_url(
        url,
        max_bytes=65536,
        same_host=host
    )

    if "error" in response:

        report["details"]["connection_error"] = response["error"]

        add(
            report,
            "info",
            "تعذر إكمال الاتصال",
            response["error"],
            "لا تتوفر أدلة كافية للحكم.",
            "أعد المحاولة لاحقاً.",
            "عالٍ"
        )

    else:

        report["details"]["http_status"] = response["status"]
        report["details"]["final_url"] = response["final_url"]
        report["details"]["redirects"] = response["redirects"]

        if response.get("external_redirect"):
            add(
                report,
                "medium",
                "إعادة توجيه إلى نطاق مختلف",
                response["external_redirect"],
                "قد تكون مشروعة أو مضللة.",
                "تحقق من النطاق النهائي.",
                "عالٍ"
            )

        if response["status"] >= 500:
            add(
                report,
                "info",
                "خطأ داخلي في الخادم",
                f"HTTP {response['status']}",
                "قد يشير إلى تعطل الخدمة.",
                "راجع سجلات الخادم.",
                "عالٍ"
            )

    report["details"]["important"] = (
        "لا يستخدم هذا الفحص قاعدة بيانات عالمية للتصيد أو السمعة. "
        "لا تعتبر النتيجة شهادة أمان."
    )

    return finish(report)


def tls_check(host, port):
    context = ssl.create_default_context()

    with socket.create_connection(
        (host, port),
        timeout=TIMEOUT
    ) as raw:

        with context.wrap_socket(
            raw,
            server_hostname=host
        ) as sock:

            cert = sock.getpeercert()

            return {
                "version": sock.version(),
                "cipher": sock.cipher(),
                "not_after": cert.get("notAfter"),
                "issuer": cert.get("issuer"),
                "subject": cert.get("subject")
            }


def audit_website(url, authorized=False, deep=False):

    if not authorized:
        raise PermissionError(
            "يجب أن تملك الموقع أو تحصل على تصريح مكتوب."
        )

    report = report_new(
        "Authorized Website Security Audit",
        url
    )

    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname

    ips = resolve_host(host)

    report["details"]["dns"] = ips

    if not ips:
        add(
            report,
            "info",
            "تعذر حل DNS",
            host,
            "لم يتم الحصول على عنوان الخادم.",
            "راجع إعدادات DNS.",
            "عالٍ"
        )
        return finish(report)

    main = request_url(
        url,
        max_bytes=MAX_RESPONSE,
        same_host=host
    )

    if "error" in main:
        add(
            report,
            "info",
            "تعذر جلب الصفحة الرئيسية",
            main["error"],
            "لا يمكن استنتاج أمان الموقع من فشل الاتصال.",
            "تحقق من توفر الموقع.",
            "عالٍ"
        )
        return finish(report)

    headers = {
        k.lower(): v
        for k, v in main["headers"].items()
    }

    report["details"]["http_status"] = main["status"]
    report["details"]["final_url"] = main["final_url"]
    report["details"]["redirects"] = main["redirects"]

    if parsed.scheme == "https":

        try:
            report["details"]["tls"] = tls_check(
                host,
                parsed.port or 443
            )

        except Exception as exc:
            add(
                report,
                "high",
                "تعذر التحقق من TLS",
                str(exc),
                "قد تكون الشهادة غير صالحة أو الاتصال معطوباً.",
                "تحقق من الشهادة وسلسلة الثقة واسم النطاق.",
                "عالٍ"
            )

    else:
        add(
            report,
            "high",
            "الموقع لا يستخدم HTTPS",
            url,
            "قد تنتقل بيانات المستخدم دون تشفير.",
            "فعّل HTTPS.",
            "عالٍ"
        )

    for key, (name, severity, fix) in HEADERS.items():

        if key not in headers:
            add(
                report,
                severity,
                f"ترويسة حماية مفقودة: {name}",
                f"لم تظهر {name} في الاستجابة.",
                "غياب الترويسة لا يثبت وجود ثغرة قابلة للاستغلال.",
                fix,
                "عالٍ"
            )

    if (
        "x-frame-options" not in headers
        and "content-security-policy" not in headers
    ):
        add(
            report,
            "medium",
            "لا توجد حماية ظاهرة من Clickjacking",
            "لم تظهر X-Frame-Options أو CSP.",
            "قد يسمح بتضمين الصفحة داخل إطار.",
            "اضبط CSP frame-ancestors.",
            "متوسط"
        )

    if "server" in headers or "x-powered-by" in headers:

        exposed = {
            "server": headers.get("server", ""),
            "x-powered-by": headers.get("x-powered-by", "")
        }

        add(
            report,
            "low",
            "كشف معلومات تقنية",
            json.dumps(exposed),
            "قد تساعد المعلومات في تحديد تقنيات الخادم.",
            "قلل تفاصيل إصدارات الخادم المكشوفة.",
            "عالٍ"
        )

    cookies = [
        value
        for key, value in main["headers"].items()
        if key.lower() == "set-cookie"
    ]

    for cookie in cookies:

        low = cookie.lower()

        missing = [
            flag for flag in (
                "secure", "httponly", "samesite"
            )
            if flag not in low
        ]

        if missing:
            add(
                report,
                "medium",
                "خصائص Cookie غير مكتملة",
                ", ".join(missing),
                "قد تزيد احتمالات إساءة استخدام ملفات الجلسات.",
                "راجع Secure وHttpOnly وSameSite.",
                "عالٍ"
            )

    origin = headers.get("access-control-allow-origin")
    credentials = headers.get(
        "access-control-allow-credentials", ""
    ).lower()

    if origin == "*" and credentials == "true":
        add(
            report,
            "high",
            "إعداد CORS يحتاج مراجعة",
            "Wildcard origin مع credentials.",
            "إعداد غير مناسب للبيانات الخاصة.",
            "حدد Origins موثوقة ولا تسمح بالاعتمادات إلا عند الحاجة.",
            "عالٍ"
        )

    elif origin == "*":
        add(
            report,
            "low",
            "CORS يسمح لجميع Origins",
            origin,
            "قد يكون طبيعياً للموارد العامة.",
            "اقصر Origins إذا كانت البيانات غير عامة.",
            "متوسط"
        )

    if (
        "content-security-policy" in headers
        and "unsafe-inline" in headers[
            "content-security-policy"
        ].lower()
    ):
        add(
            report,
            "medium",
            "CSP تستخدم unsafe-inline",
            headers["content-security-policy"][:500],
            "قد تقل فاعلية CSP ضد بعض سيناريوهات XSS.",
            "استخدم Nonces أو Hashes.",
            "متوسط"
        )

    for path in (
        "/robots.txt",
        "/sitemap.xml",
        "/.well-known/security.txt"
    ):

        target = urllib.parse.urljoin(
            url.rstrip("/") + "/",
            path.lstrip("/")
        )

        response = request_url(
            target,
            max_bytes=32768,
            same_host=host
        )

        if (
            "error" not in response
            and response["status"] == 200
        ):

            body = response["body"].decode(
                "utf-8", "replace"
            )

            report["details"][path] = body[:2500]

            if path == "/robots.txt":

                paths = re.findall(
                    r"(?im)^Disallow:\s*(\S+)",
                    body
                )

                if paths:
                    add(
                        report,
                        "info",
                        "مسارات مذكورة في robots.txt",
                        ", ".join(paths[:20]),
                        "قد تكشف أسماء مسارات، لكنها ليست ثغرة بحد ذاتها.",
                        "لا تضع أسراراً في مسارات عامة.",
                        "عالٍ"
                    )

    if deep:

        exposed = []

        for path, description, severity in SENSITIVE_PATHS:

            target = urllib.parse.urljoin(
                url.rstrip("/") + "/",
                path.lstrip("/")
            )

            response = request_url(
                target,
                method="GET",
                max_bytes=1,
                same_host=host,
                headers={"Range": "bytes=0-0"}
            )

            if "error" in response:
                continue

            status = response["status"]

            ctype = next(
                (
                    v for k, v in response["headers"].items()
                    if k.lower() == "content-type"
                ),
                ""
            )

            length = next(
                (
                    v for k, v in response["headers"].items()
                    if k.lower() == "content-length"
                ),
                ""
            )

            if status in (200, 206):

                entry = {
                    "path": path,
                    "url": target,
                    "status": status,
                    "content_type": ctype,
                    "content_length": length
                }

                exposed.append(entry)

                add(
                    report,
                    severity,
                    f"مسار حساس متاح للعامة: {path}",
                    (
                        f"HTTP {status}; "
                        f"Content-Type={ctype}; "
                        f"Content-Length={length or 'غير معلن'}"
                    ),
                    f"{description}. قد يؤدي ذلك إلى كشف بيانات حساسة.",
                    (
                        "امنع الوصول العام فوراً، وانقل الملف خارج "
                        "مجلد الويب، وغيّر أي أسرار ربما كُشفت، "
                        "وراجع سجلات الوصول."
                    ),
                    "عالٍ",
                    target
                )

            elif status == 403:
                report["details"].setdefault(
                    "blocked_paths", []
                ).append(path)

        report["details"]["exposed_paths"] = exposed

        body = main["body"].decode(
            "utf-8", "ignore"
        ).lower()

        if (
            "index of /" in body
            or "directory listing for" in body
        ):
            add(
                report,
                "high",
                "احتمال تفعيل استعراض المجلدات",
                "ظهرت عبارة Index of أو Directory listing.",
                "قد يسمح للزوار باستعراض ملفات المجلد.",
                "عطّل Directory Listing.",
                "عالٍ"
            )

    report["scope_note"] = (
        "الفحص محدود وغير تدميري. لا يتم استغلال الثغرات، "
        "ولا تجاوز تسجيل الدخول، ولا تنزيل محتوى الملفات الحساسة."
    )

    return finish(report)


def strings_from_bytes(data, minimum=5):
    pattern = (
        rb"[\x20-\x7e]{"
        + str(minimum).encode()
        + rb",}"
    )

    return [
        x.decode("ascii", "ignore")
        for x in re.findall(pattern, data)
    ]


def sha256_file(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for block in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            digest.update(block)

    return digest.hexdigest()


def entropy(data):
    if not data:
        return 0

    counts = [0] * 256

    for byte in data:
        counts[byte] += 1

    total = len(data)

    return -sum(
        (count / total) * math.log2(count / total)
        for count in counts if count
    )


def run_command(command, timeout=30):
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )
    except Exception:
        return None


def analyze_apk(path, report):

    try:
        archive = zipfile.ZipFile(path)

    except zipfile.BadZipFile:
        add(
            report,
            "critical",
            "ملف APK غير صالح",
            "تعذر فتح الملف كأرشيف ZIP.",
            "قد يكون الملف تالفاً أو مزيف الامتداد.",
            "لا تثبته قبل الحصول على نسخة سليمة.",
            "عالٍ"
        )
        return

    with archive:

        names = archive.namelist()

        report["details"]["apk_file_count"] = len(names)

        if "AndroidManifest.xml" not in names:
            add(
                report,
                "high",
                "AndroidManifest.xml غير موجود",
                "لم يتم العثور على Manifest.",
                "تعذر تحليل صلاحيات التطبيق.",
                "تحقق من نوع الملف.",
                "عالٍ"
            )
            return

        manifest = archive.read(
            "AndroidManifest.xml"
        )

        permissions = set()

        text = manifest.decode(
            "utf-8", "ignore"
        )

        utf16 = manifest.decode(
            "utf-16le", "ignore"
        )

        combined = text + " " + utf16

        for permission in ANDROID_PERMISSIONS:

            if (
                permission in combined
                or permission.encode() in manifest
            ):
                permissions.add(permission)

        report["details"]["permissions"] = [
            {
                "permission": p,
                "meaning": ANDROID_PERMISSIONS[p]
            }
            for p in sorted(permissions)
        ]

        for permission in sorted(permissions):

            severity = (
                "high"
                if permission in (
                    "android.permission.SEND_SMS",
                    "android.permission.READ_SMS",
                    "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    "android.permission.MANAGE_EXTERNAL_STORAGE"
                )
                else "medium"
            )

            add(
                report,
                severity,
                f"صلاحية حساسة: {permission}",
                ANDROID_PERMISSIONS[permission],
                "قد تكون الصلاحية مشروعة، لكنها تتيح وصولاً حساساً.",
                "قارن الصلاحية بوظيفة التطبيق وافحص طريقة استخدامها.",
                "عالٍ"
            )

        # Binary XML decoding is delegated to Android tools when available.
        decoded_manifest = None

        aapt = shutil.which("aapt")
        apkanalyzer = shutil.which("apkanalyzer")

        if aapt:
            result = run_command([
                aapt, "dump", "xmltree",
                str(path), "AndroidManifest.xml"
            ])

            if result and result.returncode == 0:
                decoded_manifest = result.stdout

        elif apkanalyzer:
            result = run_command([
                apkanalyzer, "manifest", "print",
                str(path)
            ])

            if result and result.returncode == 0:
                decoded_manifest = result.stdout

        if decoded_manifest:
            report["details"]["decoded_manifest"] = (
                decoded_manifest[:12000]
            )

            for flag in (
                "debuggable",
                "allowBackup",
                "usesCleartextTraffic"
            ):
                if re.search(
                    rf'{flag}="true"',
                    decoded_manifest,
                    re.I
                ):
                    add(
                        report,
                        "medium",
                        f"إعداد Android مفعّل: {flag}",
                        f"{flag}=true",
                        "قد يضعف حماية التطبيق.",
                        "راجع إعدادات نسخة الإنتاج.",
                        "عالٍ"
                    )

        else:
            report["details"]["manifest_note"] = (
                "لم تتوفر أداة فك Binary XML. "
                "قد لا يكون استخراج جميع الصلاحيات مكتملاً."
            )

        dex_files = [
            name for name in names
            if re.fullmatch(r"classes\d*\.dex", name)
        ]

        report["details"]["dex_files"] = dex_files

        dex_strings = []

        for dex in dex_files[:10]:
            dex_strings.extend(
                strings_from_bytes(
                    archive.read(dex)
                )
            )

        joined = "\n".join(dex_strings).lower()

        report["details"]["dex_urls"] = sorted(
            set(
                re.findall(
                    r"https?://[^\s\"'<>]+",
                    "\n".join(dex_strings),
                    re.I
                )
            )
        )[:100]

        for level, indicators in INDICATORS.items():

            for indicator in indicators:

                if indicator in joined:
                    add(
                        report,
                        level,
                        f"مؤشر نصي داخل DEX: {indicator}",
                        "ظهر النص ضمن بيانات DEX.",
                        "النص وحده لا يثبت سلوكاً ضاراً.",
                        "افحص الدالة والسياق باستخدام JADX.",
                        "منخفض"
                    )

        native = [
            name for name in names
            if name.startswith("lib/")
            and name.endswith(".so")
        ]

        report["details"]["native_libraries"] = native

        if native:
            add(
                report,
                "info",
                "مكتبات أصلية موجودة",
                ", ".join(native[:30]),
                "قد تحتوي المكتبات على منطق لا يظهر في فحص النصوص.",
                "حلل ملفات SO باستخدام أدوات ELF.",
                "عالٍ"
            )

        # Signature presence alone is not proof of trust.
        signature_files = [
            name for name in names
            if name.startswith("META-INF/")
            and name.upper().endswith(
                (".RSA", ".DSA", ".EC")
            )
        ]

        report["details"]["legacy_signature_files"] = (
            signature_files
        )

        apksigner = shutil.which("apksigner")

        if apksigner:
            result = run_command([
                apksigner, "verify",
                "--verbose",
                "--print-certs",
                str(path)
            ])

            if result:
                report["details"]["apksigner"] = (
                    result.stdout + result.stderr
                )[:5000]

                if result.returncode != 0:
                    add(
                        report,
                        "high",
                        "فشل التحقق من توقيع APK",
                        result.stderr or result.stdout,
                        "تعذر إثبات سلامة توقيع التطبيق.",
                        "احصل على التطبيق من مصدره الرسمي.",
                        "عالٍ"
                    )


def analyze_pe(raw, report):

    if len(raw) < 64 or raw[:2] != b"MZ":
        add(
            report,
            "high",
            "توقيع PE غير موجود",
            "لم يتم العثور على MZ.",
            "الملف قد لا يكون EXE صالحاً.",
            "تحقق من نوع الملف الحقيقي.",
            "عالٍ"
        )
        return

    try:
        offset = struct.unpack_from(
            "<I", raw, 0x3C
        )[0]

        if (
            offset + 24 > len(raw)
            or raw[offset:offset + 4] != b"PE\0\0"
        ):
            raise ValueError("PE signature missing")

        (
            machine,
            section_count,
            timestamp,
            symbol_pointer,
            symbol_count,
            optional_size,
            characteristics
        ) = struct.unpack_from(
            "<HHIIIHH",
            raw,
            offset + 4
        )

        optional = offset + 24

        magic = struct.unpack_from(
            "<H", raw, optional
        )[0]

        is64 = magic == 0x20B

        data_dir = optional + (
            112 if is64 else 96
        )

        section_offset = optional + optional_size

        sections = []

        for index in range(min(section_count, 96)):

            pos = section_offset + index * 40

            if pos + 40 > len(raw):
                break

            name = raw[pos:pos + 8].rstrip(
                b"\0"
            ).decode("ascii", "replace")

            virtual_size, virtual_address, raw_size, raw_pointer = (
                struct.unpack_from("<IIII", raw, pos + 8)
            )

            content = b""

            if (
                raw_pointer < len(raw)
                and raw_size > 0
            ):
                content = raw[
                    raw_pointer:
                    min(len(raw), raw_pointer + raw_size)
                ]

            section_entropy = entropy(content)

            sections.append({
                "name": name,
                "virtual_size": virtual_size,
                "raw_size": raw_size,
                "entropy": round(section_entropy, 3)
            })

            if (
                section_entropy > 7.2
                and raw_size > 4096
            ):
                add(
                    report,
                    "medium",
                    f"قسم PE عالي العشوائية: {name}",
                    f"Entropy={section_entropy:.2f}",
                    "قد يدل على ضغط أو تشفير، وليس دليلاً قاطعاً على البرمجيات الخبيثة.",
                    "افحص القسم بأداة تحليل PE متخصصة.",
                    "متوسط"
                )

        report["details"]["pe"] = {
            "machine": hex(machine),
            "is_64_bit": is64,
            "sections": sections,
            "timestamp_raw": timestamp,
            "characteristics": hex(characteristics)
        }

        certificate_entry = data_dir + 8 * 4

        if certificate_entry + 8 <= len(raw):

            cert_offset, cert_size = struct.unpack_from(
                "<II", raw, certificate_entry
            )

            report["details"]["authenticode_present"] = bool(
                cert_offset and cert_size
            )

            if not cert_offset or not cert_size:
                add(
                    report,
                    "low",
                    "لم يظهر جدول Authenticode",
                    "لم يتم العثور على جدول شهادة في PE.",
                    "غياب التوقيع لا يعني أن الملف خبيث.",
                    "فضّل البرامج الموقعة من ناشر معروف.",
                    "عالٍ"
                )

        try:
            import pefile

            pe = pefile.PE(data=raw)

            imports = []

            for entry in getattr(
                pe, "DIRECTORY_ENTRY_IMPORT", []
            ):

                dll = (
                    entry.dll.decode(
                        "ascii", "replace"
                    )
                    if entry.dll else ""
                )

                functions = [
                    item.name.decode(
                        "ascii", "replace"
                    )
                    if item.name else str(item.ordinal)
                    for item in entry.imports[:200]
                ]

                imports.append({
                    "dll": dll,
                    "functions": functions
                })

            report["details"]["imports"] = imports

            import_text = " ".join(
                function
                for item in imports
                for function in item["functions"]
            ).lower()

            for indicator in (
                "writeprocessmemory",
                "createremotethread",
                "setwindowshookex",
                "internetopena",
                "urldownloadtofile"
            ):

                if indicator in import_text:
                    add(
                        report,
                        "medium",
                        f"استيراد API حساس: {indicator}",
                        "ظهر ضمن جدول Imports.",
                        "قد يستخدمه برنامج مشروع أو خبيث.",
                        "راجع مواضع الاستدعاء وسياقها.",
                        "متوسط"
                    )

        except ImportError:
            report["details"]["imports_note"] = (
                "يمكن تثبيت pefile لتحليل Imports: "
                "pip install pefile"
            )

    except Exception as exc:
        add(
            report,
            "medium",
            "تعذر تحليل بعض حقول PE",
            str(exc),
            "قد تكون البنية غير قياسية.",
            "افحص الملف بأداة PE متخصصة.",
            "عالٍ"
        )


def analyze_file(file_name):

    path = Path(file_name).expanduser().resolve()

    if not path.is_file():
        raise FileNotFoundError("الملف غير موجود.")

    if path.stat().st_size > MAX_FILE_SIZE:
        raise ValueError("حجم الملف أكبر من 300MB.")

    extension = path.suffix.lower()

    if extension not in (".exe", ".apk"):
        raise ValueError("الامتدادات المدعومة EXE وAPK.")

    raw = path.read_bytes()

    report = report_new(
        "Static File Security Analysis",
        path
    )

    report["file"] = {
        "name": path.name,
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "extension": extension
    }

    strings = strings_from_bytes(raw)

    combined = "\n".join(strings).lower()

    report["details"]["embedded_urls"] = sorted(
        set(
            re.findall(
                r"https?://[^\s\"'<>]+",
                "\n".join(strings),
                re.I
            )
        )
    )[:200]

    for level, indicators in INDICATORS.items():

        for indicator in indicators:

            if indicator in combined:
                add(
                    report,
                    level,
                    f"مؤشر نصي محتمل: {indicator}",
                    "تم العثور على النص داخل الملف.",
                    "وجود النص لا يثبت تنفيذ وظيفة ضارة.",
                    "افحص موضع استخدام النص في الكود.",
                    "منخفض"
                )

    report["details"]["interesting_strings"] = [
        item[:250]
        for item in strings
        if any(
            word in item.lower()
            for word in (
                "powershell",
                "cmd.exe",
                "appdata",
                "camera",
                "microphone",
                "location",
                "sms",
                "password",
                "token",
                "startup"
            )
        )
    ][:200]

    if extension == ".apk":
        analyze_apk(path, report)
    else:
        analyze_pe(raw, report)

    clamscan = shutil.which("clamscan")

    if clamscan:

        result = run_command([
            clamscan,
            "--no-summary",
            str(path)
        ], timeout=120)

        if result:

            output = result.stdout + result.stderr

            report["details"]["clamav"] = output[:3000]

            if "FOUND" in output:
                add(
                    report,
                    "high",
                    "ClamAV رصد تهديداً",
                    output.strip(),
                    "محرك مضاد الفيروسات صنف الملف كتهديد.",
                    "اعزل الملف ولا تشغله.",
                    "عالٍ"
                )

    report["analysis_limits"] = [
        "التحليل ساكن ولا يشغّل الملف.",
        "لا يثبت غياب التجسس أو البرمجيات الخبيثة.",
        "صلاحيات Android لا تثبت التجسس وحدها.",
        "تحليل Manifest قد يكون محدوداً دون أدوات Android.",
        "المؤشرات النصية احتمالية وتحتاج مراجعة يدوية."
    ]

    return finish(report)


def save_report(report, formats, output="reports"):

    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)

    stamp = datetime.datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    target = re.sub(
        r"[^A-Za-z0-9_.-]+",
        "_",
        str(report["target"])
    )[-45:]

    base = folder / f"Hax203_{target}_{stamp}"

    saved = []

    for fmt in formats:

        fmt = fmt.lower().strip()

        if fmt not in ("html", "json", "txt", "csv"):
            continue

        destination = Path(
            str(base) + "." + fmt
        )

        if fmt == "json":

            destination.write_text(
                json.dumps(
                    report,
                    ensure_ascii=False,
                    indent=2
                ),
                encoding="utf-8"
            )

        elif fmt == "txt":

            lines = [
                "Hax203 Security Report",
                f"Target: {report['target']}",
                f"Verdict: {report['verdict']}",
                f"Risk: {report['risk_level_ar']}",
                f"Risk Score: {report['risk_score']}",
                f"Findings: {report['finding_count']}",
                "=" * 70
            ]

            for item in report["findings"]:

                lines.extend([
                    f"[{item['severity'].upper()}] {item['title']}",
                    f"Evidence: {item['evidence']}",
                    f"Impact: {item['impact']}",
                    f"Fix: {item['remediation']}",
                    f"Confidence: {item['confidence']}",
                    f"Reference: {item['reference']}",
                    ""
                ])

            lines.extend([
                "DETAILS",
                json.dumps(
                    report["details"],
                    ensure_ascii=False,
                    indent=2
                )
            ])

            destination.write_text(
                "\n".join(lines),
                encoding="utf-8"
            )

        elif fmt == "csv":

            fields = [
                "severity",
                "title",
                "evidence",
                "impact",
                "remediation",
                "confidence",
                "reference"
            ]

            with destination.open(
                "w",
                newline="",
                encoding="utf-8-sig"
            ) as file:

                writer = csv.DictWriter(
                    file,
                    fieldnames=fields
                )

                writer.writeheader()
                writer.writerows(report["findings"])

        elif fmt == "html":

            rows = ""

            for item in report["findings"]:

                rows += "<tr>"

                for key in (
                    "severity",
                    "title",
                    "evidence",
                    "impact",
                    "remediation",
                    "confidence",
                    "reference"
                ):

                    rows += (
                        "<td>"
                        + html.escape(str(item.get(key, "")))
                        + "</td>"
                    )

                rows += "</tr>"

            details = html.escape(
                json.dumps(
                    report["details"],
                    ensure_ascii=False,
                    indent=2
                )
            )

            page = f"""<!doctype html>
<html lang="ar" dir="rtl">
<meta charset="utf-8">
<title>Hax203 Security Report</title>
<style>
body{{font-family:Arial;background:#0b1220;color:#e5edf8;margin:25px}}
main{{max-width:1200px;margin:auto}}
section{{background:#17243a;padding:18px;border-radius:12px;margin:16px 0;overflow:auto}}
table{{width:100%;border-collapse:collapse}}
td,th{{padding:10px;border-bottom:1px solid #34445d;text-align:right;vertical-align:top}}
th{{color:#7dd3fc}}
pre{{white-space:pre-wrap;overflow-wrap:anywhere}}
</style>
<main>
<h1>Hax203 — تقرير أمني</h1>
<p>المطور: مشتعل</p>
<section>
<h2>{html.escape(report['tool'])}</h2>
<p>الهدف: {html.escape(report['target'])}</p>
<p>النتيجة: {html.escape(report['verdict'])}</p>
<p>مستوى الخطورة: {html.escape(report['risk_level_ar'])}</p>
<p>درجة المخاطر: {report['risk_score']}/100</p>
<p>عدد النتائج: {report['finding_count']}</p>
</section>
<section>
<h2>النتائج والأدلة والإصلاحات</h2>
<table>
<tr>
<th>الخطورة</th><th>النتيجة</th><th>الدليل</th>
<th>الأثر</th><th>الإصلاح</th><th>الثقة</th><th>المسار</th>
</tr>
{rows}
</table>
</section>
<section>
<h2>التفاصيل</h2>
<pre>{details}</pre>
</section>
<p>النتائج لا تمثل ضماناً أمنياً.</p>
</main>
</html>"""

            destination.write_text(
                page,
                encoding="utf-8"
            )

        saved.append(str(destination.resolve()))

    return saved


def print_report(report):

    print("\n" + "=" * 70)
    print("الهدف:", report["target"])
    print("النتيجة:", report["verdict"])
    print("مستوى الخطورة:", report["risk_level_ar"])
    print("درجة المخاطر:", report["risk_score"], "/100")
    print("عدد النتائج:", report["finding_count"])
    print("=" * 70)

    if not report["findings"]:
        print("لم يتم رصد نتائج ضمن الاختبارات المنفذة.")
        print("هذا لا يعني أن الهدف آمن.")

    for item in report["findings"]:

        print(
            f"\n[{item['severity'].upper()}] "
            f"{item['title']}"
        )

        print("الدليل:", item["evidence"])
        print("الأثر:", item["impact"])
        print("الإصلاح:", item["remediation"])
        print("الثقة:", item["confidence"])

        if item["reference"]:
            print("المسار:", item["reference"])

    print("=" * 70)


def export_report(report):

    value = input(
        "صيغ التقرير [html,json,txt,csv] "
        "اتركه فارغاً لاستخدام الكل: "
    ).strip()

    formats = (
        [x.strip() for x in value.split(",")]
        if value
        else ["html", "json", "txt", "csv"]
    )

    for path in save_report(report, formats):
        print("[+] تم حفظ التقرير:", path)


def developer_section():

    print("""
================================================
Hax203
Developer: مشتعل

A channel by an Arab Muslim Ethical hacker
seeking to spread goodness and sound technology
among you, to steer clear of the children of the clowns.

قناة يديرها هاكر أخلاقي عربي مسلم يسعى لنشر
الخير والتكنولوجيا السليمة بينكم،
لتجنب أبناء المهرجين.

Telegram:
https://t.me/X909L

YouTube:
https://www.youtube.com/@Q1_X23

GitHub:
https://github.com/DEVFID12

Facebook:
https://www.facebook.com/share/1CY3erqFJ9/
================================================
""")


def menu():

    while True:

        print(r"""
 _   _ ____  ___ ____  ___ _____
| | | |  _ \|_ _|___ \/ _ \___ /
| |_| | |_) || |  __) | | | ||_ \
|  _  |  __/ | | / __/| |_| |__) |
|_| |_|_|   |___|_____| \___/____/
""")

        print(
            f"{APP} | White Hat Security Toolkit "
            f"| v{VERSION}"
        )

        print("[1] فحص رابط")
        print("[2] تدقيق موقع بتصريح")
        print("[3] تدقيق موسع والبحث عن ملفات مكشوفة")
        print("[4] تحليل EXE / APK")
        print("[5] قسم المطور")
        print("[6] خروج")

        choice = input("\nHax203 > ").strip()

        try:

            if choice == "1":

                url = normalize_url(
                    input("الرابط: ")
                )

                report = scan_url(url)

            elif choice in ("2", "3"):

                url = normalize_url(
                    input("رابط الموقع: ")
                )

                confirm = input(
                    "هل تملك الموقع أو لديك تصريح مكتوب؟ "
                    "اكتب YES للتأكيد: "
                ).strip()

                if confirm != "YES":
                    print("تم الإلغاء.")
                    continue

                report = audit_website(
                    url,
                    authorized=True,
                    deep=(choice == "3")
                )

            elif choice == "4":

                file_name = input(
                    "مسار ملف EXE/APK: "
                ).strip().strip('"')

                report = analyze_file(file_name)

            elif choice == "5":

                developer_section()
                input("Enter للعودة...")
                continue

            elif choice == "6":
                break

            else:
                print("اختيار غير صحيح.")
                continue

            print_report(report)
            export_report(report)

        except KeyboardInterrupt:
            print("\nتم إيقاف العملية.")

        except Exception as exc:
            print(
                "[!] خطأ:",
                type(exc).__name__,
                str(exc)
            )

        input("\nEnter للعودة للقائمة...")


def main():

    parser = argparse.ArgumentParser(
        description="Hax203 White Hat Security Toolkit"
    )

    parser.add_argument("--url")
    parser.add_argument("--website")
    parser.add_argument("--authorized", action="store_true")
    parser.add_argument("--deep", action="store_true")
    parser.add_argument("--file")
    parser.add_argument(
        "--formats",
        default="html,json,txt,csv"
    )
    parser.add_argument(
        "--output",
        default="reports"
    )
    parser.add_argument(
        "--developer",
        action="store_true"
    )

    args = parser.parse_args()

    try:

        if args.developer:
            developer_section()
            return

        if args.url:
            report = scan_url(
                normalize_url(args.url)
            )

        elif args.website:
            report = audit_website(
                normalize_url(args.website),
                authorized=args.authorized,
                deep=args.deep
            )

        elif args.file:
            report = analyze_file(args.file)

        else:
            menu()
            return

        print_report(report)

        formats = [
            x.strip()
            for x in args.formats.split(",")
            if x.strip()
        ]

        for path in save_report(
            report,
            formats,
            args.output
        ):
            print("[+] Report:", path)

    except Exception as exc:

        print(
            "[!] Error:",
            type(exc).__name__,
            str(exc)
        )

        sys.exit(2)


if __name__ == "__main__":
    main()
