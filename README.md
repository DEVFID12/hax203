<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=700&size=30&pause=900&color=38BDF8&center=true&vCenter=true&width=700&lines=Hax203;WHITE+HAT+SECURITY+TOOLKIT;Analyze.+Audit.+Understand." alt="Hax203 animated title" />

<p>
  <strong>أداة أمن سيبراني وايت هات تعمل من سطر الأوامر</strong><br>
  <strong>A cross-platform, terminal-based White Hat security toolkit</strong>
</p>

<p>
  <img src="https://img.shields.io/badge/Version-1.0.0-0ea5e9?style=for-the-badge" alt="Version 1.0.0">
  <img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Dependencies-Standard%20Library-16a34a?style=for-the-badge" alt="Standard Library">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20Kali-64748b?style=for-the-badge" alt="Platforms">
</p>

<p>
  <a href="https://t.me/X909L">Telegram</a> •
  <a href="https://www.youtube.com/@Q1_X23">YouTube</a> •
  <a href="https://github.com/DEVFID12">GitHub</a> •
  <a href="https://www.facebook.com/share/1CY3erqFJ9/">Facebook</a>
</p>

</div>

---

<div dir="rtl">

## ◈ نبذة عن Hax203

**Hax203** أداة أمن سيبراني مكتوبة بلغة **Python**، صُممت لتوفير مجموعة من الفحوصات الأمنية الأولية من خلال واجهة Terminal بسيطة ومنظمة.

تجمع النسخة الحالية بين ثلاثة أقسام رئيسية:

1. **فحص أمان الروابط** وتحليل بعض مؤشرات الخطورة.
2. **تدقيق أمني سلبي للمواقع** التي تملكها أو لديك تصريح باختبارها.
3. **تحليل ثابت لملفات EXE وAPK** بحثاً عن مؤشرات قد ترتبط بالبرمجيات الخبيثة أو التجسس.

تعمل الأداة من سطر الأوامر، وتحفظ نتائج الفحوصات في تقارير قابلة للقراءة والمشاركة.

> **تنبيه:** Hax203 في إصدارها الحالي أداة فحص أولي وليست بديلاً عن التحليل الجنائي الرقمي أو منصات اختبار الاختراق المتخصصة. النتائج مؤشرات مساعدة وليست إثباتاً قاطعاً على سلامة الملف أو إصابته.

</div>

## ◈ Main Features

<table>
<tr>
<td width="33%" valign="top">

### 🔗 URL Security Scanner

- HTTP / HTTPS inspection
- DNS resolution
- TLS certificate inspection
- Redirect destination detection
- IP-based URL indicator
- Punycode domain indicator
- Embedded credentials indicator
- Basic suspicious-page text indicators
- Risk score

</td>
<td width="33%" valign="top">

### 🌐 Website Security Audit

- Authorized passive checks
- HTTP response inspection
- Security header review
- Server banner observation
- DNS lookup
- TLS version inspection
- `robots.txt` discovery
- `security.txt` discovery
- Findings and risk score

</td>
<td width="33%" valign="top">

### 📦 EXE / APK Analyzer

- Static file analysis
- SHA-256 fingerprint
- File size and type checks
- Printable string extraction
- Embedded URL discovery
- Suspicious string indicators
- APK archive inspection
- Sensitive Android permission indicators
- DEX and native library discovery

</td>
</tr>
</table>

## ◈ Reports

كل عملية فحص يمكن حفظها بأكثر من صيغة:

| Format | الاستخدام |
|:---:|---|
| `HTML` | تقرير منسق للعرض في المتصفح |
| `JSON` | بيانات منظمة للتحليل والمعالجة |
| `TXT` | تقرير نصي بسيط |
| `CSV` | نتائج قابلة للفتح في برامج الجداول |

يتم إنشاء مجلد `reports` تلقائياً عند حفظ التقارير.

## ◈ Preview — Workflow

```mermaid
flowchart TD
    A([Start Hax203]) --> B{Choose a module}
    B --> C[URL Security Scanner]
    B --> D[Authorized Website Audit]
    B --> E[EXE / APK Static Analyzer]
    C --> F[Analyze indicators]
    D --> F
    E --> F
    F --> G[Calculate indicative risk score]
    G --> H{Export report}
    H --> I[HTML]
    H --> J[JSON]
    H --> K[TXT]
    H --> L[CSV]
    I --> M([Saved in reports/])
    J --> M
    K --> M
    L --> M
```

## ◈ Requirements

- Python **3.9 or newer**
- Internet connection for URL and website checks
- No third-party Python packages are required by the current script

## ◈ Installation

### 1. Clone the repository

```bash
git clone https://github.com/DEVFID12/Hax203.git
cd Hax203
```

### 2. Run the tool

**Windows**
```bash
python Hax203.py
```

**Linux / Kali Linux / Parrot OS**
```bash
python3 Hax203.py
```

**Termux**
```bash
python Hax203.py
```

> تأكد من تثبيت Python وإتاحته في PATH قبل التشغيل.

## ◈ Usage

### Interactive menu

```bash
python Hax203.py
```

### Scan a URL

```bash
python Hax203.py --url https://example.com
```

### Analyze an EXE file

```bash
python Hax203.py --file sample.exe
```

### Analyze an APK file

```bash
python Hax203.py --file application.apk
```

### Run an authorized website audit

```bash
python Hax203.py --website https://example.com --authorized
```

لا تستخدم خيار `--authorized` إلا إذا كنت مالك الموقع أو لديك تصريح واضح ومسبق بإجراء الفحص.

### Choose report formats

```bash
python Hax203.py --url https://example.com --formats html,json,txt,csv
```

### Choose a report directory

```bash
python Hax203.py --file application.apk --output reports
```

### Display developer information

```bash
python Hax203.py --developer
```

## ◈ Risk Assessment

تعرض Hax203 درجة خطورة إرشادية من **0 إلى 100** اعتماداً على المؤشرات التي يرصدها الفحص.

| Score | Level |
|:---:|:---|
| `0–19` | منخفض |
| `20–44` | متوسط |
| `45–69` | مرتفع |
| `70–100` | حرج |

**مهم:** هذه الدرجة ليست احتمالاً إحصائياً للإصابة، ولا تمثل حكماً نهائياً على الموقع أو الملف. قد تظهر مؤشرات سليمة في برامج مشروعة، وقد تفشل الفحوصات الثابتة في اكتشاف تهديدات مخفية أو متعددة المراحل.

## ◈ Privacy & Safety

- لا تشغّل الأداة ملفات EXE أو APK التي تحللها.
- تحليل EXE وAPK في هذا الإصدار **تحليل ثابت**.
- لا ترفع الأداة الملفات تلقائياً إلى خدمات خارجية.
- فحص الروابط والمواقع يتطلب إرسال طلبات شبكة إلى الوجهة المحددة.
- قد يتضمن التقرير عناوين وروابط ونصوصاً مستخرجة من الملف أو الموقع؛ راجع التقرير قبل مشاركته.
- لا تعتبر نتيجة الفحص ضماناً بأن الملف آمن أو خالٍ من التجسس.

## ◈ Authorized Use Only

Hax203 مخصصة للتعلم والفحص الأمني المسؤول.

**لا تستخدم تدقيق المواقع إلا على الأنظمة التي تملكها أو لديك تصريح صريح من مالكها.** يتحمل المستخدم مسؤولية التأكد من أن الفحص قانوني ومسموح به، والالتزام بنطاق التصريح.

---

<div dir="rtl">

## ◈ قسم المطور | Developer

**مشتعل — مشتغل بالأمن السيبراني الأخلاقي**

A channel by an Arab Muslim Ethical hacker seeking to spread goodness and sound technology among you, to steer clear of the children of the clowns.

قناة يديرها هاكر أخلاقي عربي مسلم يسعى لنشر الخير والتكنولوجيا السليمة بينكم، لتجنب أبناء المهرجين.

</div>

<div align="center">

| Platform | Official link |
|:---:|:---|
| Telegram | [t.me/X909L](https://t.me/X909L) |
| YouTube | [@Q1_X23](https://www.youtube.com/@Q1_X23) |
| GitHub | [DEVFID12](https://github.com/DEVFID12) |
| Facebook | [Developer page](https://www.facebook.com/share/1CY3erqFJ9/) |

<br>

**Hax203** · Built with Python · Developer: **مشتعل**

<sub>Use knowledge responsibly. Build, protect, and spread good technology.</sub>

</div>
