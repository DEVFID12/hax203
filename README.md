<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=800&size=34&duration=2600&pause=900&color=38BDF8&center=true&vCenter=true&width=760&height=70&lines=Hax203;WHITE+HAT+SECURITY+TOOLKIT;SCAN+%E2%80%A2+AUDIT+%E2%80%A2+ANALYZE" alt="Hax203 animated heading" />

<p><b>أداة أمن سيبراني من سطر الأوامر — بسيطة، واضحة، ومتعددة الاستخدامات</b></p>
<p><b>A lightweight, terminal-based security toolkit built with Python.</b></p>

<p>
  <a href="https://github.com/DEVFID12/Hax203"><img src="https://img.shields.io/badge/Project-Hax203-0f172a?style=for-the-badge&logo=github" alt="Hax203"></a>
  <img src="https://img.shields.io/badge/Version-1.0.0-0284c7?style=for-the-badge" alt="Version 1.0.0">
  <img src="https://img.shields.io/badge/Python-3.9%2B-2563eb?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/Dependencies-Standard%20Library-15803d?style=for-the-badge" alt="No third-party dependencies">
</p>

<p>
  <a href="#-الميزات">الميزات</a> ·
  <a href="#-التثبيت">التثبيت</a> ·
  <a href="#-الاستخدام">الاستخدام</a> ·
  <a href="#-التقارير">التقارير</a> ·
  <a href="#-الأمان-والاستخدام-المسؤول">الاستخدام المسؤول</a> ·
  <a href="#-المطور">المطور</a>
</p>

</div>

---

## ◈ ما هي Hax203؟

**Hax203** أداة White Hat Security مكتوبة بلغة **Python**، تجمع في واجهة Terminal واحدة ثلاث مهام للفحص الأمني الأولي:

- فحص الروابط ومراجعة بعض مؤشرات الخطورة.
- إجراء تدقيق أمني سلبي للمواقع التي تملكها أو لديك تصريح بفحصها.
- تحليل ملفات **EXE** و **APK** تحليلاً ثابتاً دون تشغيلها.

تعرض الأداة النتائج في تقرير واضح، مع درجة خطورة إرشادية وإمكانية تصدير التقرير بعدة صيغ.

> **الحالة الحالية:** الإصدار 1.0.0. اقرأ قسم [حدود الفحص](#-حدود-الفحص) لفهم ما يفحصه هذا الإصدار وما لا يفحصه.

## ◈ الميزات

<table>
  <tr>
    <td width="33%" valign="top">
      <h3>🔗 URL Scanner</h3>
      <ul>
        <li>فحص HTTP وHTTPS</li>
        <li>حلّ DNS وعرض عناوين IP</li>
        <li>مراجعة شهادة TLS</li>
        <li>رصد إعادة التوجيه</li>
        <li>مؤشرات روابط IP وPunycode</li>
        <li>رصد بيانات الدخول داخل الرابط</li>
        <li>درجة خطورة إرشادية</li>
      </ul>
    </td>
    <td width="33%" valign="top">
      <h3>🌐 Website Audit</h3>
      <ul>
        <li>تدقيق سلبي للمواقع المصرح بها</li>
        <li>مراجعة ترويسات الحماية</li>
        <li>معلومات استجابة HTTP</li>
        <li>مراجعة DNS وTLS</li>
        <li>اكتشاف robots.txt</li>
        <li>اكتشاف security.txt</li>
        <li>نتائج وتوصيفات أولية</li>
      </ul>
    </td>
    <td width="33%" valign="top">
      <h3>📦 EXE / APK Analyzer</h3>
      <ul>
        <li>تحليل ثابت دون تشغيل الملف</li>
        <li>حساب بصمة SHA-256</li>
        <li>استخراج النصوص المقروءة</li>
        <li>اكتشاف الروابط المضمنة</li>
        <li>مراجعة مؤشرات مشبوهة</li>
        <li>فحص أرشيف APK</li>
        <li>رصد صلاحيات Android الحساسة</li>
      </ul>
    </td>
  </tr>
</table>

## ◈ واجهة الأداة

```text
 _   _ ____  ___ ____  ___ _____
| | | |  _ \|_ _|___ \/ _ \___ /
| |_| | |_) || |  __) | | | ||_ \
|  _  |  __/ | | / __/| |_| |__) |
|_| |_|_|   |___|_____|\___/____/

       Hax203 | White Hat Security Toolkit
                 Developer: مشتعل

  [1] فحص أمان رابط
  [2] تدقيق أمني لموقع (بتصريح فقط)
  [3] تحليل ملف EXE / APK
  [4] قسم المطور
  [5] خروج

  Hax203 >
```

## ◈ التثبيت

### المتطلبات

- Python **3.9 أو أحدث**.
- اتصال بالإنترنت لفحص الروابط والمواقع.
- لا تحتاج النسخة الحالية إلى تثبيت حزم Python خارجية.

### 1. تنزيل المشروع

```bash
git clone https://github.com/DEVFID12/Hax203.git
cd Hax203
```

### 2. تشغيل الأداة

**Windows**
```powershell
python Hax203.py
```

**Kali Linux / Parrot OS / Linux**
```bash
python3 Hax203.py
```

**Termux**
```bash
pkg update
pkg install python git
git clone https://github.com/DEVFID12/Hax203.git
cd Hax203
python Hax203.py
```

## ◈ الاستخدام

يمكنك تشغيل الأداة من القائمة التفاعلية، أو تمرير المهمة مباشرة من سطر الأوامر.

<details>
<summary><b>🔗 فحص رابط</b></summary>

```bash
python Hax203.py --url https://example.com
```

يفحص الرابط ويعرض المؤشرات التي استطاع جمعها.

</details>

<details>
<summary><b>🌐 تدقيق موقع تملك تصريحاً بفحصه</b></summary>

```bash
python Hax203.py --website https://example.com --authorized
```

لا تستخدم `--authorized` إلا إذا كنت مالك الموقع أو لديك تصريح واضح ومسبق بفحصه.

</details>

<details>
<summary><b>📦 تحليل ملف EXE</b></summary>

```bash
python Hax203.py --file sample.exe
```

</details>

<details>
<summary><b>📱 تحليل ملف APK</b></summary>

```bash
python Hax203.py --file application.apk
```

</details>

<details>
<summary><b>🧾 اختيار صيغ التقارير ومجلد الحفظ</b></summary>

```bash
python Hax203.py --url https://example.com --formats html,json,txt,csv
```

```bash
python Hax203.py --file application.apk --output reports
```

</details>

<details>
<summary><b>👨‍💻 عرض قسم المطور</b></summary>

```bash
python Hax203.py --developer
```

</details>

## ◈ التقارير

بعد كل عملية من القائمة التفاعلية، يمكنك اختيار صيغة أو أكثر لحفظ النتيجة.

| الصيغة | مناسبة لـ |
|:---:|---|
| **HTML** | عرض تقرير منسق في المتصفح |
| **JSON** | حفظ البيانات المنظمة ومعالجتها |
| **TXT** | قراءة النتائج كنص |
| **CSV** | فتح النتائج في برامج الجداول |

تُحفظ التقارير افتراضياً داخل مجلد `reports`، ويُنشأ المجلد تلقائياً عند الحاجة.

## ◈ فهم درجة الخطورة

تعرض الأداة درجة إرشادية من **0 إلى 100** وفق المؤشرات التي رصدتها أثناء الفحص.

| الدرجة | التصنيف |
|:---:|---|
| 0–19 | منخفض |
| 20–44 | متوسط |
| 45–69 | مرتفع |
| 70–100 | حرج |

**هذه الدرجة ليست احتمالاً إحصائياً للإصابة ولا حكماً نهائياً.** وجود مؤشر لا يعني بالضرورة أن الملف خبيث، وعدم ظهور مؤشرات لا يثبت أن الملف آمن.

## ◈ حدود الفحص

للحفاظ على الدقة والشفافية، هذه هي حدود الإصدار الحالي:

- فحص المواقع **سلبي ومحدود**؛ لا ينفذ استغلالاً للثغرات ولا اختبارات كلمات مرور.
- فحص EXE وAPK **ثابت**؛ لا يشغّل الملفات ولا يثبت التطبيقات.
- تحليل APK الحالي يقرأ بنية الأرشيف ويفحص مؤشرات الصلاحيات المتاحة في الـManifest؛ وقد لا يفك ترميز كل صيغ Android الثنائية.
- مؤشرات التجسس مبنية على أسماء وصلاحيات ونصوص ظاهرة؛ وقد تفوتها تقنيات الإخفاء أو السلوك الديناميكي.
- فحص الروابط يعتمد على الاستجابة المتاحة وقت الفحص، ولا يضمن اكتشاف كل صفحات التصيد أو المواقع الضارة.
- لا تتضمن النسخة الحالية فحصاً شاملاً للثغرات أو تحليلاً داخل Sandbox.

## ◈ الأمان والخصوصية والاستخدام المسؤول

- لا تشغّل الأداة الملفات التي تحللها.
- لا ترفع الأداة ملفات EXE أو APK تلقائياً إلى خدمة خارجية.
- فحص الرابط أو الموقع يرسل طلبات شبكة إلى الوجهة التي أدخلتها.
- قد يحتوي التقرير على روابط أو نصوص مستخرجة من الملف أو الموقع؛ راجعه قبل مشاركته.
- افحص فقط المواقع والأنظمة التي تملكها أو لديك تصريح صريح باختبارها.
- استخدم النتائج كإشارات للمراجعة، وليس كضمان أمني.

---

<div align="center">

## ◈ المطور

### مشتعل

**A channel by an Arab Muslim Ethical hacker seeking to spread goodness and sound technology among you, to steer clear of the children of the clowns.**

قناة يديرها هاكر أخلاقي عربي مسلم يسعى لنشر الخير والتكنولوجيا السليمة بينكم، لتجنب أبناء المهرجين.

</div>

<div align="center">

| المنصة | الرابط |
|:---:|:---|
| Telegram | [X909L](https://t.me/X909L) |
| YouTube | [@Q1_X23](https://www.youtube.com/@Q1_X23) |
| GitHub | [DEVFID12](https://github.com/DEVFID12) |
| Facebook | [صفحة المطور](https://www.facebook.com/share/1CY3erqFJ9/) |

<br>

**Hax203** · Python White Hat Security Toolkit

<sub>Learn responsibly. Analyze carefully. Help make technology safer.</sub>

</div>
