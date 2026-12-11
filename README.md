
<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=800&size=34&duration=2600&pause=900&color=38BDF8&center=true&vCenter=true&width=760&height=70&lines=Hax203;WHITE+HAT+SECURITY+TOOLKIT;SCAN+%E2%80%A2+AUDIT+%E2%80%A2+ANALYZE" alt="Hax203" />

# Hax203
### White Hat Security Toolkit

**أداة أمن سيبراني متعددة المهام تعمل من خلال Terminal باستخدام Python.**

<p>
  <img src="https://img.shields.io/badge/Version-2.1.0-0284c7?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Python-3.9%2B-2563eb?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20Termux-15803d?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Type-White%20Hat%20Security-0f172a?style=for-the-badge" />
</p>

**SCAN • AUDIT • ANALYZE • PROTECT**

</div>

---

## ◈ نبذة عن Hax203

**Hax203** أداة أمن سيبراني مكتوبة بلغة Python، صُممت لتوفير مجموعة من أدوات الفحص والتحليل الأمني من خلال واجهة Terminal واحدة.

تعمل الأداة على أنظمة متعددة، وتقدم ثلاث وظائف أساسية:

1. **URL Security Scanner:** تحليل الروابط واكتشاف مؤشرات الروابط المشبوهة.
2. **Website Security Audit:** تدقيق أمني للمواقع المصرح بفحصها، مع مراجعة إعدادات الحماية والملفات المكشوفة المحتملة.
3. **EXE / APK Analyzer:** تحليل التطبيقات والملفات التنفيذية بحثاً عن مؤشرات برمجيات التجسس أو السلوك المشبوه دون تشغيلها.

> الأداة مخصصة للاستخدام الأخلاقي والتعليمي والدفاعي. نتائج الفحص مؤشرات مساعدة وليست ضماناً بأن الموقع أو الملف آمن أو ضار.

## ◈ المميزات الرئيسية

### 🔗 1. URL Security Scanner

- تحليل عناوين HTTP وHTTPS.
- فحص DNS وعناوين IP.
- متابعة استجابات HTTP وإعادة التوجيه.
- مراجعة شهادة TLS عند توفرها.
- اكتشاف استخدام عناوين IP بدلاً من أسماء النطاقات.
- رصد Punycode وبعض أنماط الروابط المشبوهة.
- اكتشاف بيانات اعتماد ظاهرة داخل الرابط.
- عرض مؤشرات الخطورة بصورة منظمة.

### 🌐 2. Website Security Audit

- مراجعة ترويسات الحماية الأمنية.
- فحص إعدادات HTTPS وTLS.
- مراجعة خصائص ملفات تعريف الارتباط.
- تحليل إعدادات CORS.
- مراجعة DNS واستجابة الخادم.
- اكتشاف ملفات robots.txt وsitemap.xml وsecurity.txt.
- البحث المحدود عن ملفات حساسة مكشوفة مثل:
  - `.env`
  - `.git/HEAD`
  - ملفات النسخ الاحتياطية.
  - ملفات قواعد البيانات.
  - ملفات الإعدادات.
  - ملفات معلومات الخادم.
- تسجيل حالة الاستجابة ونوع المحتوى وحجمه عند توفره.

**ملاحظة:** اكتشاف مسار محتمل لا يعني بالضرورة أن الملف مكشوف فعلياً؛ بعض المواقع تعيد صفحة واحدة لكل المسارات، لذلك يجب التحقق من النتائج يدوياً.

### 📱 3. APK Security Analyzer

- تحليل بنية APK دون تثبيته أو تشغيله.
- حساب بصمة SHA-256.
- مراجعة AndroidManifest عند توفر أدوات فك الترميز.
- استخراج النصوص من ملفات DEX.
- البحث عن مؤشرات مشبوهة.
- مراجعة الصلاحيات الحساسة.
- اكتشاف الروابط والعناوين المضمنة.
- رصد المكتبات الأصلية Native Libraries.
- الاستفادة من أدوات Android الخارجية عند تثبيتها.

### 💻 4. EXE Security Analyzer

- تحليل بنية ملفات PE.
- حساب SHA-256.
- استخراج النصوص المقروءة.
- البحث عن مؤشرات مشبوهة.
- مراجعة أقسام الملف وEntropy.
- قراءة معلومات الاستيراد عند توفر مكتبة التحليل الاختيارية.
- رصد وجود بيانات مرتبطة بالتوقيع الرقمي.
- إمكانية الاستفادة من ClamAV عند تثبيته.

> وجود بيانات توقيع داخل الملف لا يعني وحده أن التوقيع صحيح أو أن الملف موثوق.

## ◈ الأنظمة المدعومة

| النظام | الدعم |
|---|---|
| Windows | مدعوم |
| Kali Linux | مدعوم |
| Parrot OS | مدعوم |
| Debian / Ubuntu | مدعوم |
| Linux | مدعوم |
| Termux | مدعوم بحسب توفر المتطلبات |
| Android | عبر Termux |

## ◈ واجهة الأداة

```text
 _   _ ____  ___ ____  ___ _____
| | | |  _ \|_ _|___ \/ _ \___ /
| |_| | |_) || |  __) | | | ||_ \
|  _  |  __/ | | / __/| |_| |__) |
|_| |_|_|   |___|_____|\___/____/

       Hax203 | White Hat Security Toolkit
                 Developer: مشتعل

  [1] URL Security Scanner
  [2] Website Security Audit
  [3] EXE / APK Analyzer
  [4] Developer Information
  [5] Exit

  Hax203 >
```

## ◈ التثبيت والتشغيل

### المتطلبات

- Python 3.9 أو أحدث.
- اتصال بالإنترنت عند فحص الروابط والمواقع.
- Git لتنزيل المشروع.
- بعض الوظائف المتقدمة تستفيد من أدوات خارجية اختيارية.

### 1. تنزيل المشروع

```bash
git clone https://github.com/DEVFID12/hax203.git
cd hax203
```

### 2. تشغيل الأداة

**Windows:**

```powershell
python Hax203.py
```

**Kali / Parrot / Linux:**

```bash
python3 Hax203.py
```

**Termux:**

```bash
pkg update
pkg install python git
git clone https://github.com/DEVFID12/hax203.git
cd hax203
python Hax203.py
```

## ◈ الاستخدام من سطر الأوامر

### فحص رابط

```bash
python Hax203.py --url https://example.com
```

### تدقيق موقع بتصريح

```bash
python Hax203.py --website https://example.com --authorized
```

لا تستخدم هذا الخيار إلا إذا كنت مالك الموقع أو لديك تصريح واضح بفحصه.

### فحص أعمق للمسارات المحتملة

```bash
python Hax203.py --website https://example.com --authorized --deep
```

هذا الفحص محدود، ولا يقوم بتنزيل محتويات الملفات الحساسة.

### تحليل ملف EXE

```bash
python Hax203.py --file sample.exe
```

### تحليل ملف APK

```bash
python Hax203.py --file application.apk
```

### تحديد صيغ التقارير

```bash
python Hax203.py --url https://example.com --formats html,json,txt,csv
```

### تحديد مجلد حفظ النتائج

```bash
python Hax203.py --file application.apk --output reports
```

### معلومات المطور

```bash
python Hax203.py --developer
```

## ◈ أدوات إضافية اختيارية

يمكن الاستفادة من الأدوات التالية لتحسين بعض عمليات التحليل:

| الأداة | الاستخدام |
|---|---|
| pefile | تحليل تفاصيل ملفات PE |
| ClamAV | فحص الملفات باستخدام قواعد مكافحة البرمجيات الضارة |
| aapt | قراءة معلومات تطبيقات Android |
| apkanalyzer | تحليل APK وManifest |
| apksigner | التحقق من توقيعات APK |
| JADX | فك وتحليل كود تطبيقات Android |

تثبيت مكتبة PE الاختيارية:

```bash
pip install pefile
```

تثبيت ClamAV وأدوات Android يتم وفق مدير الحزم ونظام التشغيل المستخدم.

## ◈ التقارير

يمكن تصدير نتائج الفحص بعدة صيغ:

| الصيغة | الاستخدام |
|---|---|
| HTML | تقرير منسق للمتصفح |
| JSON | بيانات منظمة للتحليل البرمجي |
| TXT | تقرير نصي |
| CSV | فتح النتائج في برامج الجداول |

يتم حفظ التقارير داخل مجلد `reports` افتراضياً، ويمكن تحديد مجلد آخر.

## ◈ فهم نتائج الفحص

تستخدم الأداة مؤشرات ودرجات إرشادية لتسهيل مراجعة النتائج.

| التصنيف | المعنى |
|---|---|
| منخفض | مؤشرات محدودة |
| متوسط | يحتاج إلى مراجعة |
| مرتفع | توجد مؤشرات تستحق التحقيق |
| حرج | توجد مؤشرات قوية تستلزم فحصاً فورياً |

**تنبيه مهم:**

- لا تعني الدرجة المنخفضة أن الملف آمن.
- لا تعني الدرجة المرتفعة أن الملف خبيث بشكل مؤكد.
- قد تظهر نتائج إيجابية كاذبة.
- قد تفشل الأدوات في اكتشاف البرمجيات المتخفية أو المشفرة.
- يجب مراجعة النتائج باستخدام أدوات أمنية موثوقة أخرى.

## ◈ الخصوصية والأمان

- تحليل ملفات EXE وAPK يتم دون تشغيلها.
- لا تعتمد الأداة على رفع الملفات تلقائياً إلى خدمات خارجية.
- فحص المواقع والروابط يتطلب إرسال طلبات شبكة إلى الوجهة المحددة.
- يجب مراجعة التقارير قبل مشاركتها لأنها قد تحتوي على معلومات مستخرجة من الملفات أو المواقع.
- لا تستخدم الأداة على أنظمة لا تملكها أو لا تملك تصريحاً بفحصها.

## ◈ حدود الأداة

Hax203 أداة فحص وتحليل أولي، وليست بديلاً عن منصة تحليل برمجيات خبيثة احترافية.

لا تقدم النسخة الحالية:

- ضماناً باكتشاف جميع أنواع التجسس.
- تحليلاً ديناميكياً كاملاً داخل Sandbox.
- ضماناً باكتشاف جميع الثغرات.
- استغلالاً تلقائياً للثغرات.
- تجاوز أنظمة تسجيل الدخول أو الحماية.
- حكماً نهائياً بسلامة أي ملف أو موقع.

---

<div align="center">

## ◈ Developer

# مشتعل

**A channel by an Arab Muslim Ethical hacker seeking to spread goodness and sound technology among you, to steer clear of the children of the clowns.**

قناة يديرها هاكر أخلاقي عربي مسلم يسعى لنشر الخير والتكنولوجيا السليمة بينكم، لتجنب أبناء المهرجين.

</div>

## ◈ التواصل والروابط

<div align="center">

| المنصة | الرابط |
|---|---|
| Telegram | [X909L](https://t.me/X909L) |
| YouTube | [@Q1_X23](https://www.youtube.com/@Q1_X23) |
| GitHub | [DEVFID12](https://github.com/DEVFID12) |
| Facebook | [صفحة المطور](https://www.facebook.com/share/1CY3erqFJ9/) |
| Repository | [Hax203](https://github.com/DEVFID12/hax203) |

---

**Hax203 — افحص، حلّل، واحمِ.**

<sub>Learn responsibly. Analyze carefully. Help make technology safer.</sub>

</div>
