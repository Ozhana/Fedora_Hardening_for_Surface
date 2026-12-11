# 06 — AEGIS TCP-BBR / FQ | الدليل العربي الكامل والمستقل

**النسخة الأصلية:** `0.3.1-rc2` · **النظام المستهدف للتغييرات:** Fedora 44 على جهاز حقيقي أو جهاز افتراضي كامل · **التصنيف:** تحسين اختياري لإعدادات TCP، وليس وسيلة حماية أمنية.

[دليل الإنجليزية والتركية جنباً إلى جنب](README.md) · [الترخيص MIT](../LICENSE) · [أدلة الاختبار الميداني](docs/FIELD_ACCEPTANCE.md)

> **حدود الثقة:** تم اختبار تثبيت هذه النسخة وتطبيقها والتحقق منها ثم إعادة التشغيل على جهاز Surface واحد يعمل بـ Fedora 44. جرى رصد 14 اتصال TCP يستخدم BBR، وأكدت أداة Firewall Sentinel استمرار سلامة سياساتها. **لم يُجرَ اختبار الرجوع اليدوي (rollback) على هذا الجهاز، ولا اختبار انقطاع الكهرباء، ولا قياسات تثبت تحسين سرعة الشبكة أو استهلاك البطارية.** هذه الوثيقة مستقلة وتشرح كل أمر وأثره ونتيجته وحدود الاختبار.

## 1. ما وظيفة البرنامج بالضبط؟

يدير البرنامج إعدادين افتراضيين للنواة:

```ini
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
```

ملف الإعدادات الوحيد الذي يديره هو `/etc/sysctl.d/99-aegis-bbr.conf`، ويستخدم سجلاً خاصاً للعمليات تحت `/var/lib/fedora-hardening/tcp-bbr`. لا يغيّر قواعد nftables أو firewalld أو إعدادات NetworkManager أو إعدادات Wi-Fi أو مخازن الشبكة؛ ولا يستبدل إعداد `tc qdisc` لواجهات الشبكة التي تعمل بالفعل.

**توضيح مهم:** اختيار BBR افتراضياً يخص اتصالات TCP الجديدة، وليس بالضرورة كل اتصال TCP مفتوح سابقاً. أما `fq` فهو خيار افتراضي لطابور الحزم، وقد تستمر واجهة Wi-Fi في إظهار `noqueue`. ولا يتضمن البرنامج تسريعاً مضموناً للإنترنت أو تقليلاً مثبتاً لاستهلاك البطارية.

## 2. سلسلة الثقة وسلامة المصدر

حمّل المستودع المعتمد، ثم ادخل إلى الطبقة السادسة:

```bash
git clone https://github.com/Ozhana/Fedora_Hardening_for_Surface.git
cd Fedora_Hardening_for_Surface/06-TCP-BBR
sha256sum -c SHA256SUMS
```

**النتيجة المتوقعة:** تظهر كلمة `OK` لجميع ملفات الكتالوج. إذا ظهر `FAILED` فتوقف ولا تُشغل البرنامج بصلاحيات root. الكتالوج ليس توقيعاً رقمياً مستقلاً لهوية الناشر.

بصمة SHA-256 الصحيحة لملف `aegis-net-bbr.sh` في هذه النسخة:

```text
876b89b500901eecbf4ec86e0e656dc20da4908a90ad51ed87cce93ec1cdaf91
```

لا تستبدل الملف ببرنامج V8 القديم من مستودع آخر حتى لو كان اسمه مشابهاً.

## 3. اختبار الصياغة البرمجية والاختبارات غير المميزة بصلاحيات root

```bash
bash -n ./aegis-net-bbr.sh && echo BASH_SYNTAX_OK
bash ./tests/run.sh
```

**النتيجة المتوقعة:** `BASH_SYNTAX_OK`، ثم نجاح اختبارات الإصدار الموضحة في `docs/TESTING.md`. تفحص الاختبارات المرفقة بنية المصدر وبعض وظائف القراءة والتحليل الآمنة؛ ولا تُشغل تغيير kernel حقيقياً ولا تختبر rollback فعلياً. أوقف العملية عند فشل أي اختبار.

## 4. الفحص الأول للنظام — كل أمر بشكل مستقل

```bash
uname -r
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
sysctl net.ipv4.tcp_available_congestion_control
sysctl net.ipv4.tcp_allowed_congestion_control
tc -s qdisc show
```

تعرض هذه الأوامر نسخة kernel والخوارزمية الافتراضية وقائمة الخوارزميات المتاحة والمسموح بها وطوابير الواجهات. لا تحتاج إلى sudo ولا تغير الحالة.

**مثال ميداني قبل التطبيق:** `cubic`، ثم `fq_codel`، والخوارزميات `reno cubic`. هذه قيم رُصدت على جهاز واحد وليست قيماً ثابتة لكل Fedora.

## 5. التحقق من عدم وجود نسخة سابقة

```bash
sudo test ! -e /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh && echo NOT_INSTALLED
sudo test ! -L /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh && echo NOT_A_SYMLINK
```

**النتيجة المتوقعة في نظام جديد:** `NOT_INSTALLED` ثم `NOT_A_SYMLINK`. إذا كان الملف موجوداً فتوقف وقارن الإصدار والبصمة بدلاً من الكتابة فوقه دون مراجعة. فحص الرابط الرمزي وحده لا يغني عن تقييم المجلدات الأعلى.

## 6. إنشاء المجلد الإداري

```bash
sudo install -d -o root -g root -m 0755 /usr/local/libexec/aegis/tcp-brp
```

الخيارات: `-d` لإنشاء المجلد، `-o root` للمالك، `-g root` للمجموعة، `-m 0755` للصلاحيات.

**النتيجة المتوقعة:** نجاح صامت. لا يتم تغيير TCP في هذه الخطوة.

## 7. تثبيت المصدر الذي تم التحقق منه

```bash
sudo install -o root -g root -m 0755 ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
sudo restorecon -v /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
```

ينسخ الأمر الأول الملف، ويعيد الثاني وسم SELinux حسب سياسة النظام. قد لا يطبع الأمر الثاني شيئاً إذا لم يحتج الوسم إلى تغيير. **لا يتم تحميل BBR ولا كتابة sysctl هنا.**

## 8. التحقق من الملف المثبت

```bash
sha256sum ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
stat -c '%U:%G %a %n' /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
```

**النتيجة المتوقعة:** البصمتان متساويتان مع القيمة المذكورة أعلاه، والملكية `root:root 755`. لا تتابع عند عدم التطابق.

## 9. تحديد مسار البرنامج وطلب المساعدة

```bash
BBR=/usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
/usr/bin/bash -p -- "$BBR" --help
```

تظهر الأوامر الستة: `audit`، `plan`، `apply`، `verify`، `rollback`، `status`، وكذلك الخيارات `--approve`، `--files-only`، `--help`.

**النتيجة المتوقعة:** نص `Usage: ... ACTION [OPTIONS]`. الأمر لا يحتاج إلى sudo ولا يغير الجهاز. يجب تعريف متغير `BBR` مرة أخرى داخل كل جلسة طرفية جديدة.

## 10. audit — جمع المعلومات فقط

```bash
sudo /usr/bin/bash -p -- "$BBR" audit
```

يقرأ إعدادات TCP والـ qdisc وإصدار kernel وملفات modules ومعلومات بعض اتصالات TCP.

**النتيجة المتوقعة:** `TCP-BBR 0.3.1-rc2 — READ-ONLY OBSERVATIONS (not a successful apply)`، يليها تقرير. لا يحمّل modules ولا يكتب sysctl.

**الخصوصية:** قد تتضمن مخرجات `ss` عناوين IP حقيقية؛ لا تشاركها دون تنقيح.

## 11. plan — معاينة التغييرات قبل الموافقة

```bash
sudo /usr/bin/bash -p -- "$BBR" plan
```

يتحقق من Fedora 44 وصلاحيات الملفات وترتيب ملفات sysctl ودعم kernel وخطة تحميل modules، ثم يحسب بصمة للموافقة.

**النتيجة المتوقعة (مثال):**

```text
TCP-BBR 0.3.1-rc2 | PLAN_SHA256=<current-digest>
net.ipv4.tcp_congestion_control: cubic -> bbr
net.core.default_qdisc: fq_codel -> fq (default only; existing interface queues preserved)
```

ثم يعرض الفرق المقترح في `99-aegis-bbr.conf`. يجب اعتبار الملخص بصمة لحالة آنية؛ لا تستخدم الملخص من جهاز أو خطة قديمة. قد ينشئ البرنامج ملفات مؤقتة تحت `/run` لكنه لا يثبت سياسة TCP في هذه المرحلة.

## 12. apply — التطبيق الحقيقي بعد فحص الخطة

```bash
sudo /usr/bin/bash -p -- "$BBR" apply
```

**درجة الخطورة: مرتفعة.** يحسب البرنامج الخطة مجدداً ويطلب كتابة:

```text
APPLY <CURRENT_PLAN_SHA256>
```

اكتب البصمة المطبوعة في **نفس** تنفيذ الأمر، وليس بصمة قديمة. قبل التأثير على kernel ينشئ سجلاً للرجوع، وبعدها قد يحمّل `tcp_bbr` و`sch_fq`، ويثبت ملف الإعدادات ويكتب القيمتين ويتحقق منهما.

**النتيجة المتوقعة عند النجاح:**

```text
DEFAULTS VERIFIED (snapshot): bbr / fq + managed configuration and inspected sysctl precedence.
APPLIED. No interface reset, connection migration or performance guarantee.
```

إذا ظهرت `STOP` أو `RECOVERY REQUIRED` فتوقف. لا تحذف سجل العملية ولا تُعد التثبيت عشوائياً.

## 13. verify — تحقق مستقل بعد التطبيق

```bash
sudo /usr/bin/bash -p -- "$BBR" verify
```

يتحقق من `bbr` و`fq` والملف الدائم وترتيب الإعدادات، ويرفض حالة سجل عمليات غير مكتمل.

**النتيجة المتوقعة:**

```text
DEFAULTS VERIFIED (snapshot): bbr / fq + managed configuration and inspected sysctl precedence.
NOT a verdict on interface queues, every socket, reboot persistence, security or throughput.
```

هذا إثبات لحالة الإعدادات في لحظة القياس، وليس تجربة سرعة أو وصول للشبكة.

## 14. status — قراءة سجل التطبيق

```bash
sudo /usr/bin/bash -p -- "$BBR" status
```

**النتيجة المتوقعة بعد نجاح التطبيق:**

```text
TRANSACTION=APPLIED
RECORDED_BOOT=<recorded-boot-id> CURRENT_BOOT=<current-boot-id>
```

قد يُظهر جهاز لم يُطبَّق عليه البرنامج `NO JOURNAL`. اختلاف معرّفي الإقلاع بعد إعادة التشغيل طبيعي، بينما استمرار حالة `APPLIED` يثبت بقاء سجل العملية.

## 15. اختبار عدم تكرار التغيير — idempotency

بعد نجاح verify فقط، أعد:

```bash
sudo /usr/bin/bash -p -- "$BBR" apply
```

**النتيجة المتوقعة:** تظهر `bbr -> bbr` و`fq -> fq` ثم:

```text
NO-OP: no snapshot, persistent journal write, modprobe or sysctl write.
DEFAULTS VERIFIED (snapshot): bbr / fq + managed configuration and inspected sysctl precedence.
```

لا يفترض أن يطلب تأكيد APPLY مجدداً إذا كانت الحالة مطابقة.

## 16. اختبار بقاء الإعدادات بعد إعادة التشغيل

احفظ عملك المفتوح قبل إعادة التشغيل:

```bash
sudo systemctl reboot
```

بعد الدخول إلى Fedora مجدداً نفذ الأوامر واحداً بعد الآخر:

```bash
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh verify
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh status
```

**النتيجة المتوقعة:** `bbr`، `fq`، `DEFAULTS VERIFIED`، `TRANSACTION=APPLIED` مع اختلاف معرّفي الإقلاع.

## 17. اختبار الخوارزمية على اتصالات TCP حقيقية دون عرض IP

```bash
ss -tin state established | awk '
/^[[:space:]]+(bbr|cubic|reno)([[:space:]]|$)/ {
    count[$1]++
    total++
}
END {
    printf "BBR=%d\n", count["bbr"]
    printf "CUBIC=%d\n", count["cubic"]
    printf "RENO=%d\n", count["reno"]
    printf "TOTAL=%d\n", total
}'
```

**النتيجة الميدانية المثبتة في تجربة واحدة:** `BBR=14`، `CUBIC=0`، `RENO=0`، `TOTAL=14`. تتغير الأعداد من وقت إلى آخر؛ لا تشمل QUIC ولا الخوارزميات غير المدرجة. عدم وجود اتصالات TCP في لحظة القياس ليس فشلاً.

## 18. التوافق مع طبقات AEGIS الأخرى

إذا كان Firewall Sentinel مثبتاً، تحقق منه بشكل مستقل:

```bash
sudo /usr/bin/python3 -I /usr/local/libexec/aegis/firewall-sentinel/aegis-firewall-sentinel.py verify
systemctl is-active aegis-firewall-sentinel-monitor.timer aegis-firewall-sentinel-monitor.path
```

**النتيجة المتوقعة على جهاز يحتوي Sentinel:** سطر `VERIFIED: base Network Hardening, Sentinel egress policy, manifest, quarantine state, units, and runtime table match.` ثم `active` و`active`. هذا اختبار للتعايش مع Sentinel وليس شرطاً لتثبيت BBR منفرداً.

تحذير `NEW_BLOCKED_EGRESS` قد يعني أن سياسة Sentinel منعت حزمة اكتشاف شبكة؛ لا يشير وحده إلى عطل في TCP-BBR. انشغال قفل Sentinel المؤقت `BUSY` لا يثبت فساد سياسة الحماية.

## 19. rollback — الرجوع الحي داخل الإقلاع نفسه (غير مختبر ميدانياً)

```bash
sudo /usr/bin/bash -p -- "$BBR" rollback
```

**خطورة مرتفعة: لا تنفذه لمجرد التجربة على حاسوب يعمل بشكل طبيعي.** يتطلب تطابق kernel والإقلاع مع سجل التطبيق. يحسب البرنامج `ROLLBACK_SHA256` جديداً ويطلب:

```text
ROLLBACK <CURRENT_ROLLBACK_SHA256>
```

يجري فحص تعارضات قبل استعادة ملف الإعدادات والقيم الحية المسجلة. لا يستعيد حالة الاتصالات السابقة ولا يعيد قوائم انتظار الواجهات كما كانت، ولا يزيل modules المحملة آلياً. **لم يتم تنفيذ اختبار حي ناجح لهذا الإجراء في التجربة الموثقة.**

## 20. rollback --files-only — الرجوع إلى الملف بعد إعادة التشغيل (غير مختبر ميدانياً)

```bash
sudo /usr/bin/bash -p -- "$BBR" rollback --files-only
```

بعد إعادة تشغيل مختلفة، يرفض البرنامج الرجوع العادي إلى قيم kernel القديمة. يسمح `--files-only` باستعادة الملف فقط مع فحص التعارضات؛ النتيجة المتوقعة عند النجاح `FILES RESTORED ONLY`. **لا يعني ذلك عودة قيم TCP الحية فوراً**، ويجب التحقق من النظام وربما إعادة تشغيله بشكل مخطط بعد مراجعة متطلبات الحالة المستهدفة.

لا تحذف `/var/lib/fedora-hardening/tcp-bbr/transaction` ولا تتجاوز فحص التعارضات.

## 21. --approve — الموافقة باستخدام البصمة بدلاً من المطالبة التفاعلية

```bash
sudo /usr/bin/bash -p -- "$BBR" apply --approve <CURRENT_PLAN_SHA256>
```

استبدل الجزء بين القوسين ببصمة SHA-256 حديثة من خطة مطابقة تماماً. الميزة لا تمنع الكتابة؛ إنها تغيّر طريقة الموافقة فقط. كما يمكن استخدامها مع `rollback` لكن ببصمة الرجوع الجديدة المختلفة. للمتعلمين المبتدئين نوصي بالموافقة التفاعلية.

الاختيار `--files-only` صالح فقط مع `rollback`، ولا ينبغي استخدامه مع `apply`. الخيار `--help` آمن ولا يحتاج إلى root.

## 22. رموز الخروج ومتى تتوقف

| الرمز أو الرسالة | المعنى العملي |
|---|---|
| `0` | انتهى الأمر المطلوب بنجاح وفق نطاقه. |
| `2` / `STOP` | فشل شرط مسبق أو رفض الطلب أو وجود تعارض. |
| `3` | تحقق `verify` لم يستطع إثبات الحالة المطلوبة. |
| `75` / `BUSY` | قفل عمليات الكتابة مشغول؛ لا تحذف القفل. |
| `130`, `143`, `129` | انقطاع/إنهاء/إغلاق اتصال الطرفية. |
| `RECOVERY REQUIRED` | فشل الرجوع التلقائي أو رفضه؛ احتفظ بالسجل وحلّل الأدلة. |
| `NO-OP` | الإعدادات مطابقة، فلا تُنشأ معاملة تغيير جديدة. |

لا تستعمل `sysctl -w` عشوائياً أو `modprobe -r` أو `rm -rf` لمجلد العمليات لتجاوز مشكلة. سلامة سجل rollback أهم من الإصرار على إتمام الخطوة.

## 23. نموذج الأمان والخصوصية

يعمل البرنامج بامتيازات root في الإجراءات الأساسية، ويستخدم `flock` لسجل المعاملات، وخطوات لكتابة الملفات ومقارنتها، وبصمة SHA-256 للخطة، وتحققاً من ملفات sysctl الأخرى. لكن هذه الآليات لا تقاوم بالضرورة خصماً يملك root، أو تغييرات mount متزامنة، أو عطل kernel أو انقطاع كهرباء وسط كتابة غير مكتملة.

لا ترسل نصوص `ss` و`audit` الخام إلى GitHub أو مجموعات عامة؛ يمكن أن تحتوي على IP وعناوين اتصال خاصة. لا تحتوي أدلة المشروع المنشورة على IP أو أسماء مستخدمين حقيقية أو machine-id أو معرفات الإقلاع الأصلية.

## 24. المصادر والوثائق الإضافية

- `README.md`: دليل واسع مع الإنجليزية في العمود الأيسر والتركية في العمود الأيمن.
- `README_TR.md`: ملخص البداية باللغة التركية.
- `docs/INSTALL_EN.md` و`docs/INSTALL_TR.md`: خطوات تثبيت مستقلة.
- `docs/OPERATIONS.md`: مرجع جميع الأوامر.
- `docs/SECURITY_AND_RECOVERY.md`: الحدود الأمنية واستراتيجية الرجوع.
- `docs/FIELD_ACCEPTANCE.md`: أدلة التجربة الميدانية والقيود.
- `docs/TESTING.md`: حدود الاختبارات المرفقة.
- `SHA256SUMS`: بصمات ملفات الإصدار.
- [توثيق Linux kernel لمتغيرات TCP](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html).
- [قواعد أولوية ملفات sysctl.d في systemd](https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html).

**القرار:** النسخة `0.3.1-rc2` اجتازت تطبيقاً وفحصاً مستقلاً وإعادة تشغيل واتصالات TCP فعلية على جهاز واحد. لم تُعتمد بعد لسيناريوهات rollback المدمرة أو الأداء أو جميع أجهزة Fedora. لا تتجاوز هذه الحدود في التوثيق.
