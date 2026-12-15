<div dir="rtl">

[English](README.md)

# المراقبة اليومية

يعمل [سير عمل dns-watch](../.github/workflows/dns-watch.yml) كل يوم الساعة 03:17 UTC على GitHub Actions. يستعلم عن كل دومين متتبَّع ([`detection/blocklists/domains.txt`](../detection/blocklists/domains.txt)، 67 اسمًا) وعن كل اسم متوقع من نمط التسمية ([`hunting/candidates.txt`](../hunting/candidates.txt)، 32 اسمًا) وعن كل خيط ([`hunting/leads.txt`](../hunting/leads.txt)) عبر Google Public DNS، ويضيف الإجابات إلى الملف `dns_watch_log.csv` في هذا المجلد ثم يحفظها في المستودع. بهذه الطريقة يبني المستودع سجله الخاص، صفًا واحدًا لكل اسم في كل يوم.

تُفتح تذكرة بالوسم `dns-watch` في حالتين:

- تغيّرت حالة اسم أو إجابته، مثل الانتقال من `NULL_ROUTED 0.0.0.0` إلى `RESOLVING`.
- ظهر اسم لأول مرة وهو يستجيب، وهذا شكل الاسم المتوقع حين يُسجَّل حديثًا.

الاستعلامات الفاشلة تُسجَّل بالحالة `ERROR` ولا تدخل المقارنة، فلا يفتح انقطاع عابر في الشبكة تذكرة. والملف `last_run.md` فيه ملخص آخر تشغيل.

## عند فتح تذكرة

1. أكّد التغيّر من خادم DNS ثانٍ وسجّل الوقت.
2. ابحث عن العنوان الجديد في RDAP وفي سجل DNS التاريخي ([`hunting/README.ar.md`](../hunting/README.ar.md)).
3. إن كان خادم تحكم نشطًا فأبلغ المزود خلال 24 ساعة ([`takedowns/README.ar.md`](../takedowns/README.ar.md)) وأضف النتيجة إلى السجل.
4. أغلق التذكرة مع ما تم.

## التشغيل يدويًا

<div dir="ltr">

```
python3 tools/dns_watch.py --hosts detection/blocklists/domains.txt --hosts hunting/candidates.txt --hosts hunting/leads.txt \
    --log monitoring/dns_watch_log.csv --summary monitoring/last_run.md
```

</div>

مكتبة بايثون القياسية فقط، ولا يتصل البرنامج أبدًا بالعناوين التي يعرفها.

## الحدود

- خادم DNS واحد: يجيب Google Public DNS من ذاكرته المؤقتة حتى انتهاء مدة TTL للسجل.
- يوقف GitHub سير العمل المجدول في المستودع العام بعد 60 يومًا بلا نشاط. إن حدث ذلك فأعد تفعيل dns-watch من تبويب Actions.
- الاستعلام اليومي يفوّت التغيّرات القصيرة. ولتغطية أدق شغّل البرنامج عبر cron كل بضع ساعات.

</div>
