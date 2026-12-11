# 06 — AEGIS TCP-BBR / FQ | Türkçe hızlı başlangıç

**Sürüm:** `0.3.1-rc2` · **Hedef:** Native Fedora 44 veya tam VM · **Sınıf:** İsteğe bağlı TCP optimizasyonu, güvenlik sertleştirmesi değil.

**[Ana tam kılavuz: solda İngilizce / sağda Türkçe](README.md)** · [Bağımsız Arapça](README_AR.md) · [Saha kabulü](docs/FIELD_ACCEPTANCE.md)

> **Kabul sınırı:** Gerçek Fedora 44 Surface üzerinde kaynak doğrulama, syntax, audit, plan, apply, verify, NO-OP, reboot, 14/14 BBR TCP bağlantısı ve Sentinel doğrulaması başarılıdır. **Canlı rollback ve performans/batarya kazancı doğrulanmamıştır.**

## Güvenli ve aşamalı kurulum (kopyala-çalıştır toplu betik değil)

1. Depoyu al ve doğrudan bu klasöre gir:
   ```bash
   git clone https://github.com/Ozhana/Fedora_Hardening_for_Surface.git
   cd Fedora_Hardening_for_Surface/06-TCP-BBR
   ```
   Beklenen: `06-TCP-BBR/aegis-net-bbr.sh` dosyası mevcut. Eski V8 sürümünü kullanma.

2. Dosyanın SHA-256 bütünlüğünü ve sözdizimini doğrula:
   ```bash
   sha256sum -c SHA256SUMS
   bash -n aegis-net-bbr.sh && echo BASH_SYNTAX_OK
   bash tests/run.sh
   ```
   Beklenen: Tüm dosyalar `OK`, `BASH_SYNTAX_OK`, test çalıştırıcısı başarılı. Bir sorun varsa dur.

3. Önce mevcut sistemi oku:
   ```bash
   sysctl net.ipv4.tcp_congestion_control
   sysctl net.core.default_qdisc
   ```
   Daha önceki saha başlangıcı `cubic` ve `fq_codel` idi; farklı sonuç da normal olabilir.

4. Daha önce kurulmuş kaynak varsa üzerine yazmadan doğrula:
   ```bash
   ls -l /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
   ```
   Yoksa kurulum dizinini oluştur:
   ```bash
   sudo install -d -o root -g root -m 0755 /usr/local/libexec/aegis/tcp-brp
   ```

5. Betiği korumalı konuma kur ve SELinux etiketini düzelt:
   ```bash
   sudo install -o root -g root -m 0755 ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
   sudo restorecon -v /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
   ```
   Beklenen: Komutlar çoğunlukla sessiz; henüz BBR etkinleştirilmez.

6. Kaynak/kurulu dosyayı karşılaştır:
   ```bash
   sha256sum ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
   stat -c '%U:%G %a %n' /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
   ```
   Beklenen: iki SHA `876b89b500901eecbf4ec86e0e656dc20da4908a90ad51ed87cce93ec1cdaf91`; sahiplik `root:root 755`.

7. Her yeni terminalde çalışma yolunu tanımla ve denetle:
   ```bash
   BBR=/usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
   sudo /usr/bin/bash -p -- "$BBR" audit
   sudo /usr/bin/bash -p -- "$BBR" plan
   ```
   Beklenen: `READ-ONLY OBSERVATIONS` ve `PLAN_SHA256`. Audit çıktılarını IP gizlemeden paylaşma.

8. Plan uygunsa **riskli ve yazan** uygulama:
   ```bash
   sudo /usr/bin/bash -p -- "$BBR" apply
   ```
   Betiğin o anda gösterdiği `APPLY <PLAN_SHA256>` onayını ver. Beklenen: `DEFAULTS VERIFIED` ve `APPLIED`.

9. Uygulama sonrası ayrı doğrulama ve işlem günlüğü:
   ```bash
   sudo /usr/bin/bash -p -- "$BBR" verify
   sudo /usr/bin/bash -p -- "$BBR" status
   ```
   Beklenen: `DEFAULTS VERIFIED`, `TRANSACTION=APPLIED`.

10. Tekrar çalıştırma (NO-OP) ve reboot testi ayrı ayrı yapılmalı:
    ```bash
    sudo /usr/bin/bash -p -- "$BBR" apply
    ```
    Beklenen: `NO-OP`. Sonra çalışmalarını kaydet ve `sudo systemctl reboot` ile yeniden başlat. Fedora'ya dönünce `sysctl`, `verify`, `status` değerlerini tekrar incele.

## Rollback uyarısı

**Çalışan cihazda yalnız test olsun diye uygulama.** Aynı açılışta `rollback` canlı değerleri eskiye alma girişimidir. Reboot sonrasında kaynak, normal rollback'i reddedebilir; `rollback --files-only` yalnız yönetilen dosyayı geri alır, canlı çekirdek ayarlarını o anda değiştirmez. Her iki işlem de yeni `ROLLBACK <SHA256>` onayı ister ve önce gerçek kurtarma planı yapılmalıdır. [Ayrıntılı güvenlik ve geri alma rehberi](docs/SECURITY_AND_RECOVERY.md).

**Tüm komutlar, seçenekler, beklenen çıktılar ve hata türleri [yan yana iki dilli ana README'de](README.md) açıklanmıştır.**
