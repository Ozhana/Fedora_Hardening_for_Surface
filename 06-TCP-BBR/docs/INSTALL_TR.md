# AEGIS TCP-BBR 0.3.1-rc2 — Fedora 44 adım adım kurulum ve kabul

**Hedef:** Fedora 44; her işlem ayrı, açıklanmış ve doğrulanabilir. Bu bir toplu kurulum betiği değildir. Ana [İngilizce–Türkçe kılavuz](../README.md) solda İngilizce, sağda Türkçe tam komut referansını içerir.

> Önemli: BBR/FQ bir güvenlik koruması değil, TCP varsayılanı optimizasyonudur. Saha testinde rollback veya güç kesintisi doğrulanmadı. Performans artışı iddiası yoktur.

## 0 — Kaynağın ne yaptığını öğren

Yalnız iki varsayılan değeri hedefler: `net.ipv4.tcp_congestion_control=bbr`, `net.core.default_qdisc=fq`. Tek yönetilen yapılandırma `/etc/sysctl.d/99-aegis-bbr.conf` ve özel işlem günlüğü `/var/lib/fedora-hardening/tcp-bbr/transaction`. NetworkManager/firewalld/TC qdisc ağaçlarını yazmaz. Native Fedora 44 veya tam VM dışı sistemlerde mutasyon ön kontrolleri reddeder.

## 1 — Kaynağı edin

```bash
git clone https://github.com/Ozhana/Fedora_Hardening_for_Surface.git
cd Fedora_Hardening_for_Surface/06-TCP-BBR
```

Beklenen: `aegis-net-bbr.sh`, `README.md`, `README_AR.md`, `SHA256SUMS` bulunmalı. Eski V8 betiğini karıştırma.

## 2 — Bütünlük, sözdizimi ve çevrimdışı test

```bash
sha256sum -c SHA256SUMS
bash -n aegis-net-bbr.sh && echo BASH_SYNTAX_OK
bash tests/run.sh
```

Beklenen: Bütün dosyalar `OK`; `BASH_SYNTAX_OK`; `TCP_BBR_OFFLINE_PASS`. Bu hafif testler önceki ZIP içindeki orijinal regresyon paketinin yerine geçtiği iddiasını taşımaz.

## 3 — Başlangıç durumunu oku

```bash
uname -r
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
sysctl net.ipv4.tcp_available_congestion_control
sysctl net.ipv4.tcp_allowed_congestion_control
tc -s qdisc show
```

Beklenen: mevcut kernel, TCP ve qdisc bilgileri. Bir test makinesinde başlangıç `cubic` ve `fq_codel` idi; bu evrensel varsayılan değildir.

## 4 — Önceki sürümü denetle

```bash
ls -l /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
```

Yoksa beklenen `No such file or directory`. Varsa farklı betiğin üzerine yazmadan önce SHA ve sürümü kontrol et.

## 5 — Yönetim dizinini oluştur

```bash
sudo install -d -o root -g root -m 0755 /usr/local/libexec/aegis/tcp-brp
```

`-d`: dizin, `-o`: sahip, `-g`: grup, `-m`: izin. Beklenen: sessiz başarı.

## 6 — Betiği kur ve SELinux etiketini doğrula

```bash
sudo install -o root -g root -m 0755 ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
sudo restorecon -v /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
```

Beklenen: çoğunlukla sessiz, etiket değişirse ayrıntı. Henüz TCP ayarları değişmez.

## 7 — Kurulu dosyayı kaynağıyla karşılaştır

```bash
sha256sum ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
stat -c '%U:%G %a %n' /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
```

Beklenen: iki SHA `876b89b500901eecbf4ec86e0e656dc20da4908a90ad51ed87cce93ec1cdaf91`, sahiplik `root:root 755`.

## 8 — Audit ve plan (uygulamadan önce)

```bash
BBR=/usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
sudo /usr/bin/bash -p -- "$BBR" audit
```

Beklenen: `READ-ONLY OBSERVATIONS`. Rapor IP adresleri içerebilir; maskelemeden GitHub'a koyma.

```bash
sudo /usr/bin/bash -p -- "$BBR" plan
```

Beklenen: `PLAN_SHA256`, eski/yeni değerler ve dosya diff'i. Modüllerin yükleme planı incelenir; gerçek modül yüklenmez.

## 9 — Uygulama (yüksek risk)

```bash
sudo /usr/bin/bash -p -- "$BBR" apply
```

Beklenen: o çalıştırmaya özel `APPLY <PLAN_SHA256>` onayı; başarılıysa `DEFAULTS VERIFIED` ve `APPLIED`. Hata halinde üst üste tekrar deneme, işlem günlüğünü silme.

## 10 — Bağımsız doğrulama

```bash
sudo /usr/bin/bash -p -- "$BBR" verify
sudo /usr/bin/bash -p -- "$BBR" status
```

Beklenen: `DEFAULTS VERIFIED`, `TRANSACTION=APPLIED`, reboot öncesinde eşleşen açılış kimlikleri.

## 11 — İkinci apply: NO-OP testi

```bash
sudo /usr/bin/bash -p -- "$BBR" apply
```

Beklenen: `NO-OP: no snapshot, persistent journal write, modprobe or sysctl write.` ve ikinci onay istemeden doğrulama.

## 12 — Yeniden başlatma ve kalıcılık

Çalışmaları kaydet; `sudo systemctl reboot` ile yeniden başlat. Ardından:

```bash
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh verify
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh status
```

Beklenen: `bbr`, `fq`, `DEFAULTS VERIFIED`, `APPLIED`; kayıtlı boot kimliğinden farklı güncel boot kimliği.

## 13 — Gerçek bağlantılar ve AEGIS entegrasyonu

Ana README'deki IP göstermeyen `ss | awk` komutunu kullan. Bir Fedora 44 Surface örneğinde 14/14 bağlantı BBR idi. Sentinel kuruluysa onun `verify` komutunu ayrıca çalıştır; Sentinel BBR önkoşulu değildir.

## 14 — Geri alma sınırı

**Rollback sahada test edilmedi; sırf denemek için çalışan cihazı bozma.** Aynı boot'ta `rollback` canlı değerleri de geri almayı dener. Reboot sonrası `rollback --files-only` yalnız yönetilen dosyayı restore eder, canlı kernel değerlerini anında değiştirmez. Yeni rollback özetiyle özel onay istenir. [Kurtarma kılavuzu](SECURITY_AND_RECOVERY.md) ve [işletim rehberi](OPERATIONS.md) okunmadan çalıştırma.

Daha ayrıntılı riskler, hata kodları ve beklenen çıktılar: [Ana EN/TR README](../README.md).
