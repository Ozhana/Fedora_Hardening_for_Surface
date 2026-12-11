# TCP-BBR 0.3.1-rc2 — Review history and security regressions (TR)

Bu belge, daha önce hazırlanmış `REVIEW_0.3.1.tr.md` incelemesindeki kaynak bulgularını yeni yayımlanan kaynakla ilişkilendirir. **Özgün ZIP içindeki tüm fixture ve testler bu GitHub paketine byte düzeyinde aktarılmadı.** Bu nedenle aşağıdaki önceki düzeltmelerin varlığı, yeni `tests/run.sh` tarafından uçtan uca gerçek rollback testiyle kanıtlanmış gibi sunulmaz.

## Kök problem ve kapsam

Eski V8 betiğinde “sıfır entropi”, pil ömrü, maksimum hız ve kurtarmada eksiksizlik gibi doğrulanmamış iddialar vardı. `0.3.0-rc1` ile başlayan incelemede dosya izinleri, işlem günlüğü, öncelik ve geri alma kontrolleri geliştirildi. Sonraki gönderilen revizyonda bazı ciddi gerilemeler görüldü; `0.3.1-rc2` bu regresyonları düzeltmek için hazırlandı.

## İnceleme envanteri

| ID | Önceki adayda tespit edilen risk | `0.3.1-rc2` kaynak yaklaşımı |
|---|---|---|
| R01 | `status` ayrı eylem yönlendirmesi olmadığında yanlışlıkla apply yoluna geçebiliyordu. | `case $ACTION` içinde `status` ve `apply` ayrı dallar. |
| R02 | Elle rollback için onay eksikti. | `ROLLBACK_SHA256` ve `confirm ROLLBACK`. |
| R03 | Sahte `--internal-clean` ortam sıfırlamasını atlayabiliyordu. | `exec -c`, ardından export listesi reddi. |
| R04 | `load_tx` snapshot fingerprint'i ve bozuk metadata kontrolleri eksikti. | Journal doğrulaması, NUL/bozuk durum/alan kısıtları. |
| R05 | `ROLLED_BACK` tek-yuva kaydı farklı baseline için yeniden kullanılabiliyordu. | Boot, kernel, dosya ve girdi eşleşmesi gerekli. |
| R06 | Onay sonrası girdi tekrar okunmadan yazma yapılabiliyordu. | Uygulamadan hemen önce anlık SHA/girdi kontrolü. |
| R07 | Haricî olarak değiştirilen üçüncü canlı ayar rollback sırasında ezilebiliyordu. | Kaydedilmiş önce/sonra değerleri dışında geri alma reddi. |
| R08 | `verify` yalnız canlı iki değeri kontrol ediyordu. | Kalıcı dosya ve sysctl önceliği; yarım journal reddi. |
| R09 | `APPLIED` sonrası aynı apply ikinci denemede reddedilebiliyordu. | NO-OP doğrulaması. |
| R10 | Dosya snapshot kopyasının yeniden adlandırma öncesi/sonrası kontrolü eksikti. | Önceden/sonradan fingerprint eşitliği. |
| R11 | Yazıcı komutların başarılı çıkışını fiili durum doğrulaması sanıyordu. | Dosya, allowed list ve sysctl doğrulaması. |
| R12 | `apply --files-only` veya yinelenen seçenekler hatalı kabul edilebiliyordu. | Seçenekler eylem bazında sınırlandırıldı. |
| R13 | Yardım/audit ve cleanup korunması eksikti. | `--help`, `audit`, sınırlı temizleme yolları. |

## Sahada ne ölçüldü?

Gerçek Fedora 44 Surface üzerindeki kaynak bütünlüğü, Bash syntax, audit, plan, apply, verify, APPLIED journal, idempotent NO-OP, reboot kalıcılığı, 14 TCP bağlantısında BBR ve Sentinel doğrulaması başarılı oldu. Bu, özellikle R08 ve R09 için canlı olumlu kanıttır.

**Ölçülmeyenler:** Gerçek rollback, kesinti, bozuk journal enjeksiyonu, başkasının sysctl dosyası yazarken çatışma testi, güç kesintisi; “sıfır SSD yazması” veya performans artışı. Bu başlıklar test edilmeden yayın açıklamasında sertifika sayılmamalıdır.

## Temel mühendislik kararları

- POSIX/çekirdek atomiklik abartısı yok: `rename`, `sync`, dosya fingerprint ve private directory kontrolleri, ayrıcalıklı eşzamanlı saldırılara karşı sınırsız güvence oluşturmaz.
- `persist_batch` bir GNU `sync` sürecine çoklu operand geçirebilir; bu **sıfır I/O** değildir. İşlem ve dizin kalıcılığı farklı kavramlardır.
- BBR ve FQ mevcut ağ arayüzü kuyruklarını veya bağlantıları retroaktif biçimde değiştirmez.
- `rollback --files-only` çalışan sistemin kernel varsayılanlarını hemen geri almaz.
- Güvenlik katmanlarının AIDE/rkhunter veya fapolicyd güven başlangıçları otomatik güncellenmez.

Özgün önceki inceleme, kullanıcı projesindeki `REVIEW_0.3.1.tr.md` dosyasında korunabilir. Bu GitHub belgesi, eksik test dosyalarını mevcutmuş gibi göstermeden içerik özetini sağlar.
