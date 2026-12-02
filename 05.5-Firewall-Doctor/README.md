# 05.5 — AEGIS Firewall Doctor | Salt-Okunur Güvenlik Teşhisi

**Source:** `0.7.1-review2` · **Track:** read-only diagnostic candidate · **Target:** Fedora 44 / systemd + firewalld + nftables · **No firewall enforcement**

**Languages:** This README places English on the **left** and Turkish on the **right**. [العربية — README_AR.md](README_AR.md) is a separate complete Arabic manual.

> **Security and validation status:** Preserved, earlier source; not claimed to be independently field-tested alongside the new Firewall Sentinel. The code **does not** install packages, change firewall rules, repair configuration, scan ClamAV files or update signatures. Running the tool as root still gives it potentially powerful permissions: read-only describes the commands it intentionally executes, **not a kernel-enforced inability to mutate**. Local testing and review are required before accepting results. This tool is not a protection certificate and reports can contain secrets or identifying metadata.

| ENGLISH 🇬🇧 | TÜRKÇE 🇹🇷 |
|:---|:---|
| **What is it?** Firewall Doctor is an on-demand security *evidence reader*. It examines firewalld, nftables, systemd service and recent boot logs, local listening sockets, SELinux observations, and candidate ClamAV settings. | **Bu nedir?** Firewall Doctor, gerektiğinde çalışan *kanıt toplayan* bir güvenlik tanılayıcısıdır. firewalld, nftables, systemd servisleri ve son açılış günlükleri, dinleyen soketler, SELinux gözlemleri ve ClamAV aday yapılandırmasını inceler. |
| **What it is not:** No packet enforcement, blocking, quarantine, permanent change, intrusion detection guarantee or continuous daemon. No claim that an observed listener is remotely reachable. | **Ne değildir?** Paket filtrelemesi, engelleme, karantina, kalıcı değişiklik, saldırı tespit garantisi veya sürekli çalışan daemon değildir. Dinleyen portun dışarıdan erişilebilir olduğunu iddia etmez. |
| **Relation to AEGIS 05 Firewall Sentinel:** Sentinel applies and verifies firewall policy. Doctor only observes existing state and offers conditional guidance. They may be installed independently. Doctor v0.7.1 predates Sentinel and does not fully interpret the Sentinel manifest or `network-gate`. | **AEGIS 05 Firewall Sentinel ilişkisi:** Sentinel politikayı uygular ve doğrular. Doctor durumu gözlemler ve koşullu tavsiye verir. İki ürün bağımsızdır. Doctor v0.7.1 Sentinel'dan eskidir; Sentinel manifestini veya `network-gate` işlevini bütünüyle yorumlamaz. |
| **Data sensitivity:** Raw reports may contain IPs, UUIDs, usernames, service arguments, paths and journal entries. Do not post reports verbatim to public issues; review and redact offline. | **Veri hassasiyeti:** Ham raporlarda IP, UUID, kullanıcı adı, servis argümanları, dosya yolları ve günlükler yer alabilir. İncelemeden ve sansürlemeden herkese açık hata kaydına yüklemeyin. |

## Installation / Kurulum

| ENGLISH 🇬🇧 | TÜRKÇE 🇹🇷 |
|:---|:---|
| **Prerequisites:** Fedora with `bash`, `sudo`, `timeout`, `jq`, `nft`, `ss`, `systemctl`, `firewall-offline-cmd` and standard core utilities. Optional tools and uninstalled services may yield warnings. **Inspect the source before root execution.** | **Ön koşullar:** Fedora; `bash`, `sudo`, `timeout`, `jq`, `nft`, `ss`, `systemctl`, `firewall-offline-cmd` ve temel araçlar. İsteğe bağlı araç veya kurulu olmayan servisler uyarı oluşturabilir. **Root çalıştırmadan önce kaynağı inceleyin.** |
| Clone the repository, enter this directory and check integrity. A SHA-256 file detects accidental changes; it is **not a signature** or independent proof of publisher identity. | Depoyu klonlayın, dizine girin ve bütünlüğü kontrol edin. SHA-256 yanlışlıkla değişimi tespit eder; **imza değildir** ve yayıncı kimliğini bağımsız doğrulamaz. |

```bash
git clone https://github.com/Ozhana/Fedora_Hardening_for_Surface.git
cd Fedora_Hardening_for_Surface/05.5-Firewall-Doctor
sha256sum -c SHA256SUMS
bash -n aegis-firewall-doctor.sh
bash scripts/test-offline.sh
```

| ENGLISH 🇬🇧 | TÜRKÇE 🇹🇷 |
|:---|:---|
| **Expected:** Every checked file prints `OK`; shell syntax test exits 0; offline test ends `DOCTOR_OFFLINE_PASS`. A different result means **STOP**. | **Beklenen:** Her dosya `OK` üretir; sözdizimi testi 0 koduyla çıkar; çevrimdışı test `DOCTOR_OFFLINE_PASS` ile biter. Farklı sonuç varsa **DURUN**. |
| No installation is necessary for a first test. To install later, use the explicit root-owned local path below. It does **not** enable any service. | İlk test için kurulum gerekli değil. Daha sonra aşağıdaki root-owned dizin kullanılabilir. Bu komut **hiçbir servisi etkinleştirmez**. |

```bash
sudo install -d -o root -g root -m 0755 /usr/local/libexec/aegis/firewall
sudo install -o root -g root -m 0755 aegis-firewall-doctor.sh \
  /usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh
sudo restorecon -v /usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh
```

| ENGLISH 🇬🇧 | TÜRKÇE 🇹🇷 |
|:---|:---|
| **Expected:** Most `install` commands print nothing on success; `restorecon` may be quiet if already correctly labeled. Check `stat` and `sha256sum` before execution. | **Beklenen:** Başarılı `install` çoğunlukla sessizdir; SELinux etiketi zaten doğruysa `restorecon` sessiz kalabilir. Çalıştırmadan önce `stat` ve `sha256sum` ile doğrulayın. |
| **Manual run:** Use the installed path in the examples below, or replace it with the checked local source path. Root is required for protected evidence. | **Elle çalıştırma:** Aşağıdaki kurulu yolu kullanın; isterseniz kontrol edilmiş yerel kaynak yoluyla değiştirin. Korunan kanıtlar için root gerekir. |

## Command reference / Komut başvurusu

Set a shell variable (normal user shell): / Normal kullanıcı kabuğunda değişkeni tanımlayın:

```bash
DOCTOR=/usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh
```

<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧 — syntax, purpose, expected output</th><th width="50%">TÜRKÇE 🇹🇷 — sözdizimi, amaç, beklenen çıktı</th></tr></thead><tbody>
<tr><td><b>Help</b><pre> /usr/bin/bash -p -- "$DOCTOR" --help</pre>Shows the three supported actions, exit status meanings, privacy warning. <b>Expected:</b> <code>Usage: sudo /usr/bin/bash -p ... [audit|validate|plan]</code>. No root required for help.</td><td><b>Yardım</b><pre> /usr/bin/bash -p -- "$DOCTOR" --help</pre>Üç eylemi, çıkış kodlarını ve gizlilik uyarısını açıklar. <b>Beklenen:</b> <code>Usage: ... [audit|validate|plan]</code>. Yardım için root gerekmez.</td></tr>
<tr><td><b>Audit</b><pre>sudo /usr/bin/bash -p -- "$DOCTOR" audit</pre>Collect bounded system observations without applying policy. <b>Expected heading:</b> <code>AEGIS Firewall &amp; ClamAV Evidence Reader 0.7.1-review2 -- DIAGNOSIS, NOT ENFORCEMENT</code>; later <code>=== Result ===</code> and counts. Return code may be <code>0</code> or <code>3</code> depending on observations.</td><td><b>Denetim</b><pre>sudo /usr/bin/bash -p -- "$DOCTOR" audit</pre>Politika uygulamadan sınırlı sistem gözlemleri toplar. <b>Beklenen başlık:</b> <code>... DIAGNOSIS, NOT ENFORCEMENT</code>; sonda <code>=== Result ===</code> ve sayaçlar. Gözlemlere göre <code>0</code> veya <code>3</code> olabilir.</td></tr>
<tr><td><b>Validate</b><pre>sudo /usr/bin/bash -p -- "$DOCTOR" validate</pre>Runs installed <code>firewall-offline-cmd --check-config</code> to examine <em>on-disk</em> firewalld configuration, not live packet behavior. <b>Expected:</b> validation section and <code>FINDINGS_OR_WARNINGS=...</code>. A reported successful disk check is not a penetration test.</td><td><b>Doğrulama</b><pre>sudo /usr/bin/bash -p -- "$DOCTOR" validate</pre>Kurulu <code>firewall-offline-cmd --check-config</code> ile <em>diskteki</em> firewalld yapılandırmasını inceler; canlı paket davranışını kanıtlamaz. <b>Beklenen:</b> doğrulama bölümü ve <code>FINDINGS_OR_WARNINGS=...</code>.</td></tr>
<tr><td><b>Plan</b><pre>sudo /usr/bin/bash -p -- "$DOCTOR" plan</pre>Runs audit and prints conditional review guidance. <b>Expected:</b> <code>Conditional Firewall &amp; ClamAV review plan -- no apply in this release</code>. This is advisory text, <strong>not a transaction</strong>.</td><td><b>Plan</b><pre>sudo /usr/bin/bash -p -- "$DOCTOR" plan</pre>Denetimle birlikte koşullu gözden geçirme önerileri verir. <b>Beklenen:</b> <code>Conditional Firewall &amp; ClamAV review plan -- no apply in this release</code>. Bu <strong>uygulanabilir işlem planı değil</strong>, tavsiyedir.</td></tr>
<tr><td><b>Unsupported</b><pre>sudo /usr/bin/bash -p -- "$DOCTOR" apply</pre><b>Expected:</b> <code>STOP: Only audit/validate/plan; no mutation</code>; exit 2. Do not attempt to bypass the guard.</td><td><b>Desteklenmez</b><pre>sudo /usr/bin/bash -p -- "$DOCTOR" apply</pre><b>Beklenen:</b> <code>STOP: Only audit/validate/plan; no mutation</code>; çıkış 2. Koruma kontrolünü atlatmayın.</td></tr>
</tbody></table>

## Result codes / Çıkış kodları

| Code / Kod | ENGLISH | TÜRKÇE |
|---|---|---|
| `0` | Collection completed without reported findings; **not** a security certificate. | Raporlanan bulgu olmadan toplama tamamlandı; güvenlik sertifikası **değildir**. |
| `3` | Findings or incomplete observations. Investigate warnings and partial data. | Bulgular veya eksik gözlemler var. Uyarıları ve kısmi verileri inceleyin. |
| `2` | Invocation/dependency/validation failure. | Çağrı, bağımlılık veya doğrulama hatası. |
| `130` / signals | Interrupted execution; report may be incomplete. | Kesintiye uğrayan çalışma; rapor eksik olabilir. |

## Architecture, limitations, safety / Mimari, sınırlar, güvenlik

| ENGLISH 🇬🇧 | TÜRKÇE 🇹🇷 |
|:---|:---|
| Reads bounded `systemctl`, `journalctl`, firewalld D-Bus methods, `nft -j -nn list ruleset`, `ss -H -lntu`, SELinux information and selected ClamAV metadata. It does not claim to cover every table family, BPF/XDP hook, container namespace or packet path. | Sınırlı `systemctl`, `journalctl`, firewalld D-Bus, `nft -j -nn list ruleset`, `ss -H -lntu`, SELinux ve seçili ClamAV meta verilerini okur. Tüm tablo ailelerini, BPF/XDP kancalarını, konteyner namespace'lerini veya paket yollarını kapsadığını iddia etmez. |
| A missing optional ClamAV or Docker service on a new Fedora machine is not automatically an infection or a broken firewall. A truncated observation must not be treated as successful proof of absence. | Yeni kurulmuş Fedora'da isteğe bağlı ClamAV veya Docker servisinin bulunmaması doğrudan enfeksiyon veya firewall arızası değildir. Kesilmiş rapor, sorun bulunmadığının kanıtı sayılamaz. |
| The optional example systemd unit uses `/usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh`. It is not installed or enabled automatically and its sandbox has **not** been field-certified. See [service example](examples/aegis-firewall-check.service). | İsteğe bağlı systemd örneği `/usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh` yolunu kullanır. Otomatik kurulmaz/etkinleşmez ve sandbox **sahada sertifikalanmamıştır**. [Servis örneği](examples/aegis-firewall-check.service). |
| **No automatic export.** An older `aegis-firewall-export.sh` was referenced in historical records but its source is not available in this reviewed package; it is deliberately not fabricated or advertised as installed. Capture output privately only after confirming storage permissions and personally review it before sharing. | **Otomatik exporter yok.** Eski kayıtlarda `aegis-firewall-export.sh` geçiyor, ancak bu paket için kaynak koduna erişilemedi. Uydurulmadı ve kurulu olduğu iddia edilmedi. Çıktıları yalnızca izinlerini kontrol ettiğiniz özel konumda saklayın; paylaşmadan önce inceleyin. |

## Documentation / Belgeler

- [Installation & acceptance / Kurulum ve kabul](docs/INSTALL.md)
- [Operations & expected outputs / Komutlar ve beklenen çıktılar](docs/OPERATIONS.md)
- [Threat model, privacy, integration / Tehdit modeli, gizlilik, entegrasyon](docs/SECURITY.md)
- [Separate complete Arabic guide / الدليل العربي](README_AR.md)
- [Offline checks / Çevrimdışı kontroller](scripts/test-offline.sh)
- [Source SHA-256 / Kaynak SHA-256](SHA256SUMS)

**Original implementation version / Orijinal kod sürümü:** 0.7.1-review2. **Packaging track / Paketleme:** 05.5 documentation-and-compatibility review. No automatic policy changes.
