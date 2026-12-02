# Installation & acceptance | Kurulum ve kabul

## ENGLISH

**Target:** Fedora 44. **Implementation:** AEGIS Firewall Doctor `0.7.1-review2`, an on-demand privileged evidence collector, **not** firewall enforcement. **Release state:** original archived source + documentation/sandbox review. No current-host acceptance run for this new published packaging has been provided.

### 1. Obtain and inspect
```bash
git clone https://github.com/Ozhana/Fedora_Hardening_for_Surface.git
cd Fedora_Hardening_for_Surface/05.5-Firewall-Doctor
sha256sum -c SHA256SUMS
bash -n aegis-firewall-doctor.sh
bash scripts/test-offline.sh
```
Expected: all hashes `OK`, shell syntax exit zero, `DOCTOR_OFFLINE_PASS`. Do not execute as root if hashes or offline checks fail. These checks cannot prove that the project is free of vulnerabilities. Verify clone origin and GitHub history.

### 2. Platform dependencies
```bash
for x in bash sudo timeout head tr sed awk stat jq date sha256sum dd nft ss systemctl firewall-offline-cmd; do
  command -v "$x" || printf 'MISSING: %s\n' "$x"
done
```
Expected: one installed path for each command; any MISSING is a dependency to investigate. No packages installed by this check. For the complete audit, systemd, firewalld and relevant optional services are observed, not started. Do **not** start or enable unknown services as a workaround.

### 3. Optional root-owned install
```bash
sudo install -d -o root -g root -m 0755 /usr/local/libexec/aegis/firewall
sudo install -o root -g root -m 0755 aegis-firewall-doctor.sh /usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh
sudo restorecon -v /usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh
stat -c '%U:%G %a %n' /usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh
sha256sum aegis-firewall-doctor.sh /usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh
```
Expected: `root:root 755`, matching SHA-256 lines. `restorecon` may be quiet. No firewall change, package installation, timer enable or service start.

### 4. Safe pilot
```bash
DOCTOR=/usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh
/usr/bin/bash -p -- "$DOCTOR" --help
sudo /usr/bin/bash -p -- "$DOCTOR" validate
sudo /usr/bin/bash -p -- "$DOCTOR" audit
```
Expected help usage and, for audit, heading `DIAGNOSIS, NOT ENFORCEMENT`, ending with `=== Result ===`, `OBSERVATIONS=` and `FINDINGS_OR_WARNINGS=`. An exit code of 3 is a finding or incomplete observation, **not** permission to change firewall settings. Verify no new systemd unit or nftables table was added.

### 5. Optional systemd example
Read `examples/aegis-firewall-check.service` before any installation. The file is **manual-only**; no `[Install]` section. It is not installed or enabled automatically by the project. Sandboxing differs from manual sudo execution and may constrain some observations. Do not enable recurring root reports or write them to public paths.

### 6. Compatibility gate
Run Sentinel's own `verify` separately if Sentinel is installed. Doctor cannot attest Sentinel manifest and may report legacy-specific warnings. Distinguish missing ClamAV/Docker from an actual failure.

## TÜRKÇE

**Hedef:** Fedora 44. **Kaynak:** `0.7.1-review2`. Sadece çağrıldığında çalışan, yetkili kanıt okuyucu; firewall kuralları **uygulamaz**. Bu yeni dağıtım paketi için güncel Fedora üzerinde kabul testi henüz sunulmamıştır.

### 1. Kaynağı indir ve incele
Yukarıdaki ilk dört komutu kullan. Beklenen: tüm hash'lerde `OK`, `bash -n` başarılı ve `DOCTOR_OFFLINE_PASS`. Bunlar bağımsız güvenlik sertifikası değildir.

### 2. Bağımlılıklar
Yukarıdaki `for` sorgusu yalnızca program yollarını kontrol eder. `MISSING` varsa araştır. Araç hiçbir paket kurmaz ve eksik servisleri başlatmaz.

### 3. İsteğe bağlı kurulum
Yukarıdaki `sudo install`, `restorecon`, `stat`, `sha256sum` komutlarını uygula. Beklenen `root:root 755` ve kaynak/kurulu dosya hash eşleşmesi. Firewall veya servis durumunu değiştirmez.

### 4. Pilot denetim
`--help` → `validate` → `audit` sıralamasıyla ilerle. Sonuç raporunda `OBSERVATIONS=`, `FINDINGS_OR_WARNINGS=` ve `=== Result ===` ara. Çıkış 3 eksik veri veya bulgudur. Otomatik onarım yapma.

### 5. Systemd ve Sentinel
Servis örneği **yalnızca elle denenir**, otomatik kurulum/enable yoktur. Manual sudo ile systemd sandbox aynı güvenlik sınırı değildir. Sentinel'ın manifestini Sentinel `verify` ile kontrol et. ClamAV veya Docker'ın kurulu olmaması temiz Fedora'da otomatik arıza değildir.
