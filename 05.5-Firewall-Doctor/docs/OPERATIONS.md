# Operator reference | İşletim ve komut referansı

| ENGLISH | TÜRKÇE |
|:--|:--|
| The installed runtime path used below is `/usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh`. | Aşağıda kurulu çalışma yolu `/usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh`. |
| Use a local reviewed source instead of the installed path only when its SHA-256 and trust are checked. | Yerel kaynak ancak SHA-256 ve güvenilirliği denetlendiyse kullanılmalı. |

```bash
DOCTOR=/usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh
```

| Command / Komut | English purpose and expected output | Türkçe açıklama ve beklenen sonuç |
|:--|:--|:--|
| `/usr/bin/bash -p -- "$DOCTOR" --help` | Supported actions/exit status; expected `Usage:`, exit 0. | Kullanım ve çıkış kodları; beklenen `Usage:`, çıkış 0. |
| `sudo /usr/bin/bash -p -- "$DOCTOR" audit` | Bounded passive observations. Expected `DIAGNOSIS, NOT ENFORCEMENT` + `=== Result ===`; 0 or 3. | Sınırlı pasif inceleme. Beklenen aynı başlık ve `=== Result ===`; 0 veya 3. |
| `sudo /usr/bin/bash -p -- "$DOCTOR" validate` | Installed `firewall-offline-cmd --check-config`: disk configuration only, not live packet reachability. | `firewall-offline-cmd --check-config`: yalnız diskteki yapılandırma; canlı erişilebilirlik kanıtı değil. |
| `sudo /usr/bin/bash -p -- "$DOCTOR" plan` | Audit plus advisory guidance; expected `no apply in this release`. | Audit ve koşullu öneri; beklenen `no apply in this release`. |
| `sudo /usr/bin/bash -p -- "$DOCTOR" apply` | Unsupported; expected `STOP: Only audit/validate/plan; no mutation`, exit 2. | Desteklenmez; beklenen aynı STOP, çıkış 2. |
| `bash scripts/test-offline.sh` | Syntax, static contract, help checks; expected `DOCTOR_OFFLINE_PASS`. | Sözdizimi, statik sözleşme, yardım kontrolleri; beklenen `DOCTOR_OFFLINE_PASS`. |
| `sha256sum -c SHA256SUMS` | File integrity check; all files should print `OK`. | Dosya bütünlüğü; tüm dosyalar `OK` vermeli. |

### Read-only system checks / Salt-okunur sağlık denetimi
```bash
systemctl show firewalld.service -p LoadState -p ActiveState -p Result
sudo nft list tables
systemctl show aegis-firewall-sentinel.service -p LoadState -p ActiveState -p Result
```

**Expected / Beklenen:** firewalld might be `loaded` / `active` / `success`; nftables may list `table inet firewalld` and, **only if installed**, `table inet aegis_sentinel`. Do not infer protection solely from table names. Sentinel may be absent on an independent Doctor installation. / firewalld `loaded` / `active` / `success` olabilir. nftables `inet firewalld` ve Sentinel kuruluysa `inet aegis_sentinel` gösterebilir. Tablo adları tek başına koruma kanıtı değildir.

### Exit codes / Çıkış kodları
``0``: completed without reported warnings—not a security certificate / raporlanan uyarı yok—güvenlik sertifikası değil.
``3``: warnings or incomplete evidence / uyarı veya eksik veri.
``2``: invocation or dependency error / çağrı veya bağımlılık hatası.
Signal interruption may produce incomplete reports / sinyal kesintisi raporu eksik bırakabilir.

### Important interpretation / Önemli yorum
Doctor v0.7.1 includes historical `aegis-firewall-lockdown.service` checks and may not fully recognize new Sentinel units. Cross-check Sentinel with its own `verify`. ClamAV and Docker are optional. No automatic repair, updates, nft flush or firewall restart. Avoid publishing raw terminal reports.
