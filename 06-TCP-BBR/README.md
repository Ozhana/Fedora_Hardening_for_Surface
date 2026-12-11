# 06 — AEGIS TCP-BBR / FQ | Fedora 44 TCP Defaults

**Version / Sürüm:** `0.3.1-rc2` · **Classification / Sınıf:** Optional TCP optimization, **not a security control** · **Field evidence / Saha kanıtı:** One Fedora 44 Surface test with reboot PASS; rollback not field-tested.

**Complete language policy:** English is in the **LEFT** column and equivalent Turkish in the **RIGHT** column of every paired table. [Full, independent Arabic guide / الدليل العربي المستقل](README_AR.md). [Türkçe hızlı başlangıç](README_TR.md).

> **Evidence boundary / Kanıt sınırı:** This release preserves the reviewed Bash runtime. A user confirmed matching SHA-256, syntax, install, `audit`, `plan`, `apply`, independent `verify`, idempotent second `apply`, reboot persistence, 14 observed BBR TCP connections and continued Firewall Sentinel verification. **No live manual rollback, power-loss simulation, throughput/latency/battery benchmark or general Fedora-hardware certification.** / Kaynak sürüm korunmuştur; belirtilen saha kontrolleri başarılıdır. **Canlı rollback, güç kesintisi, hız/gecikme/pil ölçümü ve genel donanım sertifikası yoktur.**

## Installation, every command, output and recovery / Kurulum, tüm komutlar, çıktılar ve kurtarma

The tables below deliberately use explicit HTML formatting so GitHub renders both languages correctly. / GitHub'da iki dilin doğru görünmesi için aşağıda açık HTML biçimlendirmesi kullanılır.


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>1. Purpose & scope</h3><p>AEGIS TCP-BBR is an <strong>optional TCP performance-default manager</strong>, not a firewall, antivirus, encryption mechanism, or universal speed optimizer. It manages one local file (<code>/etc/sysctl.d/99-aegis-bbr.conf</code>), two TCP/qdisc defaults and an isolated transaction record. It does not rewrite NetworkManager, firewalld, Sentinel, interface qdisc trees, buffers or Wi-Fi drivers.</p><p><strong>Source:</strong> <code>0.3.1-rc2</code> Bash script, 614 lines, unchanged from its recorded SHA-256. <strong>Platform for mutating commands:</strong> Fedora 44 native or full VM; not container, WSL or OSTree.</p>
</td><td valign="top">
<h3>1. Amaç ve sınırlar</h3><p>AEGIS TCP-BBR, <strong>isteğe bağlı TCP performans varsayılanı yöneticisidir</strong>. Firewall, antivirüs, şifreleme çözümü veya evrensel hızlandırıcı değildir. Yalnızca <code>/etc/sysctl.d/99-aegis-bbr.conf</code>, iki varsayılan sysctl değeri ve özel işlem kaydını yönetir. NetworkManager, firewalld, Sentinel, ağ kartlarının kuyruk ağaçları, tamponlar ve Wi-Fi sürücüleri değiştirilmez.</p><p><strong>Kaynak:</strong> <code>0.3.1-rc2</code> Bash betiği, 614 satır, kayıtlı SHA-256 ile aynı. <strong>Değişiklik yapabilen komutların hedefi:</strong> Fedora 44 yerel veya tam VM; konteyner, WSL ve OSTree değil.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>2. Before/after: precise behavior</h3><pre><code>net.ipv4.tcp_congestion_control = cubic  -&gt; bbr
net.core.default_qdisc = fq_codel         -&gt; fq</code></pre><p>BBR is the default for <strong>new TCP connections</strong>; already-established connections need not switch. The <code>fq</code> value is a <strong>default queue discipline</strong>, not a command to replace existing device queues. A Wi-Fi interface may still show <code>noqueue</code>. Actual improvements in latency, throughput or battery were <strong>not</strong> established by the field test.</p>
</td><td valign="top">
<h3>2. Önce/sonra: kesin davranış</h3><pre><code>net.ipv4.tcp_congestion_control = cubic  -&gt; bbr
net.core.default_qdisc = fq_codel         -&gt; fq</code></pre><p>BBR <strong>yeni TCP bağlantıları için</strong> varsayılandır; mevcut bağlantılar otomatik olarak geçmek zorunda değildir. <code>fq</code> <strong>varsayılan kuyruk disiplinidir</strong>, çalışan ağ kartlarının kuyruklarını zorla değiştirme komutu değildir. Wi-Fi arayüzü hâlâ <code>noqueue</code> gösterebilir. Saha testi gecikme, hız veya pil ömrü artışını <strong>kanıtlamamıştır</strong>.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>3. Obtain source — inspect before root execution</h3><pre><code>git clone https://github.com/Ozhana/Fedora_Hardening_for_Surface.git
cd Fedora_Hardening_for_Surface/06-TCP-BBR
sha256sum -c SHA256SUMS</code></pre><p><strong>Expected:</strong> each tracked package file reports <code>OK</code>. Verify the repository identity and commit independently; a checksum manifest committed alongside the files is <em>integrity bookkeeping, not an independent publisher signature</em>. Never execute the old V8 source from the other repository as if it were rc2.</p>
</td><td valign="top">
<h3>3. Kaynağı al — root öncesinde incele</h3><pre><code>git clone https://github.com/Ozhana/Fedora_Hardening_for_Surface.git
cd Fedora_Hardening_for_Surface/06-TCP-BBR
sha256sum -c SHA256SUMS</code></pre><p><strong>Beklenen:</strong> manifestteki her dosya <code>OK</code> vermeli. Depo kimliğini ve commit'i bağımsız doğrula; birlikte yayımlanan SHA manifesti <em>bağımsız yayıncı imzası değil, bütünlük kayıt defteridir</em>. Eski depodaki V8 kaynağını rc2 yerine kullanma.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>4. Shell syntax and offline checks (without sudo)</h3><pre><code>bash -n ./aegis-net-bbr.sh &amp;&amp; echo BASH_SYNTAX_OK
bash ./tests/run.sh</code></pre><p><strong>Expected:</strong> <code>BASH_SYNTAX_OK</code> and the offline runner success marker documented in <a href="docs/TESTING.md">testing notes</a>. These checks do not exercise a real system rollback or validate throughput. Stop if a test fails; do not bypass a failure to apply the policy.</p>
</td><td valign="top">
<h3>4. Bash sözdizimi ve çevrimdışı testler (sudo yok)</h3><pre><code>bash -n ./aegis-net-bbr.sh &amp;&amp; echo BASH_SYNTAX_OK
bash ./tests/run.sh</code></pre><p><strong>Beklenen:</strong> <code>BASH_SYNTAX_OK</code> ve <a href="docs/TESTING.md">test notlarında</a> tanımlanan başarı işareti. Bu testler gerçek sistem rollback'ini veya ağ hızını doğrulamaz. Test hata verirse dur; politikayı uygulamak için hatayı atlama.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>5. Host baseline, one operation at a time</h3><pre><code>uname -r
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
sysctl net.ipv4.tcp_available_congestion_control
sysctl net.ipv4.tcp_allowed_congestion_control
tc -s qdisc show</code></pre><p><strong>Expected before first application (observed on one Fedora 44 Surface):</strong> <code>cubic</code>, <code>fq_codel</code>, available <code>reno cubic</code>, allowed <code>reno cubic</code>. These are examples, <strong>not universal defaults</strong>. <code>tc</code> may show <code>noqueue</code>. No command here changes the host.</p>
</td><td valign="top">
<h3>5. Sistem başlangıç durumu — her komut ayrı</h3><pre><code>uname -r
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
sysctl net.ipv4.tcp_available_congestion_control
sysctl net.ipv4.tcp_allowed_congestion_control
tc -s qdisc show</code></pre><p><strong>İlk kurulumdan önce bir Fedora 44 Surface cihazında gözlenen değerler:</strong> <code>cubic</code>, <code>fq_codel</code>, kullanılabilir <code>reno cubic</code>, izinli <code>reno cubic</code>. Bunlar <strong>evrensel varsayılan değildir</strong>. <code>tc</code> <code>noqueue</code> gösterebilir. Bu komutlar sistemi değiştirmez.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>6. Inspect already-installed runtime before copying</h3><pre><code>sudo test ! -e /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh &amp;&amp; echo NOT_INSTALLED
sudo test ! -L /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh &amp;&amp; echo NOT_A_SYMLINK</code></pre><p><strong>Expected:</strong> <code>NOT_INSTALLED</code> on a fresh host. If it is installed, stop and compare its SHA-256 and version before replacement. The symlink check is only one precondition and does not prove all parent paths safe. Do not overwrite a foreign runtime.</p>
</td><td valign="top">
<h3>6. Kopyalamadan önce kurulu sürümü incele</h3><pre><code>sudo test ! -e /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh &amp;&amp; echo NOT_INSTALLED
sudo test ! -L /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh &amp;&amp; echo NOT_A_SYMLINK</code></pre><p><strong>Beklenen:</strong> temiz kurulumda <code>NOT_INSTALLED</code>. Dosya zaten varsa üzerine yazmadan sürüm ve SHA-256 karşılaştırması yap. Symlink testi tek bir önkoşuldur; bütün üst dizinlerin güvenliğini tek başına kanıtlamaz. Başka bir kaynağı körlemesine değiştirme.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>7. Create the protected installation directory</h3><pre><code>sudo install -d -o root -g root -m 0755 /usr/local/libexec/aegis/tcp-brp</code></pre><p><strong>Explanation:</strong> <code>-d</code> creates the directory; <code>-o</code>/<code>-g</code> select owner/group; <code>-m 0755</code> sets permissions. <strong>Expected:</strong> a quiet zero exit. No TCP or firewall mutation.</p>
</td><td valign="top">
<h3>7. Korumalı kurulum dizinini oluştur</h3><pre><code>sudo install -d -o root -g root -m 0755 /usr/local/libexec/aegis/tcp-brp</code></pre><p><strong>Açıklama:</strong> <code>-d</code> dizin oluşturur; <code>-o</code>/<code>-g</code> sahip/grup belirler; <code>-m 0755</code> izinleri ayarlar. <strong>Beklenen:</strong> sessiz, başarılı çıkış. TCP veya firewall değişikliği yok.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>8. Install reviewed script and restore SELinux file label</h3><pre><code>sudo install -o root -g root -m 0755 ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
sudo restorecon -v /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh</code></pre><p><strong>Explanation:</strong> copy the already verified code; relabel to the host SELinux policy. <strong>Expected:</strong> install normally prints nothing; restorecon may be silent if no label changed. This does <strong>not</strong> enable BBR yet.</p>
</td><td valign="top">
<h3>8. Kaynağı kur ve SELinux etiketini düzelt</h3><pre><code>sudo install -o root -g root -m 0755 ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
sudo restorecon -v /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh</code></pre><p><strong>Açıklama:</strong> doğrulanmış betiği kopyalar; SELinux etiketini mevcut sistem politikasına göre ayarlar. <strong>Beklenen:</strong> install sessizdir; değişiklik yoksa restorecon sessiz olabilir. BBR bu adımda <strong>etkinleşmez</strong>.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>9. Verify installed identity and permissions</h3><pre><code>sha256sum ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
stat -c '%U:%G %a %n' /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh</code></pre><p><strong>Expected SHA-256 for both:</strong> <code>876b89b500901eecbf4ec86e0e656dc20da4908a90ad51ed87cce93ec1cdaf91</code>. <strong>Expected ownership:</strong> <code>root:root 755</code>. Do not continue if different.</p>
</td><td valign="top">
<h3>9. Kurulu dosyanın kimliği ve izinlerini doğrula</h3><pre><code>sha256sum ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
stat -c '%U:%G %a %n' /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh</code></pre><p><strong>İki dosya için beklenen SHA-256:</strong> <code>876b89b500901eecbf4ec86e0e656dc20da4908a90ad51ed87cce93ec1cdaf91</code>. <strong>Beklenen sahiplik:</strong> <code>root:root 755</code>. Farklıysa ilerleme.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>10. Set a convenient path for each new terminal</h3><pre><code>BBR=/usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
/usr/bin/bash -p -- &quot;$BBR&quot; --help</code></pre><p><strong>Expected:</strong> usage describing <code>audit</code>, <code>plan</code>, <code>apply</code>, <code>verify</code>, <code>rollback</code>, <code>status</code> and options. Help makes no privileged changes. Repeat the shell variable declaration in each new terminal; no <code>sudo -i</code> required.</p>
</td><td valign="top">
<h3>10. Her yeni terminal için kullanışlı yol değişkeni</h3><pre><code>BBR=/usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
/usr/bin/bash -p -- &quot;$BBR&quot; --help</code></pre><p><strong>Beklenen:</strong> <code>audit</code>, <code>plan</code>, <code>apply</code>, <code>verify</code>, <code>rollback</code>, <code>status</code> ve seçeneklerini açıklayan yardım. Yardım ayrıcalıklı değişiklik yapmaz. Her yeni kabukta değişkeni tekrar tanımla; <code>sudo -i</code> gerekli değildir.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>11. Audit — reads host TCP state, but output is private</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; audit</code></pre><p><strong>Expected:</strong> <code>TCP-BBR 0.3.1-rc2 — READ-ONLY OBSERVATIONS (not a successful apply)</code>, kernel settings, device qdiscs and TCP sockets. The tool reads module metadata but <strong>does not load kernel modules</strong>. The <code>ss</code> output can disclose local/remote IPs; redact before posting.</p>
</td><td valign="top">
<h3>11. Audit — TCP durumunu okur, rapor gizlidir</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; audit</code></pre><p><strong>Beklenen:</strong> <code>TCP-BBR 0.3.1-rc2 — READ-ONLY OBSERVATIONS (not a successful apply)</code>, kernel değerleri, cihaz qdisc bilgileri ve TCP soketleri. Modül meta verisi okunur, <strong>modül yüklenmez</strong>. <code>ss</code> çıktısı IP adresleri gösterebilir; paylaşmadan önce maskele.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>12. Plan — preview and conflict checks, no policy commit</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; plan</code></pre><p><strong>Expected:</strong> <code>TCP-BBR 0.3.1-rc2 | PLAN_SHA256=&lt;digest&gt;</code>, before/after values, side-effect warning, and unified diff for <code>/etc/sysctl.d/99-aegis-bbr.conf</code>. Plans inspect kernel module metadata, blacklist/hooks, host version, file ownership, sysctl precedence and transaction inputs. <strong>Do not approve a digest from a different plan.</strong> Temporary planning files may be created under <code>/run</code>; no persistent sysctl write.</p>
</td><td valign="top">
<h3>12. Plan — değişiklik önizlemesi ve çakışma kontrolü</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; plan</code></pre><p><strong>Beklenen:</strong> <code>TCP-BBR 0.3.1-rc2 | PLAN_SHA256=&lt;özet&gt;</code>, eski/yeni değerler, yan-etki uyarısı ve <code>/etc/sysctl.d/99-aegis-bbr.conf</code> farkı. Kernel modül bilgileri, blacklist/hook, Fedora sürümü, dosya sahipliği, sysctl öncelikleri ve işlem girdileri kontrol edilir. <strong>Başka planın hash'i onaylanmaz.</strong> <code>/run</code> altında geçici dosya olabilir; kalıcı sysctl yazılmaz.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>13. Apply — a deliberate write operation</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; apply</code></pre><p><strong>Risk: HIGH.</strong> The script recomputes a SHA-256 plan and asks <code>Type exactly APPLY &lt;CURRENT_PLAN_SHA256&gt; to continue:</code>. Only enter the digest displayed by <em>that invocation</em> after checking proposed changes. It durably prepares a single-slot rollback journal, loads <code>tcp_bbr</code>/<code>sch_fq</code> when needed, writes the owned file, sets kernel defaults and verifies. <strong>Expected:</strong> <code>DEFAULTS VERIFIED (snapshot)</code> followed by <code>APPLIED.</code>. A wrong digest is rejected.</p>
</td><td valign="top">
<h3>13. Apply — bilinçli değişiklik aşaması</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; apply</code></pre><p><strong>Risk: YÜKSEK.</strong> Betik plan SHA-256'sını yeniden hesaplar ve <code>Type exactly APPLY &lt;CURRENT_PLAN_SHA256&gt; to continue:</code> ister. Yalnızca <em>o çağrının</em> gösterdiği özeti, farkı inceledikten sonra gir. Kalıcı tek-yuvalı rollback günlüğü hazırlar, gerekirse <code>tcp_bbr</code>/<code>sch_fq</code> yükler, kendi dosyasını ve kernel varsayılanlarını yazar, kontrol eder. <strong>Beklenen:</strong> <code>DEFAULTS VERIFIED (snapshot)</code> ve <code>APPLIED.</code>. Yanlış özet reddedilir.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>14. Verify — independent acceptance, not a benchmark</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; verify</code></pre><p><strong>Expected:</strong> <code>DEFAULTS VERIFIED (snapshot): bbr / fq + managed configuration and inspected sysctl precedence.</code> and <code>NOT a verdict on interface queues, every socket, reboot persistence, security or throughput.</code>. The verifier compares current defaults, managed file and relevant precedence. It is <strong>not</strong> a reachability, throughput or all-sockets test.</p>
</td><td valign="top">
<h3>14. Verify — bağımsız kabul, hız testi değildir</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; verify</code></pre><p><strong>Beklenen:</strong> <code>DEFAULTS VERIFIED (snapshot): bbr / fq + managed configuration and inspected sysctl precedence.</code> ve <code>NOT a verdict on interface queues, every socket, reboot persistence, security or throughput.</code>. Canlı varsayılanları, yönetilen dosyayı ve ilgili önceliği karşılaştırır. Erişilebilirlik, hız veya bütün soketler için garanti <strong>değildir</strong>.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>15. Status — transaction evidence</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; status</code></pre><p><strong>Expected after apply:</strong> <code>TRANSACTION=APPLIED</code>, <code>RECORDED_BOOT=&lt;uuid&gt;</code> and <code>CURRENT_BOOT=&lt;uuid&gt;</code>. After reboot the IDs should differ; the persisted APPLIED state should remain. On a never-applied host, <code>NO JOURNAL</code> is possible. Do not share real machine identifiers unnecessarily.</p>
</td><td valign="top">
<h3>15. Status — işlem kanıtı</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; status</code></pre><p><strong>Uygulama sonrası beklenen:</strong> <code>TRANSACTION=APPLIED</code>, <code>RECORDED_BOOT=&lt;uuid&gt;</code> ve <code>CURRENT_BOOT=&lt;uuid&gt;</code>. Reboot sonrası kimlikler farklı, kalıcı APPLIED kaydı aynı olmalıdır. Henüz uygulanmamış makinede <code>NO JOURNAL</code> mümkündür. Gerçek makine kimliklerini gereksiz paylaşma.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>16. Idempotency — run apply a second time only after verify</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; apply</code></pre><p><strong>Expected:</strong> <code>bbr -&gt; bbr</code>, <code>fq -&gt; fq</code>, <code>NO-OP: no snapshot, persistent journal write, modprobe or sysctl write.</code>, then <code>DEFAULTS VERIFIED</code>. A second confirmation should <strong>not</strong> be requested for identical inputs. If it proposes a change, stop and investigate instead of approving.</p>
</td><td valign="top">
<h3>16. Idempotency — verify sonrası ikinci apply</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; apply</code></pre><p><strong>Beklenen:</strong> <code>bbr -&gt; bbr</code>, <code>fq -&gt; fq</code>, <code>NO-OP: no snapshot, persistent journal write, modprobe or sysctl write.</code>, sonra <code>DEFAULTS VERIFIED</code>. Aynı durumda ikinci onay istenmemeli. Yeni değişiklik önerirse onaylamak yerine durup incele.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>17. Reboot persistence — two independent checks</h3><pre><code>sudo systemctl reboot
# After signing back into Fedora:
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh verify
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh status</code></pre><p><strong>Expected:</strong> <code>bbr</code>, <code>fq</code>, <code>DEFAULTS VERIFIED</code>, <code>TRANSACTION=APPLIED</code> and differing boot IDs. Reboot is disruptive: save work before proceeding.</p>
</td><td valign="top">
<h3>17. Reboot kalıcılığı — iki bağımsız kontrol</h3><pre><code>sudo systemctl reboot
# Fedora yeniden açıldıktan sonra:
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh verify
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh status</code></pre><p><strong>Beklenen:</strong> <code>bbr</code>, <code>fq</code>, <code>DEFAULTS VERIFIED</code>, <code>TRANSACTION=APPLIED</code> ve farklı boot kimlikleri. Reboot iş kesintisidir; önce çalışmalarını kaydet.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>18. Socket evidence — redact sensitive endpoints</h3><pre><code>ss -tin state established | awk '
/^[[:space:]]+(bbr|cubic|reno)([[:space:]]|$)/ { count[$1]++; n++ }
END { printf &quot;BBR=%d\nCUBIC=%d\nRENO=%d\nTOTAL=%d\n&quot;, count[&quot;bbr&quot;], count[&quot;cubic&quot;], count[&quot;reno&quot;], n }'</code></pre><p><strong>Observed acceptance:</strong> 14 BBR, 0 CUBIC, 0 RENO in one sampled set of 14 TCP connections after reboot. <strong>Expected:</strong> counts may vary; zero TCP sockets is not failure. The filter counts only the listed algorithms; QUIC is not TCP, and existing connections may retain a previous choice.</p>
</td><td valign="top">
<h3>18. Soket kanıtı — IP adreslerini paylaşmadan</h3><pre><code>ss -tin state established | awk '
/^[[:space:]]+(bbr|cubic|reno)([[:space:]]|$)/ { count[$1]++; n++ }
END { printf &quot;BBR=%d\nCUBIC=%d\nRENO=%d\nTOTAL=%d\n&quot;, count[&quot;bbr&quot;], count[&quot;cubic&quot;], count[&quot;reno&quot;], n }'</code></pre><p><strong>Sahada gözlenen:</strong> reboot sonrası örneklenen 14 TCP bağlantısında 14 BBR, 0 CUBIC, 0 RENO. <strong>Beklenen:</strong> sayılar değişebilir; o anda TCP bağlantısı olmaması hata değildir. Filtre yalnızca belirtilen algoritmaları sayar; QUIC TCP değildir, eski bağlantılar önceki algoritmayı koruyabilir.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>19. Existing AEGIS integration — verify independently</h3><pre><code>sudo /usr/bin/python3 -I /usr/local/libexec/aegis/firewall-sentinel/aegis-firewall-sentinel.py verify
systemctl is-active aegis-firewall-sentinel-monitor.timer aegis-firewall-sentinel-monitor.path</code></pre><p><strong>Expected on a host with Sentinel:</strong> <code>VERIFIED: base Network Hardening, Sentinel egress policy, manifest, quarantine state, units, and runtime table match.</code> and two <code>active</code> lines. Sentinel and Doctor are <em>independent optional components</em>; BBR does not require them. <code>monitor-now</code> can return <code>INFO</code> or warn about blocked discovery, which is not proof of BBR failure.</p>
</td><td valign="top">
<h3>19. Diğer AEGIS katmanları — ayrı doğrulama</h3><pre><code>sudo /usr/bin/python3 -I /usr/local/libexec/aegis/firewall-sentinel/aegis-firewall-sentinel.py verify
systemctl is-active aegis-firewall-sentinel-monitor.timer aegis-firewall-sentinel-monitor.path</code></pre><p><strong>Sentinel kurulu makinede beklenen:</strong> <code>VERIFIED: base Network Hardening, Sentinel egress policy, manifest, quarantine state, units, and runtime table match.</code> ve iki <code>active</code> satırı. Sentinel ve Doctor <em>bağımsız, isteğe bağlı</em> katmanlardır; BBR için ön koşul değildir. <code>monitor-now</code> keşif trafiğinin engellenmesini raporlayabilir; bu tek başına BBR arızası değildir.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>20. Rollback within the same boot — HIGH RISK, NOT field tested</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; rollback</code></pre><p><strong>Do not use as a routine acceptance exercise on a working host.</strong> If an intentional rollback is genuinely needed and boot/kernel match the recorded transaction, the tool prints <code>ROLLBACK_SHA256=&lt;current-digest&gt; | files-only=0</code> and requests <code>ROLLBACK &lt;current-digest&gt;</code>. It verifies a conflict-aware restoration of the previous managed file and recorded live defaults. It will <strong>not</strong> undo already-established sockets, qdiscs or loaded modules. Rollback has <strong>not</strong> been field-accepted in the reported Surface session.</p>
</td><td valign="top">
<h3>20. Aynı boot'ta rollback — YÜKSEK RİSK, saha testi yapılmadı</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; rollback</code></pre><p><strong>Çalışan sistemde sıradan kabul testi için çalıştırma.</strong> Gerçek geri alma gerekli ve boot/kernel kayıtla aynıysa betik <code>ROLLBACK_SHA256=&lt;güncel-özet&gt; | files-only=0</code> üretir; <code>ROLLBACK &lt;güncel-özet&gt;</code> onayı ister. Önceki yönetilen dosya ve kaydedilmiş canlı varsayılanlar çakışma denetimiyle geri getirilir. Var olan soketleri, qdisc ağaçlarını ve yüklenmiş modülleri <strong>geri almaz</strong>. Bildirilen Surface denemesinde rollback <strong>saha kabulü almamıştır</strong>.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>21. Rollback after reboot — files-only, HIGH RISK</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; rollback --files-only</code></pre><p><strong>Important:</strong> a normal live rollback <em>refuses</em> a different boot/kernel. <code>--files-only</code> instead restores the recorded managed configuration file with conflict checks and prints <code>FILES RESTORED ONLY</code>; live TCP defaults remain unchanged until separately assessed. Do not treat this as immediate full restoration. A further deliberate reboot and separate baseline verification may be required. Obtain and approve the <strong>new</strong> rollback digest; never reuse the apply digest.</p>
</td><td valign="top">
<h3>21. Reboot sonrası rollback — yalnız dosya, YÜKSEK RİSK</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; rollback --files-only</code></pre><p><strong>Önemli:</strong> canlı değerleri geri alan normal rollback <em>farklı boot/kernel</em> durumunu reddeder. <code>--files-only</code> kayıtlı dosyayı çakışma denetimiyle geri getirip <code>FILES RESTORED ONLY</code> üretir; canlı TCP varsayılanları ayrıca değerlendirilene kadar aynı kalır. Bunu tam anlık geri dönüş sanma. Kontrollü reboot ve temel durumun bağımsız doğrulaması gerekebilir. <strong>Yeni</strong> rollback özetini inceleyerek onayla; apply özetini yeniden kullanma.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>22. --approve SHA256 — non-interactive exact-plan approval</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; apply --approve &lt;CURRENT_PLAN_SHA256&gt;</code></pre><p><strong>Risk: HIGH.</strong> Shell placeholders must be replaced with a newly reviewed 64-character lowercase SHA-256. This switches from a terminal prompt to an <em>exact digest comparison</em>; it does not make apply read-only. A wrong digest fails. <code>--approve</code> also supports <code>rollback</code> with a distinct rollback digest. Prefer interactive approval for beginners.</p>
</td><td valign="top">
<h3>22. --approve SHA256 — etkileşimsiz, tam plan onayı</h3><pre><code>sudo /usr/bin/bash -p -- &quot;$BBR&quot; apply --approve &lt;CURRENT_PLAN_SHA256&gt;</code></pre><p><strong>Risk: YÜKSEK.</strong> Yer tutucu, yeni incelenmiş 64 karakterli küçük harf SHA-256 ile değiştirilmelidir. Terminal sorusu yerine <em>tam özet eşleştirmesi</em> kullanılır; apply'ı salt-okunur yapmaz. Yanlış özet reddedilir. <code>--approve</code> ayrı rollback özetine bağlı olarak <code>rollback</code> için de geçerlidir. Yeni başlayanlara etkileşimli onay önerilir.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>23. Failure codes, transaction safety and boundaries</h3><p><code>0</code>: requested operation completed. <code>2</code>: STOP/preflight/contract failure. <code>3</code>: verify did not attest requested state. <code>75</code>: busy writer lock. <code>130/143/129</code>: interrupt/termination/hangup paths. A command that prints <code>STOP</code>, an incomplete journal, an interrupted rollback, or a changed foreign sysctl owner is a <strong>stop condition</strong>; do not delete locks/journals or issue random <code>sysctl -w</code>/<code>modprobe -r</code> workarounds. Code runs as root and cannot protect against hostile privileged writers, kernel bugs or power failure after incomplete durable operations.</p>
</td><td valign="top">
<h3>23. Hata kodları, işlem güvenliği ve sınırlar</h3><p><code>0</code>: istenen işlem tamamlandı. <code>2</code>: STOP/önkoşul/sözleşme hatası. <code>3</code>: verify hedef durumu doğrulayamadı. <code>75</code>: yazma kilidi meşgul. <code>130/143/129</code>: kesinti/sonlandırma/oturum kapanma yolları. <code>STOP</code>, yarım işlem kaydı, başarısız rollback veya yabancı sysctl sahibi değişimi <strong>durma nedenidir</strong>; kilit/günlüğü silme veya rastgele <code>sysctl -w</code>/<code>modprobe -r</code> deneme. Kod root yetkilidir; kötü niyetli ayrıcalıklı yazıcılar, kernel hataları veya güç kesintisine karşı tam garanti vermez.</p>
</td></tr></tbody></table>


<table>
<thead><tr><th width="50%">ENGLISH 🇬🇧</th><th width="50%">TÜRKÇE 🇹🇷</th></tr></thead>
<tbody><tr><td valign="top">
<h3>24. Privacy, reproducibility and next-stage evidence</h3><p>Never publish raw output from <code>audit</code> or <code>ss -tin</code>; it may reveal endpoint IPs and connection context. No actual private addresses, usernames, machine IDs or journal IDs are shipped in this repository. Field acceptance is an anonymized, user-provided transcript summary; no reproducible performance benchmark or live destructive rollback claim. Read <a href="docs/FIELD_ACCEPTANCE.md">field evidence</a>, <a href="docs/TESTING.md">test scope</a>, <a href="docs/SECURITY_AND_RECOVERY.md">recovery</a> and the separate <a href="README_AR.md">Arabic manual</a>.</p>
</td><td valign="top">
<h3>24. Mahremiyet, tekrar üretilebilirlik ve kanıt</h3><p><code>audit</code> veya <code>ss -tin</code> ham çıktısını GitHub'a gönderme; IP adresleri ve bağlantı bilgileri içerebilir. Depoya gerçek özel adres, kullanıcı adı, machine-id veya boot kimliği konmadı. Saha kabulü, kullanıcının anonimleştirilmiş çıktı özetidir; tekrarlanabilir performans benchmark'ı veya gerçek yıkıcı rollback başarısı iddia edilmez. <a href="docs/FIELD_ACCEPTANCE.md">saha kanıtı</a>, <a href="docs/TESTING.md">test sınırları</a>, <a href="docs/SECURITY_AND_RECOVERY.md">kurtarma</a> ve bağımsız <a href="README_AR.md">Arapça kılavuz</a>u oku.</p>
</td></tr></tbody></table>

## Additional documents / Ek belgeler

- [README_TR.md](README_TR.md) — fast Turkish starting point / Türkçe hızlı başlangıç.
- [README_AR.md](README_AR.md) — independent complete Arabic guide / bağımsız eksiksiz Arapça.
- [docs/INSTALL_EN.md](docs/INSTALL_EN.md) · [docs/INSTALL_TR.md](docs/INSTALL_TR.md) — sequential setup and acceptance.
- [docs/OPERATIONS.md](docs/OPERATIONS.md) — all CLI actions, exit codes, examples.
- [docs/SECURITY_AND_RECOVERY.md](docs/SECURITY_AND_RECOVERY.md) — transaction boundaries and recovery decision tree.
- [docs/FIELD_ACCEPTANCE.md](docs/FIELD_ACCEPTANCE.md) — anonymized Fedora 44 observations and explicit untested claims.
- [docs/TESTING.md](docs/TESTING.md) — what local automated tests do / do not establish.
- [docs/CHANGELOG.md](docs/CHANGELOG.md) — version provenance and publication changes.
- [SHA256SUMS](SHA256SUMS) — integrity catalog, not detached signature.

## Upstream references / Birincil teknik kaynaklar

- [Linux kernel ip-sysctl documentation](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html) — meaning of TCP congestion-control defaults, available and allowed algorithms.
- [systemd sysctl.d manual](https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html) — directory precedence, lexicographic ordering and ownership cautions.
- [MIT LICENSE](../LICENSE) — repository license.

**Safety rule / Güvenlik kuralı:** Stop at a new or unexplained `STOP`/drift/rollback condition; no automated hardening enforcement or silent trust baseline changes. / Beklenmedik STOP, sapma veya rollback durumunda dur; sessiz sertleştirme veya güven başlangıcı değiştirme yok.
