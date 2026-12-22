# Windows Installer and Service Commands

Bu dosya `AG-012` Windows service wrapper ve `AG-015` Windows installer asset
icin manuel test komutlarini tanimlar.
Komutlar Windows uzerinde Administrator PowerShell ile calistirilir.

-------------------------------------------------------------------------------
## 1. Binary
-------------------------------------------------------------------------------

macOS uzerinden Windows binary:

```bash
./scripts/build/windows.sh
```

Windows paket klasoru:

```bash
./scripts/build/windows-package.sh
```

Paket ciktisi:

```text
dist/windows/EndpointAgent.zip
dist/windows/EndpointAgent/endpoint-agent.exe
dist/windows/EndpointAgent/bootstrap-package.ps1
dist/windows/EndpointAgent/install.ps1
dist/windows/EndpointAgent/uninstall.ps1
dist/windows/EndpointAgent/README.md
dist/windows/EndpointAgent/SHA256SUMS
```

Trusted remote-bridge release paketinde bunlara ek olarak
`remote-bridge-attestation-evidence.b64` ve
`remote-bridge-attestation-evidence-summary.json` bulunur. Yerel gelistirme
paketi release signing kaniti uretmedigi icin bu iki dosyayi tasimaz.

### Artifact host + versiyon (Faz 22.5 M1)

Tek-komut bootstrap artifact'leri `https://testai.acik.com/artifacts/endpoint-agent/current/`
altinda statik servis edilir (GitOps: platform-k8s-gitops `artifact-host` nginx +
`ghcr.io/halildeu/platform-agent-artifacts` image). `current` alias'i o an pinli
release'i gosterir; immutable release yolu da
`https://testai.acik.com/artifacts/endpoint-agent/<VERSION>/` seklindedir.
`-ExpectedZipSha256` degerini `.../EndpointAgent.zip.sha256` dosyasindan alin.
Bootstrap scripti `-ApiUrl` verilmediginde API hostunu `-PackageUrl` hostundan
turetir: `https://<host>/api/v1/endpoint-agent`. Auto-enroll mTLS hostu da
`https://mtls.<host>/api/v1/endpoint-agent` olur. Ornek: test artifact'i
`testai.acik.com` ise test API/mTLS, prod artifact'i `ai.acik.com` ise prod
API/mTLS kullanilir. Explicit `-ApiUrl` / `-AutoEnrollApiUrl` degerleri override
eder.

**Retention**: artifact host AYNI ANDA yalnizca pinli (current) release surumunu
servis eder; image yeni surume rollover edince eski `/artifacts/<old-tag>/` URL'leri
404 olabilir. Tum surumlerin kalici arsivi GitHub release asset'leridir
(`EndpointAgent.zip`, `bootstrap-package.ps1`, loose dosyalar). Install komutu her
zaman current pinli surumu kullanir.

Pilot ZIP artifact kurulumu — domain/mTLS auto-enroll:

```powershell
$ArtifactBase = "https://testai.acik.com/artifacts/endpoint-agent/current"
$PackageUrl = "$ArtifactBase/EndpointAgent.zip"
$ExpectedZipSha256 = ((iwr -UseBasicParsing "$ArtifactBase/EndpointAgent.zip.sha256").Content -split "\s+")[0]

iwr -UseBasicParsing `
  "$ArtifactBase/bootstrap-package.ps1" `
  -OutFile "$env:TEMP\endpoint-agent-bootstrap.ps1"

powershell.exe -ExecutionPolicy Bypass -File "$env:TEMP\endpoint-agent-bootstrap.ps1" `
  -PackageUrl $PackageUrl `
  -ExpectedZipSha256 $ExpectedZipSha256 `
  -AutoEnroll `
  -AutoEnrollCertSANURIPrefix "adcomputer:" `
  -Start `
  -Force
```

Bu yol token istemez. Makinede AD CS / mTLS client certificate hazir degilse
servis auto-enroll modunda bekler ve HMAC token fallback'e sessiz dusmez.

Pilot ZIP artifact kurulumu — gecici HMAC token fallback:

```powershell
$ArtifactBase = "https://testai.acik.com/artifacts/endpoint-agent/current"
$PackageUrl = "$ArtifactBase/EndpointAgent.zip"
$ExpectedZipSha256 = ((iwr -UseBasicParsing "$ArtifactBase/EndpointAgent.zip.sha256").Content -split "\s+")[0]

iwr -UseBasicParsing `
  "$ArtifactBase/bootstrap-package.ps1" `
  -OutFile "$env:TEMP\endpoint-agent-bootstrap.ps1"

powershell.exe -ExecutionPolicy Bypass -File "$env:TEMP\endpoint-agent-bootstrap.ps1" `
  -PackageUrl $PackageUrl `
  -ExpectedZipSha256 $ExpectedZipSha256 `
  -Start
```

`bootstrap-package.ps1` token'i gizli prompt ile alir; token komut satirina
yazilmaz. Script ZIP hash'ini ve ZIP icindeki `SHA256SUMS` dosyasini dogrular,
sonra `install.ps1` akisini calistirir.

Imzali release paketleri remote-bridge SLSA provenance kanitini ZIP icinde
tasir. `-RemoteBridgeEnabled` kullanildiginda bootstrap bu dosyalarin
`SHA256SUMS` kapsaminda olmasini ve kanitin agent limitlerine uygun, tek satir
standard base64 olmasini zorunlu tutar; kanit eksik veya bozuksa kurulum
fail-closed durur. Kanit signing private key icermez ve bootstrap tarafindan
ekrana yazilmaz.

Mevcut serviste `-Force` bir **declarative replacement** islemidir: bootstrap
eski remote-bridge veya self-update policy degerlerini sessizce miras almaz.
`RemoteBridgeOperationsEnabled`, permit public key/KID, device-key session,
VIEW_ONLY enablement/attended-consent/mask, mTLS selector, TLS server name ve
self-update parametreleri dahil tam istenen policy acikca verilmelidir.
Bootstrap bu parametreleri `install.ps1` ile birebir tasir. VIEW_ONLY,
PTY/command operations'tan bagimsizdir; iki capability yalniz broker permit
trust anchor'larini ortak kullanir. Device-key session ve pilot auto-consent
yalniz constrained operations ile; attended-consent veya mask ise yalniz
VIEW_ONLY ile etkinlestirilebilir. Mask degeri canonical
`x,y,width,height` basis-point formatinda ve primary monitor sinirlari icinde
olmalidir.
Replacement baslamadan once mevcut install tree korumali bir rollback dizinine,
service-specific Environment ise yalniz installer process bellegine snapshot
edilir; yeni servis saglikli baslamazsa
eski binary, install tree root/child ACL'leri, service SDDL/failure-action policy'si,
service-specific Environment, baslangic modu ve calisma durumu hash/esitlik
kontroluyle geri yuklenir. Explicit fresh-enrollment sirasinda tasinan eski HMAC
credential store da kurulum basarisiz olursa geri yuklenir. Rollback de
basarisiz olursa payload silinmez ve yol operator recovery icin raporlanir.
Eski service kaydi var ama eski binary zaten silinmisse tam binary rollback
matematiksel olarak mumkun degildir; `-Force` bu bozuk-durum repair yolunda
yalniz yeni candidate `--version` readiness kontrolunden gectikten sonra ilerler
ve bu siniri acik warning ile bildirir. Normal upgrade bunu kabul etmez: mevcut
binary hash'i snapshot oncesi/sonrasi ve rollback kopyasinda ayni olmadan eski
servis kaldirilmaz.
Fresh enrollment servis tarafindan DPAPI persistence + accepted heartbeat ile
dogrulanirsa eski `.bak-*` credential dosyasi silinir; bu kanit gelmezse
operator recovery icin korunur. `AgentId`/`AgentSecret` legacy HMAC varyantinda
secret her cold startta gerektigi icin service Environment icinde kalmasi
tasarimsaldir; Faz 22.6 TPM/auto-enroll yolu bu varyanti kullanmaz.

HMAC fallback kurulumu, onceki bir `-AutoEnroll` denemesinden kalmis
`HKLM:\SOFTWARE\EndpointAgent` `Mode` / `ApiUrl` / `EnrollmentJitterSeconds`
override'larini servis baslamadan once temizler. Boylece servis HMAC env
tasirken stale registry yuzunden auto-enroll modunda acilmaz.

Mevcut enrolled cihazda HMAC credential store varsa bu yol upgrade-preserve
modunda eski credential'i korur. Fresh re-enrollment istiyorsaniz explicit
olarak `-ResetCredentialStore` verin; aksi halde yeni token verilse bile script
fail-fast eder ve eski store'un sessizce kullanilmasini onler:

```powershell
powershell.exe -ExecutionPolicy Bypass -File "$env:TEMP\endpoint-agent-bootstrap.ps1" `
  -PackageUrl $PackageUrl `
  -ExpectedZipSha256 $ExpectedZipSha256 `
  -ResetCredentialStore `
  -Start `
  -Force
```

Windows uzerinde manuel path:

```powershell
New-Item -ItemType Directory -Force C:\Program Files\EndpointAgent
Copy-Item .\endpoint-agent.exe "C:\Program Files\EndpointAgent\endpoint-agent.exe"
```

-------------------------------------------------------------------------------
## 2. Config
-------------------------------------------------------------------------------

MVP config env uzerinden okunur. Windows service kullanimi icin machine-level
environment variable gerekir:

```powershell
[Environment]::SetEnvironmentVariable("ENDPOINT_AGENT_API_URL", "https://backend.example.local/api/v1/endpoint-agent", "Machine")
[Environment]::SetEnvironmentVariable("ENDPOINT_AGENT_ENROLLMENT_TOKEN", "<token>", "Machine")
```

Enrolled agent icin:

```powershell
[Environment]::SetEnvironmentVariable("ENDPOINT_AGENT_ID", "<agent-id>", "Machine")
[Environment]::SetEnvironmentVariable("ENDPOINT_AGENT_SECRET", "<agent-secret>", "Machine")
[Environment]::SetEnvironmentVariable("ENDPOINT_AGENT_INSTALL_ID", "<install-id>", "Machine")
```

Secret degerleri komut gecmisinde kalabilecegi icin production installer fazinda
Windows Credential Manager veya DPAPI store'a tasinacaktir.

### Self-update host allowlist (platform-agent#273)

`-SelfUpdateEnabled` ile kurulumda `-SelfUpdateAllowedHosts` zorunludur ve
`ENDPOINT_AGENT_SELF_UPDATE_ALLOWED_HOSTS` olarak yazilir. Eslesme tam host
esitligidir (wildcard/suffix yok) ve yonlendirme zincirindeki her hop ayni
listeye karsi ayri ayri dogrulanir.

GitHub release asset'leri icin kanonik deger:

```powershell
-SelfUpdateAllowedHosts "github.com,release-assets.githubusercontent.com"
```

Katalogdaki `https://github.com/Halildeu/platform-agent/releases/download/<tag>/endpoint-agent.exe`
URL'i 302 ile `release-assets.githubusercontent.com` hostuna yonlenir; bu host
listede yoksa her indirme `POLICY_URL_REJECTED` / `host not in allowlist` ile
reddedilir. `objects.githubusercontent.com` GitHub'in onceki asset hostudur;
geriye donuk dayaniklilik icin listeye eklenebilir ama tek basina yeterli
degildir.

Mevcut bir cihazda deger eskiyse yeni deger `-Force` declarative replacement ile
tum self-update parametreleriyle birlikte yeniden verilmelidir (bkz. bolum 1);
bootstrap eski policy degerlerini miras almaz.

-------------------------------------------------------------------------------
## 3. Logging
-------------------------------------------------------------------------------

Default log path:

```text
C:\ProgramData\EndpointAgent\logs\endpoint-agent.log
```

Override:

```powershell
[Environment]::SetEnvironmentVariable("ENDPOINT_AGENT_LOG_DIR", "C:\ProgramData\EndpointAgent\logs", "Machine")
```

Event Log source default service name ile aynidir:

```text
EndpointAgent
```

Custom service name kullanilirsa Event Log source da custom service name olur.
Log redaction kurallari icin `docs/LOGGING.md` izlenir.

-------------------------------------------------------------------------------
## 4. Service Commands
-------------------------------------------------------------------------------

Installer ile install:

```powershell
.\install.ps1 `
  -ApiUrl "https://backend.example.local/api/v1/endpoint-agent" `
  -EnrollmentToken "<token>" `
  -MaintenanceToken "<one-time-maintenance-token>" `
  -Start
```

Mevcut service'i degistirmek icin:

```powershell
.\install.ps1 -Force -MaintenanceToken "<one-time-maintenance-token>" -Start
```

Mevcut enrolled service'i yeni enrollment token ile fresh enroll etmek icin
`-ResetCredentialStore` zorunludur. Bu flag eski
`C:\ProgramData\EndpointAgent\config\hmac-credential.dpapi` dosyasini
`.bak-<timestamp>` olarak yedekler ve yeni token'in gercek enrollment kaynagi
olmasini saglar:

```powershell
.\install.ps1 `
  -ApiUrl "https://testai.acik.com/api/v1/endpoint-agent" `
  -EnrollmentToken "<token>" `
  -ResetCredentialStore `
  -Force `
  -Start
```

Uninstall:

```powershell
.\uninstall.ps1 -MaintenanceToken "<one-time-maintenance-token>"
```

Config ve loglari da kaldirmak icin:

```powershell
.\uninstall.ps1 -MaintenanceToken "<one-time-maintenance-token>" -RemoveConfig -RemoveLogs
```

-------------------------------------------------------------------------------
## 5. Tamper Protection
-------------------------------------------------------------------------------

Installer default olarak Windows tamper protection hardening uygular:

```text
service delayed-auto-start
service failure action: restart
service SDDL: SYSTEM/Admin full, Authenticated Users read/interrogate only
install/config/log directory ACL: SYSTEM/Admin full
maintenance token hash: ENDPOINT_AGENT_MAINTENANCE_TOKEN_SHA256
```

Maintenance token installer tarafinda hash olarak saklanir. Token degeri loglanmaz
ve config'e plaintext yazilmaz. Token backend hazir olana kadar pilot kurulumda
tek kullanimlik local operasyon token'i olarak verilir; backend geldikten sonra
panelden reason + expiry ile uretilecek.

Hash'i onceden uretip token'i installer komut satirinda kullanmak istemezseniz:

```powershell
.\install.ps1 `
  -MaintenanceTokenHash "<sha256-lowercase-hex>" `
  -Start
```

Stop/uninstall komutlari token hash konfiguru edildiyse token ister:

```powershell
& "C:\Program Files\EndpointAgent\endpoint-agent.exe" service stop --maintenance-token "<token>"
& "C:\Program Files\EndpointAgent\endpoint-agent.exe" service uninstall --maintenance-token "<token>"
```

Development/lab icin hardening kapatilabilir:

```powershell
.\install.ps1 -DisableTamperProtection -Start
```

Parallels/Windows live smoke:

```powershell
.\scripts\test\windows-live.ps1
```

Manual install:

```powershell
& "C:\Program Files\EndpointAgent\endpoint-agent.exe" service install
```

Start:

```powershell
& "C:\Program Files\EndpointAgent\endpoint-agent.exe" service start
```

Status:

```powershell
& "C:\Program Files\EndpointAgent\endpoint-agent.exe" service status
```

Stop:

```powershell
& "C:\Program Files\EndpointAgent\endpoint-agent.exe" service stop --maintenance-token "<token>"
```

Uninstall:

```powershell
& "C:\Program Files\EndpointAgent\endpoint-agent.exe" service uninstall --maintenance-token "<token>"
```

Read-only local user diagnostik:

```powershell
& "C:\Program Files\EndpointAgent\endpoint-agent.exe" diagnose local-users
```

Custom service name:

```powershell
& "C:\Program Files\EndpointAgent\endpoint-agent.exe" service install --name EndpointAgentTest --display-name "Endpoint Agent Test"
```

Installer, custom service name kullaniminda binary'yi SCM tarafinda su internal
argumanla baslatir:

```text
--service-run-name <service-name>
```

Bu arguman manuel calistirma icin degildir; service handler'in Windows SCM ile
dogru service name uzerinden konusmasini saglar.

-------------------------------------------------------------------------------
## 6. Live Verification Checklist
-------------------------------------------------------------------------------

Windows pilot makinede `AG-012` kapatmak icin:

```text
service install ok
service start ok
service status RUNNING
service stop ok
service status STOPPED
service uninstall ok
Windows Event Log source olustu
Agent backend'e heartbeat atti
```

`AG-019` tamper protection icin ek kontroller:

```text
service failure action RESTART
DelayedAutoStart=1
service SDDL Authenticated Users icin SERVICE_STOP vermez
wrong maintenance token ile stop reddedilir
correct maintenance token ile kontrollu stop/uninstall calisir
install/config/log ACL normal kullanici write/delete yetkisi vermez
```
