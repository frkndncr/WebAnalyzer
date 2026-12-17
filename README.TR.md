<div align="center">

# WebAnalyzer

### Alan adında açıkta ne var — ve tam olarak nasıl düzeltilir

**Açık kaynak saldırı yüzeyi tarayıcısı: 35 modül, gerçekçi önem derecesi, düzeltme yolu ve konumu olan bulgular, ayrıca yalnızca yeni olanı bildiren sürekli izleme.**

CLI · GitHub Action (SARIF) · self-host panel · HTML/PDF rapor — MIT lisanslı.

[![Version](https://img.shields.io/pypi/v/webanalyzer-security?color=blue)](https://pypi.org/project/webanalyzer-security/)
[![Python](https://img.shields.io/badge/python-3.8+-green?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-red)](LICENSE)
[![PyPI](https://img.shields.io/badge/pip-webanalyzer--security-yellow?logo=pypi&logoColor=white)](https://pypi.org/project/webanalyzer-security/)
[![CI](https://github.com/frkndncr/WebAnalyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/frkndncr/WebAnalyzer/actions/workflows/ci.yml)
[![Stars](https://img.shields.io/github/stars/frkndncr/WebAnalyzer?style=social)](https://github.com/frkndncr/WebAnalyzer/stargazers)

**[🖥️ Canlı Panel](https://webanalyzer.c4softwarestudio.com/) · [⚡ API & Dokümanlar](https://webanalyzer-api.onrender.com/docs) · [📝 Detaylı Makale](https://medium.com/@frkndncr/webanalyzer-next-gen-domain-reconnaissance-vulnerability-scanner-94fe899a64d1)**

<img src="docs/assets/dashboard_overview.png" alt="WebAnalyzer paneli: ortalama skor, önem derecesine göre bulgular ve son taramalar" width="820" />

*(English README: [README.md](README.md))*

</div>

---

## 30 saniyede dene

```bash
pip install webanalyzer-security
webanalyzer scan example.com --passive
```

```text
example.com  score 71/100 (C)  findings 3 [critical 0 high 0 medium 2 low 1 info 0]
  MEDIUM   Missing security header: Content-Security-Policy  (Security Analysis)
  MEDIUM   Missing security header: Strict-Transport-Security  (Security Analysis)
  LOW      Missing security header: X-Content-Type-Options  (Security Analysis)
```

Her bulgu yalnızca kırmızı bir etiket değil; ne anlama geldiğini, nasıl düzeltileceğini ve nerede olduğunu söyler:

```text
MEDIUM  Missing security header: Content-Security-Policy
What it means  CSP is the strongest browser-side defence against XSS. Its absence does not
               make the site vulnerable by itself; it removes the safety net.
How to fix     Start with Content-Security-Policy-Report-Only, then enforce. Avoid 'unsafe-inline'.
               Example: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'
Where          https://example.com/
```

## Üç kullanım şekli

| | Komut | Ne elde edersin |
|---|---|---|
| 🔍 **Alan adı denetimi** | `webanalyzer scan example.com -f html -o report.html` | Önem derecesi, düzeltme ve konum içeren, müşteriye verilebilir rapor |
| 🚦 **CI kapısı** | `uses: frkndncr/WebAnalyzer@v3` ve `fail-on: high` | GitHub Security sekmesinde bulgular (SARIF) ve seçtiğin eşiğin üstünde kırılan build; CLI'da `--baseline` yalnızca yeni bulgularda kırar |
| 🔔 **Sürekli izleme** | `webanalyzer watch example.com --passive` | Günlük yeniden tarama; yalnızca **yeni** bir şey çıktığında Slack / Telegram / webhook bildirimi — unutulmuş bir subdomain'de süresi dolan sertifika, açıkta kalan `.env`, zayıflayan DMARC |

## Neden WebAnalyzer?

- **🎯 Uygulanabilir bulgular.** Önem dereceleri kalibre edilmiştir (eksik bir header "critical" değildir), her bulgunun örnek değerli somut bir düzeltmesi ve konumu vardır, secret'lar her zaman maskelenir ve bilinen false positive'ler testlerle elenmiştir.
- **🎛️ On araç yerine bir araç.** WHOIS, DNS, subdomain, e-posta güvenliği (SPF/DKIM/DMARC/MTA-STS), TLS, CSP, açık dosyalar ve source map'ler, GraphQL introspection, bulut bucket'ları, JS secret'ları ve zafiyetli kütüphaneler, API testi — tarama başına seçilebilir.
- **📊 Sadece log değil, panel.** Skorlar, bulgular, ağ haritaları ve saldırı yollarıyla React komuta merkezi; `docker compose up -d` ile çalışır.
- **🧩 Kolay genişletilir.** Her modül tek bir Python dosyası ve bir decorator — bkz. [`docs/WRITING_A_MODULE.md`](docs/WRITING_A_MODULE.md).

> WebAnalyzer, `nuclei` veya `amass`'ı geçmeye çalışmaz — kanıtlanmış keşif tekniklerinin üzerine **bütünleşik bir arayüz ve raporlama katmanı** koyar.

---

## Hızlı başlangıç

### 🐳 Docker Compose (önerilen — tek komut)

MySQL veritabanı, FastAPI backend ve React panelini birlikte ayağa kaldırır; tüm sistem bağımlılıkları (Python, Go, Node, Nmap, Subfinder) hazır gelir.

```bash
git clone https://github.com/frkndncr/WebAnalyzer.git
cd WebAnalyzer
docker compose up -d --build
```

- **Panel:** http://localhost:8080
- **API dokümanları:** http://localhost:8000/docs

### 📦 pip (yalnızca CLI)

```bash
pip install webanalyzer-security
webanalyzer
```

### ⚡ Manuel (geliştirici modu)

```bash
git clone https://github.com/frkndncr/WebAnalyzer.git
cd WebAnalyzer
pip install -r requirements.txt

# Backend
uvicorn api:app --host 0.0.0.0 --port 8000 --reload

# Frontend (ikinci bir terminalde)
cd dashboard && npm install && npm run dev   # http://localhost:5173
```

Tekil taramalar için veritabanı opsiyoneldir (sonuçlar `logs/<domain>/results.json`'a da yazılır). Kalıcı depolama için `DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` ayarlayın — şema ilk bağlantıda otomatik oluşturulur.

> **Bir sunucuda mı çalıştırıyorsunuz?** Her `/api/*` çağrısında API anahtarı istemek için `API_KEYS`, panelin adresi için `CORS_ORIGINS` ve makinenin kaldırabileceği kadar `MAX_CONCURRENT_SCANS` ayarlayın (bkz. [`.env.example`](.env.example)).
>
> **Herkese açık bir sunucu mu barındırıyorsunuz?** `DEMO_MODE=true` ayarlayın; tarama isteklerini istemci başına sınırlar ve iç/özel/ayrılmış hedefleri reddeder (SSRF koruması). Varsayılan kapalıdır, böylece self-host kullanıcıları kendi altyapılarını tarayabilir. Bkz. [`.env.example`](.env.example).
>
> Demo modunda **müdahaleci modüller** (Nmap, aktif içerik testleri, subdomain takeover ve origin yoklama, açık dosya, bulut bucket, zone transfer ve GraphQL kontrolleri) yalnızca sahibinin DNS TXT kaydı (`_webanalyzer.<domain>`) yayınlayarak kontrolünü kanıtladığı domainlerde çalışır. Pasif modüller (WHOIS, DNS, header'lar, sertifikalar, arşiv sorguları ...) herkese açık kalır; böylece herkese açık bir sunucu üçüncü kişilere port taraması veya saldırı için kullanılamaz.

---

## Ne yapar?

<div align="center">
<img src="docs/assets/demo.gif" alt="WebAnalyzer bir alan adını tarıyor: modülleri seç, sonuçları izle, bulguları oku" width="820" />
</div>

### Analiz modülleri

| Modül | Bulduğu şey | Risk |
|-------|-------------|:----:|
| **Domain Bilgisi** | WHOIS, registrar, kayıt & bitiş tarihleri | 🟢 |
| **DNS Analizi** | A / AAAA / MX / TXT / CNAME kayıtları | 🟢 |
| **SEO Analizi** | Meta etiketleri, Open Graph, indeksleme sinyalleri | 🟢 |
| **Web Teknolojileri** | Sunucu, framework, CMS parmak izi | 🟢 |
| **GEO Analizi** | IP coğrafi konumu & barındırma sağlayıcısı | 🟢 |
| **Güvenlik Analizi** | Header'lar, SSL/TLS, WAF tespiti, skorlama | 🟡 |
| **Subdomain Keşfi** | Subdomain sıralama (Subfinder) | 🟡 |
| **İletişim İstihbaratı** | E-posta, telefon, sosyal profiller | 🟡 |
| **Gelişmiş İçerik Tarama** | Derin crawl, secret'lar, JS taint analizi, SSRF | 🟡 |
| **Web Arşiv Casusu** | Wayback Machine geçmiş secret taraması | 🟡 |
| **SSL SAN İlişkilendirme** | crt.sh & sertifika tabanlı varlık haritalama | 🟡 |
| **Subdomain Takeover** | Dangling CNAME / takeover tespiti | 🔴 |
| **CloudFlare Bypass** | WAF arkasındaki origin IP'yi açığa çıkarma | 🔴 |
| **Nmap Zero-Day Tarama** | Port tarama & servis parmak izi | 🔴 |
| **Phishing Tespiti** | Typosquat / benzer alan adı çözümleyici | 🔴 |
| **API Güvenlik Tarayıcı** | API endpoint keşfi & zafiyet testi | 🟣 |
| **E-posta Güvenliği** | SPF, DKIM, DMARC ve MTA-STS | 🟢 |
| **TLS Sağlığı** | Sertifika süresi ve güveni, anahtar gücü, eski protokoller | 🟢 |
| **DNS Sağlığı** | Tek/sarkan nameserver, CAA, DNSSEC | 🟢 |
| **Cookie & CORS** | Cookie bayrakları, gevşek cross-origin politikası | 🟢 |
| **HTTP Metotları & Yönlendirmeler** | HTTP→HTTPS yönlendirmesi, riskli metotlar, TRACE | 🟢 |
| **Gizlilik & Takipçiler** | Üçüncü taraf takipçiler, çerez onayı ve gizlilik politikası (KVKK/GDPR) | 🟢 |
| **JS Kütüphane Zafiyetleri** | Sayfanın yüklediği JavaScript kütüphanelerindeki bilinen CVE'ler (OSV) | 🟢 |
| **Varlık Envanteri** | Adresler, ASN, sertifika şeffaflığı host adları | 🟡 |
| **Security.txt** | RFC 9116 zafiyet bildirim iletişimi | 🟢 |
| **Açık Dosyalar** | `.git`, `.env`, yedekler, `.npmrc`, loglar, phpinfo, actuator, debug konsolları | 🔴 |
| **Bulut Depolama** | Alan adıyla aynı isimli, herkese açık S3 / GCS bucket'ları | 🔴 |
| **DNS Zone Transfer** | Nameserver'larda açık AXFR | 🔴 |
| **CSP Analizi** | Content-Security-Policy script enjeksiyonunu gerçekten engelliyor mu | 🟢 |
| **Ön Yüz Sıkılaştırma** | SRI'sız üçüncü taraf script'ler, mixed content, HTTP formlar, tabnabbing | 🟢 |
| **Subdomain Sertifikaları** | CT loglarındaki subdomain'lerde süresi dolmuş / dolmak üzere / güvenilmeyen sertifikalar | 🟡 |
| **Source Map İfşası** | Orijinal JavaScript kaynağını veren production `.map` dosyaları | 🟢 |
| **GraphQL İfşası** | GraphQL endpoint'leri, açık introspection, açık GraphiQL / Playground | 🔴 |
| **Robots & Sitemap** | Admin/yedek/staging alanlarını gösteren `robots.txt` kuralları, sitemap boyutu | 🟢 |
| **Favicon Parmak İzi** | İlgili host'ları ve CDN arkasındaki origin'i bulmak için Shodan favicon hash'i | 🟢 |

Ayrıca bulguları mantıksal bir istismar yol haritasına dönüştüren bir **Saldırı Yolu Planlayıcı** vardır. Ayrıntılar için [`docs/Modules.md`](docs/Modules.md).

### Komut satırı ve CI

```bash
pip install webanalyzer-security

webanalyzer scan example.com                      # standart preset
webanalyzer scan example.com --passive -f sarif -o out.sarif --fail-on high
webanalyzer scan -l domains.txt -f jsonl | jq .   # domain başına bir JSON nesnesi
webanalyzer modules                               # modülleri listele

# müşteriniz için rapor (açın, sonra PDF olarak kaydedin)
webanalyzer scan example.com --passive -f html -o report.html --client "Acme Corp" --author "Ekibiniz"

# yalnızca son taramadan bu yana yeni olanlar için uyar
webanalyzer scan example.com -f json -o today.json --baseline last.json --fail-on high
webanalyzer diff last.json today.json -f markdown
webanalyzer watch example.com --passive --interval 86400   # her gün yeniden tara, YENİ bulgularda bildir (Slack/Telegram/webhook)
```

Çıktı `text`, `json`, `jsonl`, **SARIF** (GitHub Code Scanning), `markdown` veya yazdırılabilir `html` rapor olabilir; bir bulgu `--fail-on` eşiğine ulaşırsa çıkış kodu `1` olur, böylece tarama bir pipeline'ı durdurabilir. Bir de [**GitHub Action**](https://github.com/marketplace/actions/webanalyzer-security-scan) var:

```yaml
- uses: frkndncr/WebAnalyzer@v3
  with:
    target: example.com
    upload-sarif: "true"     # bulgular deponun Security sekmesinde görünür
    fail-on: high
```

Tüm seçenekler, çıkış kodları ve diğer CI sistemleri için [docs/CI.md](docs/CI.md).

### Bulk (toplu) işleme

Büyük işler için (yüzlerce–50K+ alan adı), WebAnalyzer worker havuzları, yeniden denemeler ve checkpoint kurtarma içeren MySQL destekli bir kuyruk sunar:

```bash
python domains-check.py --input domains.json --output validated.json   # ön doğrulama
python bulk_scan.py --load validated.json --job-name "Güvenlik Denetimi" # iş oluştur
python bulk_scan.py --job-id 1 --workers 10                             # çalıştır
python bulk_scan.py --stats 1                                           # izle
```

### Öne çıkan yetenekler

- **Origin IP açığa çıkarma** — CloudFlare arkasındaki gerçek IP'yi bulmak için geçmiş DNS kayıtları, subdomain sızıntıları ve SSL SAN doğrulaması.
- **Secret & JS analizi** — 40+ desenli kayıt defteriyle Shannon entropisi tabanlı secret avı, ayrıca `location.search`/`.hash` → `innerHTML`/`eval` DOM-XSS akışları için taint takibi.
- **Uygulanabilir bulgular** — her bulgu ne anlama geldiğini, gerçekte ne kadar ciddi olduğunu (eksik header için "critical" yok), örnekle nasıl düzeltileceğini ve nerede olduğunu söyler. Secret'lar her zaman maskelenir.
- **Sürekli izleme** — `webanalyzer watch` belirli aralıklarla yeniden tarar ve Slack/Telegram/webhook'a yalnızca *yeni* bulguları bildirir.
- **Sezgisel API tespiti** — gerçek JSON/XML endpoint'lerini header'lar, sunucu yığını ve yanıt yapısıyla 404 içindeki HTML gürültüsünden ayırır.
- **Atlatma** — oturum/user-agent rotasyonu, adaptif HTTP 429 geri çekilmesi ve WAF-farkında hız ayarı. Bkz. [`docs/Features.md`](docs/Features.md).

---

## Mimari

```mermaid
graph LR
    subgraph Arayüzler
      CLI[CLI - main.py]
      UI[React Panel]
    end
    API[FastAPI backend - api.py]
    ENG[Modül motoru + bulk işleyici]
    DB[(MySQL)]
    MODS[35 analiz modülü]

    CLI --> ENG
    UI --> API --> ENG --> MODS
    ENG --> DB
    API --> DB
```

- **Backend:** Python 3.8+, FastAPI, modül yürütme çerçevesi ve bağlantı havuzlu opsiyonel MySQL katmanı. Bulk mod, yeniden deneme ve checkpoint kurtarma içeren bir iş kuyruğuyla 1K–50K+ alan adı işler.
- **Frontend:** React 19 + Vite, merkezi API istemcisi, canlı polling ve elle yazılmış SVG görselleştirmeler.
- **Depolama:** MySQL kalıcı doğruluk kaynağıdır; yerel JSON bir yedek önbellektir.

Ayrıntılar: [`docs/Architecture.md`](docs/Architecture.md).

---

## ⚖️ Yasal & etik kullanım

WebAnalyzer **aktif güvenlik testi** yapabilen modüller içerir (zafiyet tarama, origin açığa çıkarma, kimlik doğrulama atlatma kontrolleri).

> **Yalnızca sahibi olduğunuz veya test etmek için açıkça yetkilendirildiğiniz sistemleri tarayın.**

Rate limitlere ve hizmet şartlarına uyun, sorumlu ifşa (responsible disclosure) yapın ve bulunduğunuz yargı bölgesinin yasalarına uyun. Yetkisiz güvenlik testi yasa dışı olabilir. Geliştiriciler kötüye kullanımdan sorumlu değildir. Herkese açık demo yalnızca değerlendirme amaçlıdır — sahibi olmadığınız sistemleri test etmek için kullanmayın.

---

## Katkı

Katkılar memnuniyetle karşılanır — issue'lar, özellik istekleri ve pull request'ler. Bkz. [`CONTRIBUTING.md`](CONTRIBUTING.md) ve [issue şablonları](.github/ISSUE_TEMPLATE). İyi başlangıç noktaları: yeni bir analiz modülü (tek dosya — bkz. [Modül yazmak](docs/WRITING_A_MODULE.md)), panel iyileştirmeleri veya test kapsamı.

```bash
# Backend test paketi
pip install pytest && pytest

# Frontend test + lint
cd dashboard && npm install && npm run test && npm run lint
```

---

## Dokümanlar

- [Mimari](docs/Architecture.md)
- [Özellikler](docs/Features.md)
- [Modüller](docs/Modules.md)
- [Gelişmiş İçerik Tarayıcı derinlemesine](docs/detailed-documentation/advanced_content_scanner)
- [Changelog](CHANGELOG.md) · [English README](README.md)

---

## Lisans & geliştirici

[MIT Lisansı](LICENSE) ile yayınlanmıştır.

**[Furkan Dinçer](https://github.com/frkndncr)** tarafından geliştirildi — [LinkedIn](https://www.linkedin.com/in/furkan-dincer/) · [Instagram](https://www.instagram.com/f3rrkan/) · hi@c4softwarestudio.com

<div align="center">

**WebAnalyzer işinize yarıyorsa bir ⭐ bırakmayı düşünün — gerçekten yardımcı oluyor.**

[![Star History Chart](https://api.star-history.com/svg?repos=frkndncr/WebAnalyzer&type=Date)](https://star-history.com/#frkndncr/WebAnalyzer&Date)

</div>
