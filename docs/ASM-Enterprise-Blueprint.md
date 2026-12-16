# ASM Platform — Enterprise Blueprint

**Dokumen rancangan teknis dan fungsional**  
**Versi:** 1.0  
**Tanggal:** 29 November 2026  
**Nama kerja:** Attack Surface Management (ASM) Platform

---

## 1. Ringkasan Eksekutif

ASM Platform dirancang sebagai aplikasi terpusat untuk menginventarisasi aset digital, menemukan subdomain dan layanan yang terekspos, menjalankan security assessment, mengelola vulnerability, serta menghubungkan temuan internal dengan threat intelligence eksternal.

Karakter utama platform:

1. **Minimal pada navigasi, lengkap pada fungsionalitas.** Tampilan mengikuti dashboard dark-mode yang ringkas. Banyaknya tools tidak diterjemahkan menjadi banyak menu utama.
2. **Asset Group berpusat pada root domain.** Setiap kelompok dapat berisi root domain, seluruh subdomain yang ditemukan, serta relasi ke IP, port, service, URL, dan teknologi.
3. **Eksekusi fleksibel.** Mendukung Full Scan, Vulnerability Scan, Incident Check, Threat Hunt, jadwal otomatis, dan eksekusi satu tool secara mandiri.
4. **Threat Intelligence selalu diperbarui.** Sumber seperti NVD, Exploit-DB, CISA KEV, FIRST EPSS, GitHub Advisory, OSV, MITRE, dan advisories vendor disinkronkan secara berkala. Perubahan intelligence dikorelasikan dengan inventory ASM.
5. **Evidence-first.** Setiap temuan menyimpan sumber data, waktu deteksi, bukti, versi tool atau sumber intelligence, tingkat keyakinan, dan status validasi.
6. **Scope-aware dan aman.** Asset discovery, scanning aktif, dan vulnerability assessment dibatasi oleh scope serta otorisasi yang tercatat.

### 1.1 Tujuan bisnis dan teknis

- Menyediakan satu inventory untuk domain, subdomain, IP, service, port, web application, URL, endpoint, dan teknologi.
- Memahami hubungan ant aset, termasuk hubungan DNS, CNAME, alamat IP, layanan, dan aplikasi.
- Memantau perubahan attack surface dari waktu ke waktu.
- Menemukan indikasi exposure dan vulnerability pada aset yang benar-benar dimiliki atau diizinkan untuk diuji.
- Memprioritaskan risiko dengan mempertimbangkan CVSS, KEV, EPSS, exploit availability, exposure, dan criticality aset.
- Mengurangi pekerjaan manual melalui automated scan, scheduled scan, dan daily intelligence synchronization.
- Menyediakan laporan teknis dan eksekutif yang dapat ditelusuri kembali ke evidence.

### 1.2 Di luar ruang lingkup awal

- Menjalankan exploit atau PoC secara otomatis terhadap aset produksi.
- Menganggap setiap banner, nama produk, atau hasil fingerprint sebagai bukti pasti versi rentan.
- Menganggap domain yang mengarah ke layanan pihak ketiga otomatis termasuk scope organisasi.
- Menggantikan SIEM/EDR untuk deteksi kompromi endpoint secara real-time.

Fitur tersebut dapat dievaluasi pada tahap lanjutan dengan persetujuan, kontrol keselamatan, dan integrasi yang sesuai.

---

## 2. Keputusan Teknologi: Python + React

### Rekomendasi utama

Gunakan **React dengan Next.js dan TypeScript untuk frontend**, serta **Python dengan FastAPI untuk backend dan execution/intelligence workers**.

React dan Python bukan dua pilihan yang saling menggantikan. Keduanya mempunyai tanggung jawab berbeda:

- React/Next.js membangun dashboard, tabel, grafik, form, halaman konfigurasi, dan pengalaman pengguna.
- Python/FastAPI menyediakan API, business logic, integrasi sumber intelligence, parsing output, korelasi aset, dan orkestrasi proses.
- CLI security tools tetap dijalankan sebagai binary terpisah di worker yang terisolasi. Python mengatur prosesnya, bukan menggantikan tools tersebut.

### 2.1 Technology stack yang direkomendasikan

| Lapisan | Teknologi | Tanggung jawab | Alasan pemilihan |
|---|---|---|---|
| Frontend | React + Next.js + TypeScript | Dashboard dan seluruh UI | Cocok untuk aplikasi dashboard interaktif, routing, komponen, dan pengembangan UI yang terstruktur |
| UI styling | Tailwind CSS | Layout dan design system | Memudahkan konsistensi dark theme dan komponen compact |
| Charts | Recharts atau Apache ECharts | KPI, tren, distribusi severity | Grafik dashboard tanpa membuat visualisasi sendiri dari awal |
| Data table | TanStack Table | Tabel asset, findings, jobs | Mendukung sorting, filtering, pagination, dan kolom yang dapat dikonfigurasi |
| Backend API | Python + FastAPI | REST API, validasi, business logic | Ekosistem Python kuat untuk security tools, parsing, data engineering, dan integrasi API |
| ORM dan migration | SQLAlchemy + Alembic | Akses database dan perubahan schema | Memudahkan pengelolaan model dan migration |
| Database | PostgreSQL | Data utama ASM dan intelligence | Mendukung relasi, transaksi, JSONB, index, dan data historis |
| Job queue | Celery + RabbitMQ | Job scanning dan ingestion asynchronous | Memisahkan request UI dari proses yang lama dan mendukung worker terpisah |
| Cache dan ephemeral state | Redis | Cache, rate limit, lock, progress sementara | Mengurangi beban database dan membantu koordinasi worker |
| Realtime | Server-Sent Events (SSE) atau WebSocket | Progress job dan live console | SSE cukup untuk streaming log satu arah; WebSocket digunakan bila dibutuhkan komunikasi dua arah |
| Artifact storage | MinIO atau S3-compatible storage | Raw output, report, screenshot, file evidence | Memisahkan file besar dari database relasional |
| Scanner runtime | Docker containers | Isolasi tool dan proses scanning | Membatasi resource, filesystem, privilege, serta egress tiap worker |
| Reverse proxy | Nginx atau Caddy | TLS termination dan routing | Lapisan depan untuk frontend dan API |
| Observability | OpenTelemetry + Prometheus + Grafana | Metrics, tracing, dan health monitoring | Memudahkan diagnosis performa dan kegagalan job |
| Deployment awal | Docker Compose | Deployment satu host atau beberapa container | Praktis untuk MVP dan instalasi on-premise |
| Deployment skala lanjut | Kubernetes (opsional) | Horizontal scaling dan orchestration | Diterapkan ketika jumlah worker, tenant, atau beban sudah membutuhkan orchestration cluster |

### 2.2 Mengapa bukan Python saja?

Python dapat membuat halaman web, tetapi untuk dashboard dengan banyak tabel interaktif, state UI, filter kompleks, grafik, dan live console, React/Next.js memberi pemisahan frontend yang lebih baik.

### 2.3 Mengapa bukan React saja?

React berjalan di sisi frontend dan tidak ideal sebagai mesin utama untuk menjalankan Subfinder, Amass, Nmap, Nuclei, parser hasil, atau sinkronisasi database threat intelligence. Backend Python lebih sesuai untuk pekerjaan tersebut.

### 2.4 Mengapa tidak langsung microservices?

Mulai dengan **modular monolith** pada API dan beberapa jenis worker terpisah. Modul tetap dipisahkan berdasarkan domain bisnis, tetapi tidak perlu membuat puluhan service sejak awal. Pisahkan service hanya jika beban, kebutuhan scaling, atau batas keamanan memang menuntutnya.

### 2.5 Kapan perlu Go?

Go bukan kebutuhan awal. Pertimbangkan Go untuk komponen khusus yang nantinya membutuhkan concurrency tinggi, throughput besar, atau agent ringan. API, intelligence collector, parsing, dan orkestrasi tetap dapat menggunakan Python.

---

## 3. Prinsip Produk dan Navigasi

### 3.1 Prinsip UI

- Dark mode sebagai tema utama.
- Sidebar sempit dan tetap (fixed sidebar).
- Warna merah sebagai aksen utama, bukan warna dominan untuk semua elemen.
- Kartu KPI ringkas dan hanya menampilkan metrik yang berguna.
- Tabel menjadi komponen utama untuk inventory dan findings.
- Status memakai warna konsisten: Critical merah tua, High oranye, Medium kuning, Low biru, Informational abu-abu, Resolved hijau.
- Setiap halaman menyediakan pencarian, filter, sort, pagination, dan export sesuai kebutuhan.
- Tampilkan waktu pembaruan data dan data freshness secara jelas.

### 3.2 Struktur sidebar yang direkomendasikan

```text
ASM PLATFORM
│
├── + Add
│   ├── Full Scan
│   ├── Vulnerability Scan
│   ├── Incident Check
│   └── Threat Hunt
│
├── Dashboard
├── Asset Groups
├── All Findings
├── Vulnerabilities
├── Incidents
├── Resolved
├── Threat Hunt
├── AI Assistant
├── Report History
│
└── SETTINGS
    ├── Team & Access
    ├── Tool Configuration
    ├── Scan Schedules
    ├── Intelligence Sources
    ├── Notifications
    ├── Activity & Audit
    └── System Settings
```

Menu `+ Add` adalah pusat tindakan cepat. Menu `Threat Hunt` tetap tersedia sebagai halaman monitoring intelligence, sedangkan `Threat Hunt` di `+ Add` menjalankan korelasi/manual re-check saat dibutuhkan.

### 3.3 Istilah yang harus konsisten

| Istilah | Definisi |
|---|---|
| Organization | Organisasi atau tenant pemilik platform |
| Scope | Batas aset yang disetujui untuk discovery atau pengujian |
| Asset Group | Pengelompokan operasional aset, umumnya berdasarkan root domain, aplikasi, atau business unit |
| Asset | Objek yang ditemukan, misalnya domain, subdomain, IP, URL, atau service |
| Finding | Hasil observasi atau deteksi yang membutuhkan review |
| Vulnerability | Kelemahan keamanan yang memiliki identitas atau bukti tertentu |
| Incident | Kasus investigasi atas indikasi aktivitas keamanan yang berpotensi berdampak |
| Intelligence Record | Data eksternal seperti CVE, advisory, exploit metadata, KEV, atau EPSS |
| Match | Hubungan antara intelligence record dan asset yang mungkin terdampak |

**Penting:** Asset Group bukan pengganti Scope. Asset dapat dikelompokkan untuk kebutuhan operasional, tetapi hanya aset yang tercakup pada scope yang disetujui yang boleh menjadi target active scan.

---

## 4. Arsitektur Tingkat Tinggi

```mermaid
flowchart TB
    USER["SOC Analyst / Security Engineer"] --> WEB["Next.js Web UI"]
    WEB --> API["FastAPI Backend"]
    API --> AUTH["Authentication / RBAC / Scope Policy"]

    AUTH --> DB[("PostgreSQL")]
    AUTH --> CACHE[("Redis")]
    AUTH --> Q["RabbitMQ Job Queue"]

    Q --> SCANWORKER["Scan Workers"]
    Q --> INTELWORKER["Intelligence Workers"]
    Q --> CORRWORKER["Correlation Workers"]

    SCANWORKER --> CLI["CLI Tools in Isolated Containers"]
    CLI --> PARSER["Output Parser / Normalizer"]
    PARSER --> DB
    PARSER --> OBJ["MinIO / S3 Artifacts"]

    INTELWORKER --> SOURCES["NVD / KEV / EPSS / Exploit-DB / GHSA / OSV / MITRE / Vendors"]
    SOURCES --> NORMAL["Intel Normalization and Deduplication"]
    NORMAL --> DB
    NORMAL --> OBJ

    DB --> CORRWORKER
    CORRWORKER --> FINDINGS["Asset-Intelligence Matches"]
    FINDINGS --> DB
    DB --> WEB

    SCANWORKER --> STREAM["SSE / WebSocket Event Stream"]
    STREAM --> WEB
    DB --> REPORT["Reporting Engine"]
    FINDINGS --> NOTIFY["Notification Engine"]
```

### 4.1 Komponen backend

1. **API layer:** menerima request dari frontend, memvalidasi user, role, scope, dan payload.
2. **Domain services:** asset management, scan management, vulnerability management, threat intelligence, incident, reporting, dan notification.
3. **Orchestrator:** memecah scan profile menjadi job dan step yang dapat dijalankan worker.
4. **Workers:** menjalankan CLI, mengambil data dari sumber eksternal, parsing, enrichment, dan korelasi.
5. **Persistence:** menyimpan data operasional dan metadata di PostgreSQL serta file besar di object storage.
6. **Event stream:** mengirim status dan output proses kepada pengguna.

### 4.2 Pemisahan worker

Pisahkan queue berdasarkan fungsi agar scan yang lama tidak menghambat intelligence update:

- `scan-passive`: passive reconnaissance dan pengumpulan data non-intrusif.
- `scan-active`: HTTP probing, port scanning, dan assessment yang disetujui.
- `vulnerability`: vulnerability scanning non-destruktif.
- `intel-ingest`: pengambilan data external intelligence.
- `correlation`: pencocokan intelligence dengan asset.
- `reporting`: pembuatan report dan export.
- `notification`: pengiriman alert.

---

# 5. Detail Modul Aplikasi

## 5.1 Dashboard

### Tujuan

Menampilkan kondisi attack surface dan status keamanan organisasi dalam satu layar, tanpa menenggelamkan pengguna dengan detail teknis yang belum diperlukan.

### Komponen

**Baris status**
- Overall posture atau ringkasan status.
- Waktu update terakhir.
- Status sinkronisasi intelligence.
- Status scan terakhir.
- Tombol Refresh.

**Kartu KPI**
- Total Assets.
- Asset Groups.
- Open Vulnerabilities.
- Open Incidents.
- Scans This Week.
- New Assets This Week (opsional).
- Intelligence Matches (opsional).

**Panel grafik**
- Vulnerabilities by Severity.
- Vulnerabilities by Category.
- Asset Growth / Attack Surface Changes.
- Findings by Status.
- Intelligence Match Trend.

**Panel tabel**
- Recent Vulnerabilities.
- Recent Findings.
- Recent Threat Intelligence Matches.
- Recent Scan Jobs.

### Interaksi

- Klik KPI membuka modul terkait dengan filter yang sudah diterapkan.
- Klik severity pada grafik memfilter daftar vulnerabilities.
- Klik asset membuka halaman detail asset.
- Klik scan job membuka live console atau execution history.
- Dashboard tidak menghitung ulang seluruh data berat setiap kali dibuka; gunakan agregasi/materialized view atau cache yang diperbarui setelah ingestion.

### Data utama

`assets`, `asset_groups`, `findings`, `vulnerability_matches`, `incidents`, `scan_jobs`, `intel_sync_jobs`, dan tabel agregasi dashboard.

---

## 5.2 Asset Groups — Fokus pada Root Domain dan Subdomain

### Tujuan

Asset Groups menjadi tempat utama untuk mengelola domain organisasi dan melihat subdomain beserta aset turunannya.

### Model pengelompokan yang direkomendasikan

Buat group berdasarkan root domain atau aplikasi/business unit. Contoh:

```text
Asset Group: forisa.co.id
│
├── Root Domain
│   └── forisa.co.id
│
├── Discovered Subdomains
│   ├── www.forisa.co.id
│   ├── mail.forisa.co.id
│   ├── vpn.forisa.co.id
│   ├── careers.forisa.co.id
│   ├── api.forisa.co.id
│   └── dev.forisa.co.id
│
├── Resolved IPs
│   ├── 192.0.2.10
│   └── 192.0.2.20
│
├── Services
│   ├── 80/tcp - HTTP
│   ├── 443/tcp - HTTPS
│   └── 22/tcp - SSH
│
├── Technologies
│   ├── Nginx
│   ├── Apache
│   └── Example Framework
│
└── Findings
    ├── Vulnerabilities
    ├── Misconfigurations
    └── Exposures
```

Alamat IP di atas hanya contoh dokumentasi.

### Pembentukan group pada implementasi ADR

Asset Group tidak dibuat secara manual dari halaman Asset Groups. Group dibentuk oleh worker ketika menerima Full Scan pertama yang memiliki root domain dan konfirmasi otorisasi yang valid. Nama group diturunkan dari root domain, misalnya `example.com`. Pemindaian berikutnya terhadap root domain yang sama menggunakan kembali group yang telah ada.

1. Pengguna memasukkan root domain melalui form **Add → Full Scan**.
2. Pengguna mengonfirmasi otorisasi dan dapat memasukkan referensi approval/change request.
3. API memvalidasi format root domain dan konfirmasi otorisasi sebelum membuat job.
4. Worker membuat atau menggunakan kembali Asset Group dan scope authorized saat job mulai dijalankan.
5. Hasil subdomain, IP, service, URL, teknologi, dan finding dikaitkan ke group melalui proses discovery dan correlation.
6. Riwayat semua scan disimpan dan dapat dilihat melalui tab **Scan History**.

### Aturan pengelompokan subdomain

- Normalisasikan hostname menjadi lowercase dan hilangkan trailing dot.
- Gunakan batas label DNS: hostname harus sama dengan root domain atau berakhiran `.` + root domain.
- Contoh: `api.example.com` termasuk ke `example.com`; `notexample.com` tidak termasuk.
- Dukung nested subdomain, misalnya `auth.dev.example.com`.
- Wildcard (`*.example.com`) disimpan sebagai pola/observasi, bukan dianggap sebagai hostname yang benar-benar terkonfirmasi.
- Simpan sumber discovery, waktu pertama terlihat (`first_seen`), waktu terakhir terlihat (`last_seen`), status DNS, dan bukti resolusi.
- Deduplikasi hostname tanpa menghapus riwayat sumber penemuannya.
- Bila satu subdomain relevan dengan lebih dari satu group, gunakan tabel membership many-to-many, bukan menggandakan asset.

### Scope dan kepemilikan

- Setiap group dapat dikaitkan dengan satu atau lebih scope entries.
- Scope menyimpan status otorisasi, pemilik, tanggal berlaku, tanggal kedaluwarsa, tipe aktivitas yang diizinkan, dan exclusion.
- CNAME yang mengarah ke provider pihak ketiga dicatat sebagai relasi. Target CNAME tersebut tidak otomatis menjadi target scanning.
- IP hasil DNS dapat berubah; simpan DNS observation historis dan jangan menganggap satu IP permanen mewakili satu domain.

### Halaman daftar Asset Groups

Kolom yang disarankan:

| Kolom | Keterangan |
|---|---|
| Group Name | Nama group |
| Root Domains | Jumlah root domain |
| Subdomains | Jumlah subdomain unik |
| Live Hosts | Jumlah host yang merespons HTTP/HTTPS |
| IP Addresses | Jumlah IP terkait |
| Open Ports | Jumlah port unik yang ditemukan |
| Findings | Jumlah finding aktif |
| Criticality | Tingkat kepentingan bisnis |
| Last Discovery | Waktu discovery terakhir |
| Scope Status | Authorized / Pending / Expired / Restricted |

### Detail halaman Asset Group

Gunakan tab di dalam halaman detail:

- **Overview:** ringkasan group, criticality, scope, perubahan terbaru.
- **Subdomains:** daftar hostname, status DNS, HTTP status, IP, teknologi, first/last seen.
- **IPs & Services:** alamat IP, port, service, banner, dan sumber observasi.
- **Web Assets:** website, URL, endpoint, page title, TLS, WAF, screenshot.
- **Technologies:** vendor/product/version, bukti fingerprint, confidence.
- **Findings:** seluruh finding yang terkait dengan group.
- **History:** aset baru, hilang, berubah, dan perubahan DNS/service.
- **Scope & Exclusions:** aturan otorisasi dan daftar yang dikecualikan.

### Aksi pengguna

- Run Full Scan untuk membuat atau memperbarui inventory secara otomatis.
- Run Vulnerability Scan pada group yang sudah terdaftar dan authorized.
- Review Scan History dan asset observations.
- Review scope authorization dan exclusions.
- Export Inventory (ketika modul reporting/export diaktifkan).

Tidak tersedia aksi manual **Create Asset Group** atau **Add Subdomain**. Inventory anggota group berasal dari hasil discovery/scanning. Otorisasi root domain dimasukkan pada saat meluncurkan Full Scan pertama.

### Status subdomain

- `Discovered`: ditemukan oleh sumber discovery.
- `DNS Resolved`: memiliki record DNS yang berhasil di-resolve.
- `HTTP Live`: merespons HTTP/HTTPS.
- `Inactive`: tidak terdeteksi aktif berdasarkan kebijakan recheck.
- `Needs Review`: indikasi ownership atau scope belum jelas.
- `Excluded`: sengaja dikecualikan dari aktivitas tertentu.

Jangan menghapus asset yang tidak lagi terlihat. Tandai sebagai inactive dan pertahankan histori agar perubahan attack surface dapat dianalisis.

---

## 5.3 Asset Inventory dan Asset Detail

Walaupun navigasi utama cukup menampilkan `Asset Groups`, setiap group harus menyediakan inventory yang detail. Sistem tetap membutuhkan model asset terpusat agar satu IP atau service dapat direlasikan ke beberapa hostname.

### Tipe asset

- Root Domain.
- Subdomain / Hostname.
- IP Address.
- Network / CIDR (bila diizinkan).
- Web Application.
- URL / Endpoint.
- Service.
- Certificate.
- Cloud Resource (opsional, melalui integrasi resmi).

### Informasi detail asset

- Asset ID dan tipe.
- Value/hostname/IP.
- Group membership.
- Owner / business unit.
- Criticality.
- Scope status.
- First seen / last seen.
- Discovery sources.
- DNS records dan CNAME chain.
- Resolved IP history.
- Open ports dan service fingerprint.
- HTTP response dan teknologi.
- TLS certificate dan expiry.
- Related URLs/endpoints.
- Findings dan intelligence matches.
- Scan history.

### Change detection

Bandingkan hasil observasi terbaru dengan hasil sebelumnya. Catat perubahan seperti:

- Subdomain baru ditemukan.
- Subdomain tidak lagi resolve.
- IP berubah.
- Port baru terbuka atau port lama tidak terlihat.
- Service/banner berubah.
- Sertifikat baru, berubah, atau mendekati expiry.
- Teknologi baru terdeteksi.
- URL atau endpoint baru ditemukan.
- Finding baru atau finding yang tidak lagi terdeteksi.

Perubahan harus memiliki timestamp, sumber, dan nilai before/after jika tersedia.

---

## 5.4 Scan Management

### Tujuan

Menyediakan satu pusat eksekusi untuk workflow otomatis, jadwal, dan tool individual. Seluruh hasil scan masuk ke parser dan inventory dengan format yang konsisten.

### A. Full Scan

Full Scan menjalankan workflow end-to-end pada satu root domain yang telah dikonfirmasi authorized atau pada root domain authorized yang sudah terdaftar di Asset Group. Untuk root domain baru, Asset Group dibuat otomatis oleh worker saat job mulai diproses.

```mermaid
flowchart TD
    A[Enter Root Domain or Select Existing Group] --> B[Confirm Authorization and Validate Scope]
    B --> C[Passive Subdomain Discovery]
    C --> D[DNS Resolution and Validation]
    D --> E[HTTP/HTTPS Probing]
    E --> F[Port and Service Discovery]
    F --> G[Technology and TLS Detection]
    G --> H[URL and Endpoint Discovery]
    H --> I[Non-destructive Vulnerability Assessment]
    I --> J[Parse and Normalize]
    J --> K[Asset Deduplication and Correlation]
    K --> L[Risk Prioritization]
    L --> M[Update Findings and Reports]
```

Full Scan harus dapat dikonfigurasi menggunakan scan profile, sehingga tidak semua tahap harus selalu dijalankan.

### B. Vulnerability Scan

- Memilih asset group, subdomain, hostname, atau service yang authorized.
- Memilih profile dan kategori pemeriksaan.
- Menentukan severity minimum, rate limit, concurrency, timeout, dan maintenance window.
- Menggunakan konfigurasi non-destruktif sebagai default.
- Mengumpulkan evidence, template ID, referensi CVE, timestamp, dan versi tool.
- Hasil tidak langsung dianggap confirmed; status awal dapat berupa `Needs Validation`.

### C. Incident Check

Incident Check bukan vulnerability scanner. Fitur ini mengumpulkan indikator atau event dari telemetry yang tersedia, misalnya Wazuh, SIEM, EDR, IDS/IPS, firewall, atau log aplikasi.

Tanpa integrasi telemetry, modul hanya dapat melakukan review atas data yang tersedia dan tidak boleh mengklaim mendeteksi kompromi secara real-time.

### D. Threat Hunt

Threat Hunt mengorelasikan intelligence terbaru dengan inventory aset dan, jika diintegrasikan, telemetry keamanan. Job dapat dijalankan manual untuk re-check, tetapi pipeline hariannya berjalan otomatis.

### E. Scheduled Scan

- Jadwal sekali jalan, harian, mingguan, bulanan, atau cron.
- Timezone default `Asia/Jakarta`.
- Pilihan asset group dan scan profile.
- Scan window dan blackout period.
- Maximum concurrency.
- Retry policy.
- Pause/Resume/Disable.
- Notification on start, completion, failure, dan finding baru.
- Execution history dan missed-run handling.

### F. Individual Tool Execution

Setiap tool memiliki halaman tersendiri, tetapi pola UI seragam:

1. Tool overview dan versi binary.
2. Input target atau file target.
3. Opsi dasar.
4. Opsi lanjutan yang divalidasi.
5. Scope preview.
6. Estimated execution settings.
7. Execute / Cancel.
8. Live console.
9. Parsed result dan raw artifact.

Parameter CLI harus mengikuti versi binary yang benar-benar terpasang. Jangan mengasumsikan semua opsi dari dokumentasi versi terbaru tersedia pada binary lokal.

### Tool registry

| Kategori | Tools yang direncanakan | Kegunaan |
|---|---|---|
| Subdomain discovery | Subfinder, Amass, Assetfinder, Findomain | Menemukan subdomain |
| DNS | dnsx, puredns | DNS resolution, record validation, wildcard handling |
| HTTP probing | httpx | HTTP/HTTPS probing dan metadata |
| Port & service discovery | Nmap | TCP port discovery, service/version detection, XML output |
| TLS | tlsx, testssl.sh | Informasi sertifikat dan konfigurasi TLS |
| Web technology | WhatWeb, Wappalyzer CLI (opsional), Wafw00f | Fingerprinting teknologi dan WAF |
| Crawling | Katana, Hakrawler, Gospider | Web crawling dan endpoint discovery |
| Historical URLs | waybackurls, gau | Mengumpulkan URL dari sumber arsip |
| Screenshot | Gowitness | Screenshot halaman web |
| Vulnerability checks | Nuclei, Nmap NSE terpilih, Nikto (opsional) | Pemeriksaan terkontrol sesuai profile |

Tool ditambahkan melalui registry, bukan hard-coded ke seluruh UI. Setiap adapter mendefinisikan binary, versi minimum, input type, parameter schema, output parser, timeout, resource limit, dan kategori risiko.

### Status job

`Queued` → `Preparing` → `Running` → `Parsing` → `Completed` atau `Failed` / `Cancelled` / `Timed Out`.

Untuk job yang memiliki beberapa tahap, tampilkan status per-step dan progress keseluruhan. Progress harus berdasarkan step atau jumlah pekerjaan yang benar-benar diketahui, bukan angka persentase palsu.

---

## 5.5 Real-Time Execution Console

### Tujuan

Menampilkan stdout/stderr dan status proses CLI secara langsung di browser.

### Tampilan

- Job ID.
- Target / asset group.
- Tool dan versi.
- Command preview yang telah disanitasi.
- Start time dan elapsed time.
- Status dan progress step.
- Live stdout/stderr.
- Exit code.
- Tombol Cancel.
- Parsed results.
- Download raw output.

### Alur teknis

1. Frontend meminta API membuat scan job.
2. Backend memvalidasi user, scope, parameter, dan rate limit.
3. Backend membuat record job dan memasukkannya ke RabbitMQ.
4. Worker mengambil job dan menjalankan tool menggunakan argument array.
5. Worker mengirim event log/progress ke event channel.
6. API meneruskan event melalui SSE atau WebSocket.
7. Parser menormalisasi output dan menyimpan hasil.
8. Job ditutup dengan exit code dan artifact reference.

### Pengamanan eksekusi

- Hindari `shell=True` dan command concatenation.
- Jalankan binary yang terdaftar/di-allowlist.
- Validasi setiap parameter berdasarkan schema tool.
- Batasi concurrency, CPU, memory, runtime, dan ukuran output.
- Gunakan container non-root, filesystem terbatas, serta network policy.
- Terapkan egress policy dan target allowlist.
- Simpan command, user, scope, waktu, dan hasil pada audit trail.
- Jangan menyimpan secret atau token dalam log command.

---

## 5.6 All Findings

### Tujuan

Menjadi daftar terpusat seluruh observasi keamanan dari discovery, scanner, intelligence correlation, dan integrasi eksternal.

### Jenis finding

- New Asset.
- Exposed Service.
- Misconfiguration.
- TLS/SSL Issue.
- Vulnerability Detection.
- Sensitive Exposure.
- Intelligence Match.
- Suspicious Indicator (bila telemetry tersedia).

### Kolom tabel

- Finding ID.
- Severity.
- Title.
- Asset / Host.
- Category.
- Source.
- First Seen.
- Last Seen.
- Confidence.
- Status.
- Assigned To.

### Fitur

- Search dan filter multi-kriteria.
- Filter per group, root domain, subdomain, severity, source, status, dan date range.
- Deduplication berdasarkan fingerprint finding.
- Assign owner.
- Add note dan evidence.
- Mark as false positive dengan alasan.
- Link ke vulnerability, incident, dan scan job terkait.
- Bulk update terbatas sesuai permission.
- Export CSV/JSON.

### Status

`New`, `Needs Validation`, `Confirmed`, `In Progress`, `Accepted Risk`, `False Positive`, `Resolved`, `Reopened`.

---

## 5.7 Vulnerabilities

### Tujuan

Menampilkan CVE yang benar-benar terdeteksi dari hasil vulnerability scanning terhadap aset yang telah diinventarisasi. Database CVE global dan kandidat exposure hasil korelasi product/version ditampilkan pada menu Threat Hunt, bukan dicampur ke daftar Vulnerabilities.

### Informasi vulnerability

- CVE ID yang diekstrak dari output scanner.
- Nama dan deskripsi.
- CVSS vector dan score.
- Aset yang menjadi target deteksi.
- Evidence, scanner, template ID, dan scan job.
- First seen / last seen.
- Validation status.
- Remediation owner dan due date.

### Pemisahan penting

- **Threat Hunt:** katalog CVE global dari NVD dan enrichment sources (CISA KEV, EPSS, Exploit-DB, GitHub Advisory, dan sumber lain).
- **Asset Correlation:** kandidat exposure berbasis product/version evidence yang cocok dengan affected CPE/range. Ini bukan bukti vulnerability terdeteksi.
- **Vulnerabilities:** hanya CVE yang benar-benar muncul dalam output scanner terhadap aset yang discan. Non-CVE findings tetap berada di All Findings.

Dalam implementasi saat ini, Nuclei menyediakan CVE ID melalui metadata classification/template. Evidence menyimpan CVE ID, template ID, scan job ID, severity, CVSS jika tersedia, dan raw output.

### Fitur

- Filter berdasarkan CVE, severity, asset, scanner, status, dan waktu deteksi.
- Vulnerability detail dengan timeline first-seen / last-seen.
- Evidence panel berisi scanner, template ID, scan job, matched URL/host, dan raw artifact reference.
- CVSS, KEV, EPSS, dan exploit metadata ditampilkan sebagai enrichment apabila record CVE terkait tersedia di Threat Hunt.
- Validation status, remediation tracking, dan re-test setelah perbaikan.
- False-positive handling melalui workflow Findings.

---

## 5.8 Threat Hunt & Threat Intelligence

### Tujuan

Mengelola external vulnerability/threat intelligence dan menghubungkannya dengan aset internal. Modul ini memiliki dua fungsi yang berbeda tetapi saling melengkapi:

1. **Intelligence monitoring:** mengumpulkan dan memperbarui data eksternal.
2. **Asset correlation/hunting:** mencari apakah data baru relevan dengan aset organisasi.

Threat Hunt berbasis vulnerability intelligence tidak dengan sendirinya membuktikan bahwa organisasi telah dikompromikan. Deteksi insiden aktual memerlukan telemetry dari Wazuh/SIEM/EDR/IDS/IPS atau sumber log lainnya.

### Sumber intelligence

| Sumber | Data | Metode integrasi yang disarankan | Peran |
|---|---|---|---|
| NVD | CVE, CVSS, CPE, affected configurations, references | NVD API 2.0 dengan query berdasarkan waktu perubahan; kelola pagination dan API key/rate limits bila digunakan | Sumber inti CVE dan product matching |
| Exploit-DB | Public exploit dan PoC metadata | Sinkronisasi repository resmi dan metadata SearchSploit; simpan referensi, path, tanggal, platform, dan relasi CVE bila tersedia | Menandai ketersediaan public exploit |
| CISA KEV | CVE yang diketahui dieksploitasi di dunia nyata | Dataset resmi JSON/CSV dan pemeriksaan perubahan | Prioritas eksploitasi yang telah diketahui |
| FIRST EPSS | Probabilitas eksploitasi dan percentile per CVE | Bulk daily CSV untuk sinkronisasi lokal; API untuk lookup kecil/historis | Prioritas berbasis kemungkinan eksploitasi |
| GitHub Advisory Database | GHSA, CVE, package/ecosystem, affected ranges | REST API global security advisories | Kerentanan package dan dependency |
| OSV.dev | Advisory package, ecosystem, version range, commit | OSV API/query dan mekanisme data resmi | Dependency/package vulnerability matching |
| MITRE ATT&CK | Tactics, techniques, software, groups, mitigations | STIX 2.1 atau TAXII | Konteks teknik serangan dan threat behavior |
| MITRE CWE | Weakness taxonomy | Dataset/download resmi | Klasifikasi weakness |
| MITRE CAPEC | Attack pattern | Dataset/download resmi | Konteks attack pattern |
| CISA advisories | Alert, advisory, mitigation | Feed/API/dataset resmi bila tersedia | Konteks ancaman dan rekomendasi mitigasi |
| CERT/CC | Vulnerability notes dan coordination advisories | Feed atau halaman/data resmi sesuai ketentuan sumber | Advisory tambahan |
| Vendor advisories | Product-specific CVE, affected/fixed versions, mitigation | RSS/API/security advisory portal resmi masing-masing vendor | Validasi product dan versi |
| Metasploit metadata (opsional) | Module references, CVE tags, affected products | Metadata repository resmi; jangan mengeksekusi module dalam intelligence ingestion | Indikator tersedianya module terkait |
| Packet Storm (opsional) | Security research dan exploit references | Integrasi hanya jika akses dan ketentuan penggunaan mengizinkan | Sumber tambahan untuk research |

**Catatan sumber:** tidak semua sumber merupakan vulnerability database dengan API seragam. Collector harus memakai adapter spesifik, menghormati rate limit, terms of use, attribution, dan format data masing-masing.

### Halaman Threat Hunt — Overview

Kartu KPI:
- Intel Records.
- New CVEs Today.
- KEV Matches.
- Public Exploit Matches.
- High EPSS Matches.
- Matched Assets.

Panel:
- Recent Intelligence.
- Exploitation Intelligence.
- Matched Assets.
- Top Risk Matches.
- Intelligence Source Health.
- Last Successful Sync.

### Tab Threat Hunt

1. **Overview:** KPI, tren, dan alert prioritas.
2. **New Intelligence:** CVE, GHSA, OSV, advisory, dan exploit metadata yang baru/berubah.
3. **Matched Assets:** hasil korelasi dengan aset internal.
4. **Exploit Intelligence:** referensi public exploit, PoC, dan module metadata.
5. **KEV & EPSS:** status KEV, EPSS score, percentile, dan perubahan historis.
6. **ATT&CK Context:** teknik terkait dan mitigasi yang relevan.
7. **Sources & Sync:** status collector, jadwal, error, records added/updated, dan data freshness.

### Daily Intelligence Update

Scheduler menggunakan timezone `Asia/Jakarta`. Contoh jadwal operasional yang dapat dikonfigurasi:

| Waktu WIB | Proses |
|---|---|
| 21:30 | Ambil EPSS daily file setelah publikasi hariannya, lalu validasi checksum dan format |
| 21:40 | Sinkronisasi NVD CVE yang baru atau berubah |
| 21:50 | Periksa CISA KEV dan dataset CISA advisories |
| 22:00 | Sinkronisasi Exploit-DB repository/metadata |
| 22:10 | Sinkronisasi GitHub Advisory dan OSV |
| 22:20 | Periksa vendor advisories dan CERT feeds |
| 22:35 | Periksa versi/perubahan MITRE ATT&CK, CWE, dan CAPEC |
| 22:50 | Normalize, deduplicate, dan update database |
| 23:10 | Korelasikan intelligence yang berubah dengan asset inventory |
| 23:30 | Buat/update findings, risk priority, dan notification |

Waktu di atas adalah contoh jadwal lokal, bukan janji bahwa seluruh provider menerbitkan data baru pada jam tersebut. Setiap hari sistem memeriksa perubahan; data hanya di-upsert jika berubah. Untuk sumber yang memperbarui data pada waktu berbeda, gunakan polling tambahan sesuai rate limit.

### Mekanisme sinkronisasi

1. Scheduler membuat satu sync job per source.
2. Collector mengambil data berdasarkan checkpoint/modified timestamp atau dataset harian.
3. Collector menyimpan raw payload atau arsip file untuk audit dan reprocessing.
4. Parser memetakan data ke schema internal kanonik.
5. Deduplication dilakukan menggunakan source ID, CVE/GHSA/OSV ID, advisory URL, dan fingerprint.
6. Upsert record tanpa menghapus histori perubahan.
7. Simpan source timestamp, fetched timestamp, published date, modified date, dan checksum.
8. Jalankan correlation untuk record baru/berubah dan nightly reconciliation untuk seluruh inventory.
9. Buat atau perbarui finding hanya bila match melewati rule dan confidence threshold.
10. Tampilkan hasil sync dan data freshness pada dashboard.

### Field status source

- `Healthy`.
- `Delayed`.
- `Failed`.
- `Rate Limited`.
- `Disabled`.
- `Partial`.

Setiap sumber memiliki `last_attempt_at`, `last_success_at`, `last_published_at`, `records_added`, `records_updated`, `records_skipped`, `duration`, `error`, dan `checkpoint`.

### Korelasi intelligence dengan asset

Prioritaskan pencocokan melalui:

1. **CPE:** untuk produk dan versi software/hardware yang dimodelkan di NVD.
2. **PURL/package identity:** untuk package dan dependency pada ecosystem yang didukung OSV/GHSA.
3. **Vendor + product + version:** dari hasil inventory atau vendor advisory.
4. **Service fingerprint:** sebagai kandidat awal, bukan bukti final.
5. **CVE/GHSA/OSV alias:** menyatukan identitas advisory yang merujuk pada vulnerability yang sama.

Match confidence:

- `Confirmed`: product dan versi cocok dengan affected range berdasarkan evidence yang kuat.
- `Probable`: product teridentifikasi, tetapi versi/range atau konteks belum lengkap.
- `Potential`: hanya fingerprint/banner/keyword yang mengarah ke produk terkait.
- `Not Matched`: bukti tidak mendukung hubungan.
- `Needs Review`: informasi konflik atau belum cukup.

Jangan menyimpulkan versi pasti dari banner yang dapat disamarkan. Simpan bukti dan confidence untuk setiap match.

### Risk prioritization

Jangan hanya mengurutkan berdasarkan CVSS. Gunakan faktor yang dapat dijelaskan:

- CVSS score/severity: dampak teknis menurut scoring system.
- CISA KEV: diketahui telah dieksploitasi di dunia nyata.
- EPSS: estimasi probabilitas eksploitasi dalam 30 hari, bukan ukuran dampak.
- Public exploit availability: ada tidaknya referensi exploit/PoC yang relevan.
- Internet exposure: apakah aset dapat diakses dari internet.
- Asset criticality: tingkat kepentingan bisnis.
- Match confidence: tingkat keyakinan pencocokan produk/versi.
- Compensating controls dan exposure context, bila tersedia.

Prioritas akhir harus transparan dan configurable. Simpan faktor yang meningkatkan/menurunkan prioritas agar analyst memahami alasan sebuah finding berada di urutan teratas.

### Contoh Threat Hunt finding

```text
Title: Potentially affected web gateway detected
Identifier: CVE-YYYY-NNNNN
Asset: vpn.example.org
Asset Group: example.org
Product: Example Gateway
Observed Version: 4.x (version evidence required)
CVSS: 9.8
CISA KEV: Yes / No
EPSS: 0.92 (example only)
Public Exploit: Reference available / Not found
Match Confidence: Probable
Priority: Critical / High / Medium / Low
Status: Needs Validation
Evidence: HTTP fingerprint, product metadata, scanner output
Recommended Action: Verify exact version, check vendor advisory, apply mitigation
```

### Batasan penggunaan exploit intelligence

Threat Hunt hanya menyimpan dan menghubungkan metadata exploit, referensi, dan bukti ketersediaan. Jangan mengunduh lalu menjalankan PoC secara otomatis terhadap aset produksi. Validasi aktif harus memakai prosedur yang disetujui, safe checks, dan scope yang eksplisit.

---

## 5.9 Incidents

### Tujuan

Mengelola kasus investigasi yang berasal dari alert SIEM/EDR, telemetry, analisis manual, atau eskalasi finding.

### Data incident

- Incident ID.
- Title dan description.
- Severity.
- Status.
- Source system.
- Related assets.
- Related findings/vulnerabilities.
- Timeline events.
- Evidence references.
- Assigned analyst.
- Created/updated time.
- Containment dan remediation notes.

### Status

`New`, `Triage`, `Investigating`, `Contained`, `Eradication`, `Recovery`, `Closed`, `Reopened`.

### Fitur

- Incident queue.
- Assign analyst.
- Timeline dan notes.
- Link asset, finding, vulnerability, dan scan job.
- Evidence attachment.
- Severity update.
- SLA/due date.
- Closure reason.
- Audit history.

### Integrasi

Prioritas integrasi: Wazuh, SIEM, EDR, firewall, IDS/IPS, email alert, atau webhook. Integrasi harus menggunakan API/token dengan permission minimum.

---

## 5.10 Resolved

### Tujuan

Menyediakan histori temuan yang telah diperbaiki atau ditutup, tanpa menghapus evidence.

### Fitur

- Daftar finding resolved.
- Remediation notes.
- Resolved by dan resolved at.
- Re-test evidence.
- Closure reason.
- Reopen jika temuan muncul kembali.
- Filter berdasarkan asset group, severity, owner, dan waktu.

Finding tidak boleh dianggap resolved hanya karena tidak muncul di satu hasil scan. Gunakan re-test yang memenuhi syarat atau proses validasi yang disetujui.

---

## 5.11 AI Assistant

### Tujuan

Membantu analyst memahami data ASM, bukan menjadi mesin eksekusi tanpa kontrol.

### Fitur yang aman dan berguna

- Ringkasan asset group.
- Penjelasan CVE dan dampaknya berdasarkan data referensi.
- Ringkasan perubahan attack surface.
- Prioritas remediation beserta alasan.
- Ringkasan scan report.
- Natural-language query atas data yang sudah dimiliki ASM.
- Draft remediation plan.
- Korelasi pengetahuan ATT&CK dengan finding.

### Guardrails

- AI harus menampilkan sumber data dan waktu retrieval.
- Bedakan fakta, inferensi, dan rekomendasi.
- Jangan menyatakan vulnerability confirmed tanpa evidence.
- Jangan menjalankan command atau exploit dari prompt bebas.
- Action yang memulai scan harus melalui workflow normal: permission, scope validation, preview, dan approval sesuai policy.
- Data sensitif tidak dikirim ke layanan AI eksternal tanpa kebijakan dan persetujuan organisasi.

---

## 5.12 Report History

### Jenis laporan

**Executive Report**
- Ringkasan attack surface.
- Perubahan aset.
- Risk posture.
- Critical/high findings.
- Tren vulnerability.
- Rekomendasi prioritas.

**Technical Report**
- Scope dan tanggal scan.
- Asset inventory.
- Subdomain dan IP.
- Port/service/technology.
- Vulnerability detail dan evidence.
- Intelligence match.
- Remediation recommendation.

**Asset Inventory Report**
- Root domain, subdomain, IP, service, URL, teknologi, first/last seen.

**Threat Intelligence Report**
- CVE/advisory baru.
- KEV/EPSS.
- Public exploit references.
- Matched assets.
- Source synchronization health.

### Export

PDF, CSV, XLSX, dan JSON. Report harus menyimpan snapshot data, scope, filter, pembuat, waktu pembuatan, dan versi template agar dapat direproduksi.

---

## 5.13 Tool Configuration

### Tujuan

Menjadi registry pusat seluruh CLI tools dan konfigurasi global.

### Informasi tool

- Tool name.
- Category.
- Binary path/container image.
- Installed version.
- Version check command.
- Health status.
- Supported input types.
- Parameter schema.
- Output formats.
- Parser adapter.
- Timeout dan resource defaults.
- Risk category.
- Last health check.

### Fitur

- Add/disable tool.
- Detect version.
- Check update availability (opsional).
- View help/documentation.
- Parameter form sesuai tool.
- Test tool installation.
- Lihat job history per tool.

Jangan memberikan akses command shell bebas pada pengguna dashboard. Advanced arguments hanya diperbolehkan melalui field yang divalidasi oleh adapter dan role yang sesuai.

---

## 5.14 Team & Access

### Role yang disarankan

| Role | Hak akses utama |
|---|---|
| Administrator | Konfigurasi sistem, user, source, scope, dan seluruh modul |
| Security Manager | Mengelola group, scan profile, schedule, findings, dan report |
| Analyst | Melihat inventory, triage finding, threat hunt, dan incident sesuai permission |
| Operator | Menjalankan scan yang diizinkan dan melihat job |
| Auditor / Viewer | Read-only terhadap data dan laporan yang diizinkan |

Gunakan RBAC dan, bila dibutuhkan, pembatasan per organization/asset group. Semua action penting dicatat pada audit log.

---

## 5.15 Intelligence Sources & Sync Settings

- Daftar semua source.
- Enable/disable collector.
- API key/credential melalui secret store.
- Sync frequency.
- Last attempt dan last success.
- Source freshness.
- Records added/updated/skipped.
- Error detail yang sudah disanitasi.
- Retry policy dan backoff.
- Manual sync action.
- Attribution dan terms link.

API key tidak boleh tampil kembali secara plaintext setelah disimpan.

---

## 5.16 Notifications

### Event yang memicu notifikasi

- Critical/high matched vulnerability.
- CVE masuk CISA KEV dan cocok dengan asset.
- Public exploit reference baru terkait matched vulnerability.
- Asset baru yang terekspos.
- Service/port baru pada asset group.
- Scan failed atau timed out.
- Intelligence source gagal sinkronisasi atau terlambat.
- Incident baru atau perubahan severity.
- Finding reopened.

### Channel

Email, Telegram, Slack, Microsoft Teams, webhook, atau integrasi SIEM sesuai kebijakan organisasi.

Sediakan deduplication, threshold, routing berdasarkan asset group/severity, dan quiet hours.

---

## 5.17 Activity & Audit

Catat setidaknya:

- Login/logout dan authentication failure.
- Perubahan role dan permission.
- Perubahan target, group, scope, atau exclusion.
- Scan creation, execution, cancel, dan export.
- Perubahan finding/vulnerability/incident.
- Perubahan source credentials dan schedule.
- AI-assisted action.
- Report download.

Audit record memuat actor, action, resource, timestamp, source IP (sesuai kebijakan), result, dan metadata yang relevan. Audit log harus dilindungi dari perubahan oleh user biasa.

---

# 6. Data Model dan Relasi Database

PostgreSQL menjadi database utama. Gunakan UUID/ULID sebagai identifier internal dan constraint/index untuk menjaga konsistensi.

## 6.1 Tabel domain utama

| Tabel | Field penting | Fungsi |
|---|---|---|
| organizations | id, name, settings | Tenant/organisasi |
| users | id, organization_id, email, status | Pengguna |
| roles | id, name, permissions | Role dan permission |
| user_roles | user_id, role_id | Relasi user-role |
| asset_groups | id, organization_id, name, owner, criticality, tags | Kelompok aset |
| asset_group_roots | group_id, root_domain_id | Root domain yang dimiliki group |
| root_domains | id, fqdn, normalized_fqdn | Root domain kanonik |
| assets | id, asset_type, canonical_value, status, first_seen, last_seen | Registry asset lintas tipe |
| asset_group_memberships | group_id, asset_id, membership_type, source | Hubungan group-asset |
| asset_relations | source_asset_id, target_asset_id, relation_type, evidence | Relasi DNS, CNAME, resolves-to, hosts, dan lainnya |
| scope_entries | id, organization_id, value, type, status, valid_from, valid_until | Otorisasi scope |
| scope_exclusions | id, scope_id, value, reason | Exclusion |
| dns_observations | asset_id, record_type, value, observed_at, source | Histori DNS |
| services | asset_id, ip, port, protocol, service_name, product, version, evidence | Service dan port |
| technologies | asset_id, vendor, product, version, confidence, evidence | Technology fingerprint |
| urls | asset_id, url, status_code, title, source, first_seen, last_seen | URL/endpoint |
| tls_certificates | asset_id, fingerprint, subject, issuer, not_before, not_after | Sertifikat TLS |
| findings | id, asset_id, type, severity, status, confidence, source, fingerprint | Temuan umum |
| vulnerabilities | id, canonical_id, cve_id, ghsa_id, osv_id, cvss, description | Registry vulnerability |
| vulnerability_matches | vulnerability_id, asset_id, match_status, confidence, evidence_id | Match vulnerability ke asset |
| incidents | id, title, severity, status, owner, created_at | Kasus incident |
| incident_events | incident_id, event_time, event_type, payload | Timeline incident |

## 6.2 Tabel scan dan tool

| Tabel | Fungsi |
|---|---|
| tool_registry | Binary, versi, adapter, parameter schema, status |
| scan_profiles | Template workflow dan konfigurasi |
| scan_profile_steps | Daftar tool/step dan urutan workflow |
| scan_schedules | Jadwal, timezone, profile, target group |
| scan_jobs | Job utama, status, requested_by, scope, waktu |
| scan_job_steps | Status tiap langkah |
| scan_logs | Log terstruktur dan event reference |
| scan_artifacts | Metadata raw output, screenshot, dan file |

## 6.3 Tabel threat intelligence

| Tabel | Fungsi |
|---|---|
| intel_sources | Konfigurasi dan metadata source |
| intel_sync_jobs | Riwayat setiap sinkronisasi |
| intel_checkpoints | Cursor/modified date terakhir yang sukses |
| intel_raw_records | Metadata raw payload dan object storage pointer |
| cve_records | Data CVE kanonik dan versi record |
| cpe_records | Identitas produk CPE |
| purl_records | Package URL/ecosystem identity |
| advisory_records | GHSA, OSV, vendor advisory, CERT advisory |
| exploit_records | Exploit/PoC metadata dan references |
| kev_records | Status dan tanggal katalog KEV |
| epss_scores | CVE, score, percentile, score date |
| attack_techniques | MITRE ATT&CK objects |
| cwe_records | CWE taxonomy |
| capec_records | CAPEC attack pattern |
| intel_aliases | Mapping CVE/GHSA/OSV/vendor identifiers |
| intel_change_history | Histori perubahan external record |
| asset_intel_matches | Hubungan intelligence dengan asset |
| threat_hunt_findings | Finding hasil korelasi Threat Hunt |

## 6.4 Penyimpanan raw data

Simpan metadata, source ID, checksum, timestamp, dan object pointer di PostgreSQL. Simpan payload besar, raw tool output, scan artifact, dan source dump di MinIO/S3. Terapkan retention policy dan lifecycle untuk mengendalikan kapasitas.

## 6.5 Data provenance

Setiap informasi penting harus memiliki:

- `source_name` dan `source_record_id`.
- `source_url` jika tersedia.
- `published_at` dan `modified_at` dari provider.
- `fetched_at` dari ASM.
- `observed_at` untuk hasil scan.
- `parser_version` atau `adapter_version`.
- `raw_artifact_id` / evidence reference.

---

# 7. API Design

REST API diberi version prefix `/api/v1`. Gunakan OpenAPI schema dari FastAPI untuk dokumentasi internal.

Contoh endpoint utama:

| Method | Endpoint | Fungsi |
|---|---|---|
| GET | `/api/v1/asset-groups` | Daftar Asset Group yang dibentuk dari scan history |
| GET/PATCH/DELETE | `/api/v1/asset-groups/{group_id}` | Detail dan pengelolaan group |
| GET | `/api/v1/asset-groups/{group_id}/assets` | Subdomain dan aset anggota group |
| GET | `/api/v1/asset-groups/{group_id}/scans` | Riwayat scan untuk root-domain group |
| POST | `/api/v1/asset-groups/{group_id}/discover` | Memulai discovery sesuai scope |
| GET | `/api/v1/assets/{asset_id}` | Detail asset |
| GET | `/api/v1/assets/{asset_id}/history` | Histori perubahan asset |
| POST | `/api/v1/scans/full` | Membuat Full Scan |
| POST | `/api/v1/scans/vulnerability` | Membuat Vulnerability Scan |
| POST | `/api/v1/scans/tools/{tool_name}` | Menjalankan tool individual |
| GET | `/api/v1/scans/{job_id}` | Status job |
| POST | `/api/v1/scans/{job_id}/cancel` | Membatalkan job |
| GET | `/api/v1/scans/{job_id}/events` | Streaming log/event via SSE |
| GET | `/api/v1/findings` | Daftar findings |
| GET | `/api/v1/vulnerabilities` | CVE yang terdeteksi dari hasil scanner |
| GET | `/api/v1/threat-hunt/cves` | Katalog CVE global dari intelligence feeds |
| GET | `/api/v1/threat-hunt/matches` | Matched intelligence ke asset |
| GET | `/api/v1/intel/sources` | Daftar source dan health |
| POST | `/api/v1/intel/sources/{source_id}/sync` | Memulai sync manual |
| GET | `/api/v1/incidents` | Daftar incidents |
| GET | `/api/v1/reports` | Daftar report |

### Prinsip API

- Semua endpoint memerlukan authentication kecuali endpoint health yang memang aman.
- Otorisasi dilakukan di backend, bukan hanya menyembunyikan tombol frontend.
- Setiap job create mengembalikan `202 Accepted` dan `job_id`.
- Gunakan pagination dan filter server-side.
- Validasi schema request/response.
- Batasi request rate, ukuran upload, dan waktu query.
- Idempotency key dapat digunakan untuk mencegah job duplikat dari retry request.

---

# 8. Scan Profiles dan Workflow

Scan profile menentukan urutan tool, konfigurasi, dan batasan proses. Profile tidak boleh menyimpan command shell bebas.

## 8.1 Profile contoh

| Profile | Tahapan | Penggunaan |
|---|---|---|
| Passive Discovery | Subdomain sources, historical URL sources | Discovery awal dengan dampak rendah |
| Standard ASM | Subdomain, DNS, HTTP, port terbatas, technology, URL | Monitoring attack surface rutin |
| Deep Web Discovery | HTTP, crawling, historical URLs, screenshot | Analisis web application yang diizinkan |
| Vulnerability Assessment | Safe checks, Nuclei selected templates, TLS checks | Pemeriksaan kerentanan non-destruktif |
| Quick Recheck | DNS, HTTP, perubahan service, targeted checks | Recheck aset tertentu |

## 8.2 Parameter umum

- Target group atau asset selection.
- Scope policy.
- Exclusions.
- Rate limit.
- Concurrency.
- Timeout.
- Retries.
- Scan window.
- Output retention.
- Tool-specific parameters.

## 8.3 Prinsip workflow

- Setiap step memiliki input/output contract.
- Output step dapat digunakan step berikutnya.
- Step yang gagal dapat di-retry sesuai policy tanpa mengulang semua workflow.
- Hasil parsial tetap disimpan dengan status partial.
- Setiap step memiliki durasi, exit code, tool version, dan artifact.
- Pengguna dapat membatalkan job; worker harus menangani termination dengan aman.

---

# 9. Security, Safety, dan Governance

## 9.1 Scope enforcement

- Scope wajib ada sebelum active scan dijalankan.
- Scope harus mencatat siapa yang menyetujui, rentang tanggal, aktivitas yang diizinkan, dan exclusions.
- Lakukan validasi ulang di worker sebelum proses dimulai, bukan hanya di frontend/API.
- CNAME ke third-party tidak otomatis memperluas scope.
- Perubahan scope harus masuk audit log.
- Jika scope expired atau status berubah, job aktif dihentikan atau ditahan sesuai policy.

## 9.2 Process isolation

- Jalankan worker sebagai non-root.
- Gunakan container per job atau worker pool terisolasi.
- Batasi CPU, RAM, PID, disk, runtime, dan ukuran output.
- Mount hanya direktori input/output yang dibutuhkan.
- Jangan mount Docker socket ke scanner container.
- Terapkan network egress allowlist dan pembatasan target.
- Pisahkan credential dari environment/log yang dapat dibaca pengguna.

## 9.3 Application security

- HTTPS/TLS.
- Secure session/token lifecycle.
- MFA untuk role administratif (direkomendasikan).
- RBAC dan tenant isolation.
- Secret manager atau encrypted secret storage.
- CSRF/XSS/SQL injection protection.
- Secure headers dan rate limit.
- Backup database dan object storage.
- Audit log terproteksi.
- Dependency scanning dan image scanning untuk platform itu sendiri.

## 9.4 Data governance

- Retention policy untuk raw scans, logs, source dumps, dan reports.
- Data classification untuk credentials, internal hostnames, dan evidence sensitif.
- Enkripsi in transit dan at rest.
- Atur hak export/download.
- Catat asal data dan lisensi/terms source eksternal.

---

# 10. Observability dan Reliability

### Monitoring platform

- API availability dan latency.
- Queue depth per queue.
- Worker availability.
- Scan success/failure rate.
- Job runtime dan timeout rate.
- Intel sync success/failure dan data freshness.
- Database connections dan query latency.
- Object storage capacity.
- Notification delivery status.

### Reliability intelligence pipeline

- Incremental sync dengan checkpoint.
- Retry dengan exponential backoff dan jitter.
- Idempotent upsert.
- Pagination dan rate-limit handling.
- Dead-letter queue untuk record/job yang gagal berulang.
- Raw payload archive agar dapat diproses ulang.
- Jangan memajukan checkpoint sebelum batch tersimpan dengan sukses.
- Kegagalan satu source tidak boleh menghentikan source lain.
- Daily recheck membandingkan provider timestamp dan local sync timestamp.

### Data freshness

Tampilkan status freshness per source: `Fresh`, `Delayed`, `Stale`, atau `Unknown`. Freshness dihitung berdasarkan kebijakan masing-masing provider, bukan satu batas waktu yang sama untuk semua sumber.

---

# 11. Rekomendasi Struktur Repository

Gunakan monorepo pada tahap awal agar kontrak API, frontend, dan worker mudah dikelola.

```text
asm-platform/
│
├── apps/
│   └── web/                         # Next.js + React + TypeScript
│       ├── src/app/                  # Routes dan layouts
│       ├── src/components/           # UI reusable
│       ├── src/features/             # Modul per fitur
│       ├── src/lib/                  # API client, auth, utilities
│       └── public/
│
├── services/
│   ├── api/                         # FastAPI
│   │   ├── app/api/v1/
│   │   ├── app/core/                # Config, auth, permissions
│   │   ├── app/models/
│   │   ├── app/schemas/
│   │   ├── app/services/
│   │   ├── app/repositories/
│   │   └── migrations/
│   │
│   ├── workers/                     # Celery workers
│   │   ├── scan/
│   │   ├── intelligence/
│   │   ├── correlation/
│   │   ├── reporting/
│   │   └── notifications/
│   │
│   └── scheduler/                   # Celery Beat / scheduler config
│
├── packages/
│   ├── tool-adapters/               # Adapter dan parameter schema CLI
│   ├── parsers/                     # Output parser dan normalizer
│   ├── intel-connectors/            # Connector NVD, KEV, EPSS, dan lainnya
│   └── shared-contracts/             # Shared enums/schema bila dibutuhkan
│
├── deploy/
│   ├── docker/
│   ├── compose/
│   ├── nginx/
│   └── monitoring/
│
├── docs/
│   ├── architecture/
│   ├── api/
│   ├── tools/
│   └── operations/
│
├── scripts/
├── .env.example
├── docker-compose.yml
└── README.md
```

---

# 12. Deployment Architecture

## 12.1 MVP / Single-host deployment

Container minimum:

- `web`: Next.js frontend.
- `api`: FastAPI.
- `worker-scan`: CLI scanning worker.
- `worker-intel`: intelligence collector worker.
- `worker-correlation`: asset-intelligence correlation worker.
- `scheduler`: satu instance scheduler.
- `postgres`: database.
- `rabbitmq`: durable task queue.
- `redis`: cache/lock/progress state.
- `minio`: artifact storage.
- `nginx`: reverse proxy/TLS.

Scanner worker sebaiknya dapat mengakses network sesuai scope, tetapi container API dan database tidak perlu memiliki akses internet bebas.

## 12.2 Scale-out

Ketika beban bertambah:

- Tambahkan jumlah worker per queue.
- Pisahkan worker active scan dari passive/intelligence worker.
- Gunakan PostgreSQL backup/replica sesuai kebutuhan.
- Pindahkan object storage ke service S3-compatible terkelola bila diperlukan.
- Pertimbangkan Kubernetes setelah kebutuhan scaling dan operasional membenarkannya.

Tidak perlu mengadopsi Kubernetes hanya untuk membuat MVP.

---

# 13. Roadmap Implementasi

## Phase 1 — Foundation

- Next.js dashboard shell dan design system.
- FastAPI dan authentication.
- PostgreSQL schema dan migration.
- Asset Groups berbasis root domain.
- Scope dan exclusions.
- Asset inventory dan subdomain list.
- Audit log dasar.

**Hasil:** Asset Group terbentuk dari Full Scan pertama yang authorized, lalu diperbarui otomatis oleh scan berikutnya dan menampilkan riwayat discovery.

## Phase 2 — Discovery Engine

- Tool registry dan adapter.
- Subfinder/Amass/Assetfinder/Findomain.
- DNSx/Puredns.
- HTTPx.
- Nmap sesuai scope.
- Parser dan normalization.
- Asset deduplication dan history.
- Live execution console.

**Hasil:** asset group otomatis terisi dengan hasil discovery dan service inventory.

## Phase 3 — Web Discovery dan Scan Orchestration

- Katana, Waybackurls, GAU, dan crawling tools.
- Technology detection.
- TLS metadata.
- Full Scan profile.
- Vulnerability Scan profile.
- Scheduled Scan.
- Individual tool execution.
- Artifact management.

**Hasil:** workflow scan terkelola dan dapat dijadwalkan.

## Phase 4 — Vulnerability Management

- Nuclei safe profile dan template management.
- Findings engine.
- Vulnerability lifecycle.
- Evidence dan validation status.
- Remediation workflow.
- Resolved module.

**Hasil:** seluruh finding dapat ditriage dan ditindaklanjuti.

## Phase 5 — Threat Intelligence Engine

- NVD connector.
- CISA KEV connector.
- FIRST EPSS connector.
- Exploit-DB metadata connector.
- GitHub Advisory dan OSV.
- MITRE ATT&CK/CWE/CAPEC.
- Vendor/CERT advisory connectors.
- Daily scheduler, checkpoint, retry, dan source health.

**Hasil:** database intelligence internal diperbarui setiap hari.

## Phase 6 — Correlation dan Threat Hunt

- CPE/PURL/product matching.
- Asset-intelligence correlation.
- Match confidence.
- KEV/EPSS/exploit enrichment.
- Risk prioritization.
- Threat Hunt dashboard.
- Notification.

**Hasil:** perubahan intelligence menghasilkan alert yang relevan dengan asset organisasi.

## Phase 7 — Incident, AI, dan Reporting

- Integrasi Wazuh/SIEM/EDR.
- Incident lifecycle.
- AI Assistant dengan guardrails.
- Executive dan technical reports.
- Integrasi notification lanjutan.

**Hasil:** platform mendukung alur kerja SOC dan manajemen risiko yang lebih lengkap.

---

# 14. Acceptance Criteria

Platform dianggap memenuhi baseline produksi awal jika kriteria berikut terpenuhi.

## Asset Groups dan Subdomain

- Asset Group dibuat otomatis oleh worker dari Full Scan pertama untuk root domain yang telah diotorisasi; tidak ada pembuatan group manual.
- Subdomain ditemukan otomatis dapat dikaitkan ke group root domain yang benar; scan berikutnya pada root domain yang sama memperbarui group tersebut.
- Matching hostname memakai batas label domain yang benar.
- Wildcard tidak dianggap sebagai host confirmed.
- Asset duplikat tidak dibuat hanya karena ditemukan oleh tool berbeda.
- Histori first seen/last seen dan source tetap tersimpan.
- Scope dan exclusions diterapkan sebelum active scan.
- CNAME third-party tidak otomatis masuk scope.

## Scan Management

- Full Scan dapat menjalankan profile bertahap.
- Vulnerability Scan terpisah dari discovery biasa.
- Individual tool dapat dijalankan sendiri.
- Live stdout/stderr dapat dilihat dari UI.
- Job dapat dibatalkan dan status akhirnya tercatat.
- Raw output tersimpan sebagai artifact.
- Command dijalankan tanpa shell concatenation.

## Threat Intelligence

- Setiap connector memiliki status dan histori sync.
- Incremental synchronization/checkpoint berjalan.
- Daily EPSS data dapat diimpor dan dihubungkan dengan CVE.
- NVD CVE baru/berubah dapat di-ingest.
- CISA KEV dapat di-ingest dan dibandingkan dengan CVE internal.
- Exploit metadata dapat dikaitkan ke CVE bila relasi tersedia.
- GHSA/OSV aliases tidak menyebabkan vulnerability duplikat.
- Kegagalan satu source tidak menghentikan source lain.
- Raw payload dan source provenance dapat ditelusuri.
- Data baru memicu korelasi ulang dengan aset terkait.

## Findings dan Risk

- Match menyimpan evidence dan confidence.
- CVSS, KEV, EPSS, exploit availability, exposure, dan criticality dapat ditampilkan terpisah.
- Tidak ada klaim confirmed hanya berdasarkan banner lemah.
- Analyst dapat menandai false positive dan menyertakan alasan.
- Resolved finding tetap memiliki histori.

## Security

- RBAC diuji pada API.
- Scope divalidasi ulang di worker.
- Scanner berjalan dengan resource limit dan non-root.
- Audit log merekam action penting.
- Credential tidak tampil di log atau response API.

---

# 15. Keputusan Desain Final

1. **Frontend:** React + Next.js + TypeScript.
2. **Backend:** Python + FastAPI.
3. **Workers:** Python/Celery untuk scanning orchestration, intelligence ingestion, correlation, dan reporting.
4. **Queue:** RabbitMQ; Redis untuk cache, lock, dan state sementara.
5. **Database:** PostgreSQL.
6. **Artifacts:** MinIO/S3-compatible storage.
7. **Execution:** CLI tools melalui adapter, berjalan di container terisolasi.
8. **Asset Groups:** dibuat berdasarkan root domain atau aplikasi/business unit; subdomain menjadi anggota otomatis berdasarkan aturan DNS suffix yang benar.
9. **Threat Hunt:** intelligence database internal dengan daily sync dan asset correlation.
10. **Architecture:** modular monolith terlebih dahulu, worker terpisah; microservices/Kubernetes hanya saat dibutuhkan.
11. **UI:** sidebar minimal dan dashboard compact seperti referensi visual; detail diletakkan pada halaman modul dan tab.
12. **Security:** scope, authorization, isolation, audit, dan evidence menjadi bagian inti sejak awal.

**Kesimpulan:** kombinasi Python + FastAPI dan React + Next.js merupakan pilihan yang paling seimbang untuk kebutuhan ASM ini. Python menangani integrasi security tools, ingestion intelligence, parsing, dan korelasi data; React menangani dashboard dan pengalaman pengguna. Dengan struktur ini, platform dapat dimulai secara sederhana tetapi tetap memiliki jalur pengembangan menuju deployment enterprise.

---

# 16. Referensi Teknis Resmi

Dokumentasi berikut menjadi rujukan integrasi. Detail endpoint, rate limit, skema, dan ketentuan penggunaan harus diperiksa kembali ketika connector diimplementasikan.

- [NVD Vulnerability API 2.0](https://nvd.nist.gov/developers/vulnerabilities)
- [NVD CPE API](https://nvd.nist.gov/developers/products)
- [CISA Known Exploited Vulnerabilities data repository](https://github.com/CISAgov/kev-data)
- [FIRST EPSS — Get the Data](https://www.first.org/epss/data)
- [FIRST EPSS API](https://api.first.org/epss/)
- [Exploit Database repository](https://gitlab.com/exploit-database/exploitdb)
- [GitHub REST API — Global Security Advisories](https://docs.github.com/en/rest/security-advisories/global-advisories)
- [OSV API documentation](https://google.github.io/osv.dev/api/)
- [MITRE ATT&CK Data & Tools](https://attack.mitre.org/resources/attack-data-and-tools/)
- [MITRE CAPEC Downloads](https://capec.mitre.org/data/downloads)
- [FastAPI Documentation](https://fastapi.tiangolo.com/)
- [Next.js Documentation](https://nextjs.org/docs)
- [React Documentation](https://react.dev/)
- [Celery Periodic Tasks](https://docs.celeryq.dev/en/main/userguide/periodic-tasks.html)
- [PostgreSQL Documentation](https://www.postgresql.org/docs/current/)

