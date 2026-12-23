"""Turkish catalogue: English source text -> Turkish.

Keys must match the English text in the source exactly; ``tests/unit/test_i18n.py``
fails when a key is missing, unused, or its ``{placeholders}`` differ.
"""

CATALOG: dict[str, str] = {
    # ------------------------------------------------------------ navigation
    "Dashboard": "Gösterge Paneli",
    "File Integrity": "Dosya Bütünlüğü",
    "Software Comparison": "Yazılım Karşılaştırma",
    "Evidence Analysis": "Delil Analizi",
    "Metadata Analysis": "Üstveri Analizi",
    "Digital Signature": "Dijital İmza",
    "YARA Scanner": "YARA Tarayıcı",
    "Analysis History": "Analiz Geçmişi",
    "Reports": "Raporlar",
    "Settings": "Ayarlar",
    "About": "Hakkında",
    "ANALYSIS": "ANALİZ",
    "RECORDS": "KAYITLAR",
    # ----------------------------------------------------------- main window
    "Idle": "Hazır",
    "Integrity: not checked yet": "Bütünlük: henüz denetlenmedi",
    "Analysis History > Verify database checks it any time.": (
        "Analiz Geçmişi > Veritabanı bütünlüğünü doğrula ile istediğiniz zaman "
        "denetleyebilirsiniz."
    ),
    "Forensics & Integrity · v{version}": "Adli Bilişim ve Bütünlük · v{version}",
    "Digital Forensics & Software Integrity Analyzer": (
        "Dijital Adli Bilişim ve Yazılım Bütünlüğü Analizcisi"
    ),
    "Database: {path}": "Veritabanı: {path}",
    "Integrity: checking…": "Bütünlük: denetleniyor…",
    "Verifying database integrity": "Veritabanı bütünlüğü doğrulanıyor",
    "Integrity: {count} problem(s) found": "Bütünlük: {count} sorun bulundu",
    "The database failed its integrity check. Open Analysis History and run "
    "'Verify database' for details. Results may have been changed outside Asgard.": (
        "Veritabanı bütünlük denetiminden geçemedi. Ayrıntılar için Analiz Geçmişi'ni açıp "
        "'Veritabanı bütünlüğünü doğrula' düğmesini kullanın. Sonuçlar Asgard dışında "
        "değiştirilmiş olabilir."
    ),
    "YARA: available": "YARA: kullanılabilir",
    "YARA: not installed": "YARA: kurulu değil",
    "Integrity: verified ({runs} sealed runs, {rows} rows)": (
        "Bütünlük: doğrulandı ({runs} mühürlü analiz, {rows} satır)"
    ),
    "An analysis is still running. Cancel it and quit? The partial run is recorded.": (
        "Bir analiz hâlâ çalışıyor. İptal edip çıkılsın mı? Yarım kalan analiz kaydedilir."
    ),
    "Integrity: check failed ({error})": "Bütünlük: denetim başarısız ({error})",
    # ------------------------------------------------------------------ about
    "Version {version}": "Sürüm {version}",
    "Licence: MIT": "Lisans: MIT",
    "More information about the project will be added here.": (
        "Proje hakkında daha fazla bilgi buraya eklenecek."
    ),
    "About this application.": "Bu uygulama hakkında.",
    # -------------------------------------------------------------- dashboard
    "Hash a folder, save a baseline, find what changed.": (
        "Bir klasörün özetini alın, referans kaydedin, nelerin değiştiğini bulun."
    ),
    "Compare two versions of a program file by file.": (
        "Bir programın iki sürümünü dosya dosya karşılaştırın."
    ),
    "Register evidence with hashes and a custody log.": (
        "Delilleri özet değerleri ve gözetim kaydıyla kayda alın."
    ),
    "Check Authenticode signatures of Windows programs.": (
        "Windows programlarının Authenticode imzalarını denetleyin."
    ),
    "Read file types, timestamps and embedded details.": (
        "Dosya türlerini, zaman damgalarını ve gömülü bilgileri okuyun."
    ),
    "Match files against YARA rules (optional).": (
        "Dosyaları YARA kurallarıyla eşleştirin (isteğe bağlı)."
    ),
    "New integrity scan": "Yeni bütünlük taraması",
    "Add evidence": "Delil ekle",
    "Check a signature": "İmza denetle",
    "Create a report": "Rapor oluştur",
    "Analyses recorded": "Kayıtlı analiz",
    "Baselines": "Referans kayıtları",
    "Runs with unreadable entries": "Okunamayan öğe içeren analiz",
    "Last integrity check": "Son bütünlük denetimi",
    "Latest comparison": "Son karşılaştırma",
    "No comparison yet. Run one on the File Integrity page.": (
        "Henüz karşılaştırma yok. Dosya Bütünlüğü sayfasından bir tane başlatın."
    ),
    "Recent analyses": "Son analizler",
    "No analyses yet. Start with one of the modules below.": (
        "Henüz analiz yok. Aşağıdaki modüllerden biriyle başlayın."
    ),
    "Modules": "Modüller",
    "Welcome to Asgard": "Asgard'a hoş geldiniz",
    "Check file integrity, compare software versions, record evidence and verify "
    "signatures. Every result is stored in a tamper-evident database.": (
        "Dosya bütünlüğünü denetleyin, yazılım sürümlerini karşılaştırın, delilleri kayda "
        "alın ve imzaları doğrulayın. Her sonuç, değişiklikleri ortaya çıkaran bir "
        "veritabanında saklanır."
    ),
    "Last integrity check · {time} UTC": "Son bütünlük denetimi · {time} UTC",
    "Not run": "Yapılmadı",
    "Started (UTC)": "Başlangıç (UTC)",
    "Type": "Tür",
    "Status": "Durum",
    "Target": "Hedef",
    "Not installed on this computer.": "Bu bilgisayarda kurulu değil.",
    "Latest comparison found no differences.": "Son karşılaştırmada fark bulunmadı.",
    "Passed": "Geçti",
    "FAILED": "BAŞARISIZ",
    "Overview of recorded analyses. Results are technical observations, not proof.": (
        "Kayıtlı analizlere genel bakış. Sonuçlar kanıt değil, teknik gözlemlerdir."
    ),
    # --------------------------------------------------------------- evidence
    "Asgard opens evidence read-only and never writes to it, but the operating system may "
    "still update access times while reading. For real evidence use a hardware write "
    "blocker, a read-only mount or an image copy.": (
        "Asgard delilleri salt okunur açar ve asla üzerine yazmaz; ancak işletim sistemi "
        "okuma sırasında erişim zamanlarını yine de güncelleyebilir. Gerçek delillerde "
        "donanımsal yazma engelleyici, salt okunur bağlama veya imaj kopyası kullanın."
    ),
    "error: {code} {message}": "hata: {code} {message}",
    "Source: {path}": "Kaynak: {path}",
    "Result: {result}": "Sonuç: {result}",
    "Before": "Önce",
    "no case label": "dosya etiketi yok",
    "re-verification": "yeniden doğrulama",
    "acquisition": "edinim",
    "{verified} verified, {mismatch} mismatch, {incomplete} incomplete": (
        "{verified} doğrulandı, {mismatch} uyuşmazlık, {incomplete} eksik"
    ),
    "{side}: not taken": "{side}: alınmadı",
    "at: {time}": "zaman: {time}",
    "{count} items": "{count} öğe",
    "Select an item to see its hashes and timestamps.": (
        "Özet değerlerini ve zaman damgalarını görmek için bir öğe seçin."
    ),
    "Acquire evidence": "Delil edinimi",
    "e.g. CASE-2026-014 (optional)": "ör. DOSYA-2026-014 (isteğe bağlı)",
    "Case label": "Dosya etiketi",
    "Add files…": "Dosya ekle…",
    "Add folder…": "Klasör ekle…",
    "Remove": "Kaldır",
    "Clear": "Temizle",
    "Analyse in place (read-only)": "Yerinde analiz et (salt okunur)",
    "Make a verified working copy in:": "Doğrulanmış çalışma kopyasını şuraya oluştur:",
    "Folder for working copies (outside the evidence)": (
        "Çalışma kopyaları için klasör (delilin dışında)"
    ),
    "Hash and verify": "Özetle ve doğrula",
    "Re-verify earlier evidence": "Önceki delili yeniden doğrula",
    "Hash the sources of an earlier evidence run again and compare them with the hashes "
    "recorded then. The earlier run is integrity-checked first.": (
        "Önceki bir delil analizinin kaynaklarını yeniden özetleyip o zaman kaydedilen "
        "değerlerle karşılaştırın. Önce önceki analizin bütünlüğü denetlenir."
    ),
    "Re-verify": "Yeniden doğrula",
    "Select evidence files": "Delil dosyalarını seçin",
    "Select evidence folder": "Delil klasörünü seçin",
    "Hashing evidence": "Deliller özetleniyor",
    "Re-verifying evidence": "Deliller yeniden doğrulanıyor",
    "After": "Sonra",
    "Add at least one evidence file or folder.": "En az bir delil dosyası veya klasörü ekleyin.",
    "Choose a folder for the working copies.": "Çalışma kopyaları için bir klasör seçin.",
    "There is no evidence run to re-verify yet.": (
        "Yeniden doğrulanacak bir delil analizi henüz yok."
    ),
    "{count} skipped (links or unreadable paths)": (
        "{count} atlandı (bağlantılar veya okunamayan yollar)"
    ),
    "Cancelled; partial run recorded. {counts}.": (
        "İptal edildi; yarım kalan analiz kaydedildi. {counts}."
    ),
    "Working copy": "Çalışma kopyası",
    "Source": "Kaynak",
    "Result": "Sonuç",
    "Hash before": "Önceki özet",
    "Hash after": "Sonraki özet",
    "Hash mismatch found: {counts}.": "Özet uyuşmazlığı bulundu: {counts}.",
    "Not every item could be verified: {counts}.": ("Her öğe doğrulanamadı: {counts}."),
    "All items verified: {counts}.": "Tüm öğeler doğrulandı: {counts}.",
    "Hash evidence before and after handling; any change is reported, never hidden.": (
        "Delilleri işlemden önce ve sonra özetleyin; her değişiklik bildirilir, asla gizlenmez."
    ),
    # --------------------------------------------------------- file integrity
    "Path: {path}": "Yol: {path}",
    "Baseline": "Referans",
    "Current": "Güncel",
    "Reason: {reason}": "Gerekçe: {reason}",
    "{side}: {kind}, read status {status}": "{side}: {kind}, okuma durumu {status}",
    "Create baseline": "Referans oluştur",
    "Folder or file to record": "Kaydedilecek klasör veya dosya",
    "e.g. before-update": "ör. güncelleme-öncesi",
    "Location": "Konum",
    "Name": "Ad",
    "Compare with baseline": "Referansla karşılaştır",
    "Leave empty to rescan the baseline location": (
        "Referans konumunu yeniden taramak için boş bırakın"
    ),
    "Compare": "Karşılaştır",
    "Results": "Sonuçlar",
    "Filter by path": "Yola göre süz",
    "Select a row to see hashes and differences.": (
        "Özet değerlerini ve farkları görmek için bir satır seçin."
    ),
    "Creating baseline '{name}'": "'{name}' referansı oluşturuluyor",
    "Comparing with baseline": "Referansla karşılaştırılıyor",
    "run {id}": "analiz {id}",
    "{side}: not present": "{side}: mevcut değil",
    "Choose a location and enter a baseline name.": (
        "Bir konum seçin ve referans için bir ad girin."
    ),
    "Baseline cancelled. The partial scan was recorded and sealed but cannot be used as a "
    "baseline.": (
        "Referans iptal edildi. Yarım kalan tarama kaydedilip mühürlendi ancak referans "
        "olarak kullanılamaz."
    ),
    "Create a baseline first.": "Önce bir referans oluşturun.",
    "Comparison cancelled; no results to show.": (
        "Karşılaştırma iptal edildi; gösterilecek sonuç yok."
    ),
    "{count} entries could not be compared (unreadable or not listable). They are shown "
    "as Error, not as unchanged.": (
        "{count} öğe karşılaştırılamadı (okunamadı veya listelenemedi). Bunlar değişmemiş "
        "olarak değil, Hata olarak gösterilir."
    ),
    "size: {size}": "boyut: {size}",
    "Path": "Yol",
    "Size before": "Önceki boyut",
    "Size after": "Sonraki boyut",
    "Changed": "Değişen",
    "Baseline saved, but {count} entries could not be read. They are stored as errors and "
    "will be reported as such when comparing.": (
        "Referans kaydedildi ancak {count} öğe okunamadı. Bunlar hata olarak saklandı ve "
        "karşılaştırmada da öyle bildirilecek."
    ),
    "Baseline saved: {files} files, {folders} folders.": (
        "Referans kaydedildi: {files} dosya, {folders} klasör."
    ),
    "Differences found. Select a row for details.": (
        "Farklar bulundu. Ayrıntılar için bir satır seçin."
    ),
    "No differences from the baseline.": "Referansa göre fark yok.",
    "Record a baseline of a folder, then compare it later to find added, modified, deleted "
    "and metadata-changed files. Files are only read, never modified.": (
        "Bir klasörün referansını kaydedin, sonra karşılaştırarak eklenen, değiştirilen, "
        "silinen ve üstverisi değişen dosyaları bulun. Dosyalar yalnızca okunur, asla "
        "değiştirilmez."
    ),
    # ---------------------------------------------------------------- history
    "Integrity comparison": "Bütünlük karşılaştırması",
    "Version comparison": "Sürüm karşılaştırması",
    "Evidence": "Delil",
    "Metadata": "Üstveri",
    "Signature": "İmza",
    "YARA scan": "YARA taraması",
    "Integrity check FAILED: {problems}": "Bütünlük denetimi BAŞARISIZ: {problems}",
    "Database verified: {entries} audit entries, {rows} result rows, {runs} sealed runs. "
    "Chain head #{seq} {hash}…": (
        "Veritabanı doğrulandı: {entries} denetim kaydı, {rows} sonuç satırı, {runs} mühürlü "
        "analiz. Zincir başı #{seq} {hash}…"
    ),
    "audit chain broken at entry #{seq}: {reason}": (
        "denetim zinciri #{seq} numaralı kayıtta kırık: {reason}"
    ),
    "SQLite integrity check: {result}": "SQLite bütünlük denetimi: {result}",
    "... and {count} more": "... ve {count} tane daha",
    "Verify database integrity": "Veritabanı bütünlüğünü doğrula",
    "Refresh": "Yenile",
    "Select a run to see its parameters, summary and audit trail.": (
        "Parametrelerini, özetini ve denetim izini görmek için bir analiz seçin."
    ),
    "Run ID: {value}": "Analiz kimliği: {value}",
    "Type: {value}": "Tür: {value}",
    "Status: {value}": "Durum: {value}",
    "Target: {value}": "Hedef: {value}",
    "Hash algorithms: {value}": "Özet algoritmaları: {value}",
    "Started: {value}": "Başlangıç: {value}",
    "Finished: {value}": "Bitiş: {value}",
    "Sealed: {value}": "Mühürlenme: {value}",
    "Result digest: {value}": "Sonuç özeti: {value}",
    "Parameters:": "Parametreler:",
    "Summary:": "Özet:",
    "Audit trail ({count} entries):": "Denetim izi ({count} kayıt):",
    "sealed": "mühürlü",
    "open": "açık",
    "#{seq} {time} {event} by {actor}": "#{seq} {time} {event} ({actor})",
    "Seal": "Mühür",
    "Run ID": "Analiz kimliği",
    "not sealed": "mühürlenmedi",
    "Every analysis is recorded with a unique ID and sealed when it ends.": (
        "Her analiz benzersiz bir kimlikle kaydedilir ve bittiğinde mühürlenir."
    ),
    # --------------------------------------------------------------- metadata
    "File-system metadata differs between Windows and Linux. Unsupported values are shown "
    "as '–' and listed under 'Not available'. Access times are unreliable on both systems, "
    "and on Linux 'changed' is the inode change time, not the creation time.": (
        "Dosya sistemi üstverisi Windows ve Linux arasında farklıdır. Desteklenmeyen değerler "
        "'–' olarak gösterilir ve 'Kullanılamıyor' altında listelenir. Erişim zamanları her "
        "iki sistemde de güvenilir değildir; Linux'ta 'changed' oluşturma zamanı değil, "
        "inode değişiklik zamanıdır."
    ),
    "Name: {value}": "Ad: {value}",
    "Extension: {value}": "Uzantı: {value}",
    "Read status: {value}": "Okuma durumu: {value}",
    "MIME type: {value} (detected by {source})": "MIME türü: {value} (tespit eden: {source})",
    "Owner: {value}": "Sahip: {value}",
    "Group: {value}": "Grup: {value}",
    "Read-only: {value}": "Salt okunur: {value}",
    "yes": "evet",
    "no": "hayır",
    "Symlink target: {value}": "Sembolik bağlantı hedefi: {value}",
    "Analyse": "Analiz et",
    "Select a row for full details.": "Tüm ayrıntılar için bir satır seçin.",
    "Analysing metadata": "Üstveri analiz ediliyor",
    "Choose a file or folder first.": "Önce bir dosya veya klasör seçin.",
    "Analysis cancelled; the partial run was recorded.": (
        "Analiz iptal edildi; yarım kalan analiz kaydedildi."
    ),
    "Size": "Boyut",
    "MIME type": "MIME türü",
    "Modified (UTC)": "Değiştirilme (UTC)",
    "Permissions": "İzinler",
    "Owner": "Sahip",
    "{count} entries could not be read.": "{count} öğe okunamadı.",
    "{count} entries analysed.": "{count} öğe analiz edildi.",
    "Inspect size, type, hashes, timestamps, permissions and ownership.": (
        "Boyut, tür, özet değerleri, zaman damgaları, izinler ve sahipliği inceleyin."
    ),
    # ---------------------------------------------------------------- reports
    "Generate a report": "Rapor oluştur",
    "Select a finished analysis. The run is integrity-checked before the report is "
    "written; the report contains the audit timeline and the current chain head.": (
        "Tamamlanmış bir analiz seçin. Rapor yazılmadan önce analizin bütünlüğü denetlenir; "
        "rapor denetim zaman çizelgesini ve güncel zincir başını içerir."
    ),
    "Folder for report files": "Rapor dosyaları için klasör",
    "Generate": "Oluştur",
    "Generated reports": "Oluşturulan raporlar",
    "Verify file": "Dosyayı doğrula",
    "Open folder": "Klasörü aç",
    "Generating report": "Rapor oluşturuluyor",
    "Saved {names} in {folder}.": "{names} şuraya kaydedildi: {folder}.",
    "Save to": "Kayıt yeri",
    "Select an analysis to report on.": "Raporlanacak bir analiz seçin.",
    "Tick at least one format.": "En az bir biçim işaretleyin.",
    "Choose a folder for the report files.": "Rapor dosyaları için bir klasör seçin.",
    "Generated (UTC)": "Oluşturulma (UTC)",
    "Format": "Biçim",
    "File": "Dosya",
    "Export analyses as PDF, JSON and CSV. Every file's hash is recorded.": (
        "Analizleri PDF, JSON ve CSV olarak dışa aktarın. Her dosyanın özet değeri kaydedilir."
    ),
    # --------------------------------------------------------------- settings
    "Modified time": "Değiştirilme zamanı",
    "Access time (unreliable)": "Erişim zamanı (güvenilir değil)",
    "Inode change time (Linux)": "Inode değişiklik zamanı (Linux)",
    "Creation time": "Oluşturulma zamanı",
    "Permissions (POSIX)": "İzinler (POSIX)",
    "Owner ID": "Sahip kimliği",
    "Group ID": "Grup kimliği",
    "Owner name": "Sahip adı",
    "Group name": "Grup adı",
    "Read-only flag": "Salt okunur bayrağı",
    "Language": "Dil",
    "General": "Genel",
    "Hash algorithms": "Özet algoritmaları",
    "Record links (never followed)": "Bağlantıları kaydet (asla izlenmez)",
    "Skip links (reported as skipped)": "Bağlantıları atla (atlandı olarak bildirilir)",
    "Symbolic links": "Sembolik bağlantılar",
    "One pattern per line, e.g. *.tmp or node_modules": (
        "Her satıra bir desen, ör. *.tmp veya node_modules"
    ),
    "Exclude patterns": "Hariç tutulan desenler",
    "Scanning": "Tarama",
    "Use 2000 ms for FAT/exFAT volumes (2-second time resolution).": (
        "FAT/exFAT birimlerde 2000 ms kullanın (2 saniyelik zaman çözünürlüğü)."
    ),
    "Time tolerance": "Zaman toleransı",
    "Metadata compared": "Karşılaştırılan üstveri",
    "Comparison": "Karşılaştırma",
    "Database file": "Veritabanı dosyası",
    "Settings file: {path}": "Ayar dosyası: {path}",
    "Storage": "Depolama",
    "Restore defaults": "Varsayılanlara dön",
    "Save settings": "Ayarları kaydet",
    "Settings saved.": "Ayarlar kaydedildi.",
    "Wait until the running analysis finishes.": "Çalışan analizin bitmesini bekleyin.",
    "The window reloads in the new language when you save.": (
        "Kaydettiğinizde pencere yeni dilde yeniden yüklenir."
    ),
    "Both SHA-256 and SHA-512 are computed in one pass by default.": (
        "Varsayılan olarak SHA-256 ve SHA-512 tek geçişte birlikte hesaplanır."
    ),
    "A file counts as modified when its content hash differs; the fields above only add "
    "'Metadata Changed' entries.": (
        "Bir dosya, içerik özeti farklıysa değiştirilmiş sayılır; yukarıdaki alanlar yalnızca "
        "'Üstveri Değişti' kayıtları ekler."
    ),
    "Settings not saved: {error}": "Ayarlar kaydedilmedi: {error}",
    "Language and analysis defaults. Analysis changes apply to new analyses only.": (
        "Dil ve analiz varsayılanları. Analiz ayarları yalnızca yeni analizlere uygulanır."
    ),
    # -------------------------------------------------------------- signature
    "File: {value}": "Dosya: {value}",
    "Signer: {value}": "İmzalayan: {value}",
    "Issuer: {value}": "Veren: {value}",
    "Serial: {value}": "Seri no: {value}",
    "Valid from: {value}": "Geçerlilik başlangıcı: {value}",
    "Valid to: {value}": "Geçerlilik sonu: {value}",
    "Timestamp (countersignature): {value}": "Zaman damgası (karşı imza): {value}",
    "Method: {value}": "Yöntem: {value}",
    "Detail: {value}": "Ayrıntı: {value}",
    "Check signatures": "İmzaları denetle",
    "File or folder with EXE/DLL files": "EXE/DLL dosyaları içeren dosya veya klasör",
    "Select a file to see certificate details.": (
        "Sertifika ayrıntılarını görmek için bir dosya seçin."
    ),
    "Checking signatures": "İmzalar denetleniyor",
    "{count} files: {details}.": "{count} dosya: {details}.",
    "Not available on this system. {reason}.": "Bu sistemde kullanılamıyor. {reason}.",
    "No EXE/DLL files were found.": "EXE/DLL dosyası bulunamadı.",
    "Signer": "İmzalayan",
    "Issuer": "Veren",
    "Valid to": "Geçerlilik sonu",
    "File version": "Dosya sürümü",
    "Authenticode signatures of EXE and DLL files: status, signer and validity.": (
        "EXE ve DLL dosyalarının Authenticode imzaları: durum, imzalayan ve geçerlilik."
    ),
    # ---------------------------------------------------- software comparison
    "{added} added, {deleted} deleted, {modified} modified; {pe} PE files with "
    "structural changes.": (
        "{added} eklendi, {deleted} silindi, {modified} değişti; {pe} PE dosyasında yapısal "
        "değişiklik var."
    ),
    "Old version": "Eski sürüm",
    "New version": "Yeni sürüm",
    "Versions": "Sürümler",
    "Folder of the old version": "Eski sürümün klasörü",
    "e.g. 1.0": "ör. 1.0",
    "Label": "Etiket",
    "Folder of the new version": "Yeni sürümün klasörü",
    "e.g. 1.1": "ör. 1.1",
    "Check Authenticode signatures of EXE/DLL files": (
        "EXE/DLL dosyalarının Authenticode imzalarını denetle"
    ),
    "Compare versions": "Sürümleri karşılaştır",
    "Select a row to see file and PE differences.": (
        "Dosya ve PE farklarını görmek için bir satır seçin."
    ),
    "Comparing versions": "Sürümler karşılaştırılıyor",
    "Choose both the old and the new version.": "Hem eski hem yeni sürümü seçin.",
    "Comparison cancelled; partial runs recorded.": (
        "Karşılaştırma iptal edildi; yarım kalan analizler kaydedildi."
    ),
    "{count} entries could not be read or parsed.": "{count} öğe okunamadı veya çözümlenemedi.",
    "(unavailable)": "(kullanılamıyor)",
    "PE changes": "PE değişiklikleri",
    "Signature (new)": "İmza (yeni)",
    "Compare two versions of an application: added, removed and modified files, and for "
    "EXE/DLL files the PE structure and version resources.": (
        "Bir uygulamanın iki sürümünü karşılaştırın: eklenen, kaldırılan ve değişen dosyalar; "
        "EXE/DLL dosyaları için PE yapısı ve sürüm kaynakları."
    ),
    # ------------------------------------------------------------------- YARA
    "Rules come from one .yar/.yara file or a folder of them; each file is its own "
    "namespace and 'include' is disabled, so the recorded rule-set SHA-256 covers every "
    "rule that ran. Files are read read-only and passed to YARA as bytes. Files over 256 MiB "
    "are not scanned and each file has a 60 s rule timeout. A match means a rule matched, "
    "not that the file is malicious.": (
        "Kurallar tek bir .yar/.yara dosyasından ya da bu dosyaları içeren bir klasörden "
        "alınır; her dosya kendi ad alanıdır ve 'include' kapalıdır, böylece kaydedilen kural "
        "kümesi SHA-256 değeri çalışan her kuralı kapsar. Dosyalar salt okunur açılır ve "
        "YARA'ya bayt olarak verilir. 256 MiB üzerindeki dosyalar taranmaz ve her dosya için "
        "60 sn kural zaman aşımı vardır. Eşleşme, dosyanın zararlı olduğunu değil, bir "
        "kuralın eşleştiğini gösterir."
    ),
    "{scanned} files scanned with {rules} rules: {matched} with matches ({matches} matches)": (
        "{scanned} dosya {rules} kuralla tarandı: {matched} dosyada eşleşme ({matches} eşleşme)"
    ),
    "Rule: {value}": "Kural: {value}",
    "Scan with YARA rules": "YARA kurallarıyla tara",
    "File or folder to scan": "Taranacak dosya veya klasör",
    "Rule file (.yar/.yara) or folder of rules": "Kural dosyası (.yar/.yara) veya kural klasörü",
    "Scan": "Tara",
    "Select a file to see matched rules and strings.": (
        "Eşleşen kuralları ve dizeleri görmek için bir dosya seçin."
    ),
    "Scanning with YARA": "YARA ile taranıyor",
    "{text}. Rule set {hash}….": "{text}. Kural kümesi {hash}….",
    "Rule file: {value}": "Kural dosyası: {value}",
    "{name} at offset {offset} ({length} bytes)": "{name}, konum {offset} ({length} bayt)",
    "YARA is not installed; the rest of Asgard works normally. {reason}.": (
        "YARA kurulu değil; Asgard'ın geri kalanı normal çalışır. {reason}."
    ),
    "Choose what to scan and a rule file or folder.": (
        "Neyin taranacağını ve bir kural dosyası ya da klasörü seçin."
    ),
    "{count} not scanned": "{count} taranmadı",
    "Tags: {value}": "Etiketler: {value}",
    "Matched rules": "Eşleşen kurallar",
    "Tags": "Etiketler",
    "Rule-based scanning of files with your own YARA rules (optional module).": (
        "Dosyaların kendi YARA kurallarınızla taranması (isteğe bağlı modül)."
    ),
    # ---------------------------------------------------------------- widgets
    "Dismiss": "Kapat",
    "Copy": "Kopyala",
    "Folder…": "Klasör…",
    "File…": "Dosya…",
    "Select folder": "Klasör seçin",
    "Select file": "Dosya seçin",
    "Working…": "Çalışıyor…",
    "Cancel": "İptal",
    "Starting…": "Başlatılıyor…",
    "{entries} entries · {size} hashed": "{entries} öğe · {size} özetlendi",
    "Cancelling…": "İptal ediliyor…",
    "Choose a folder or file": "Bir klasör veya dosya seçin",
    "Asgard only reads this location; nothing is modified.": (
        "Asgard bu konumu yalnızca okur; hiçbir şey değiştirilmez."
    ),
    # --------------------------------------------------------- status labels
    "Added": "Eklendi",
    "Modified": "Değişti",
    "Deleted": "Silindi",
    "Metadata Changed": "Üstveri Değişti",
    "Unchanged": "Değişmedi",
    "Error": "Hata",
    "Running": "Çalışıyor",
    "Completed": "Tamamlandı",
    "Completed with errors": "Hatalarla tamamlandı",
    "Cancelled": "İptal edildi",
    "Failed": "Başarısız",
    "Verified": "Doğrulandı",
    "Mismatch": "Uyuşmazlık",
    "Incomplete": "Eksik",
    "Valid": "Geçerli",
    "Not signed": "İmzasız",
    "Modified after signing": "İmzadan sonra değiştirilmiş",
    "Untrusted": "Güvenilmeyen",
    "Invalid": "Geçersiz",
    "Unsupported": "Desteklenmiyor",
    "Not a PE file": "PE dosyası değil",
    "Rule matched": "Kural eşleşti",
    "No match": "Eşleşme yok",
    "Not scanned": "Taranmadı",
    "OK": "Tamam",
    "Skipped (link)": "Atlandı (bağlantı)",
    "Skipped (special)": "Atlandı (özel dosya)",
    # ------------------------------------------------ explanations (0.3.0)
    "Access time": "Erişim zamanı",
    "Inode change time": "Inode değişiklik zamanı",
    "Entry type": "Öğe türü",
    "Link target": "Bağlantı hedefi",
    "file": "dosya",
    "folder": "klasör",
    "symbolic link": "sembolik bağlantı",
    "special file": "özel dosya",
    "permission denied: the account running Asgard may not read it": (
        "erişim reddedildi: Asgard'ı çalıştıran hesabın okuma izni yok"
    ),
    "operation not permitted by the operating system": "işletim sistemi bu işleme izin vermedi",
    "the file disappeared while the scan was running": "dosya tarama sırasında ortadan kalktı",
    "the file is locked by another program": "dosya başka bir program tarafından kilitli",
    "input/output error: the disk or network share may be failing": (
        "giriş/çıkış hatası: disk veya ağ paylaşımı arızalı olabilir"
    ),
    "too many levels of symbolic links": "çok fazla iç içe sembolik bağlantı",
    "the path is too long": "yol çok uzun",
    "the file changed while it was being read": "dosya okunurken değişti",
    "it is no longer a regular file (replaced by a link or special file); not read": (
        "artık normal bir dosya değil (bağlantı veya özel dosyayla değiştirilmiş); okunmadı"
    ),
    "special file (device, pipe or socket); not read on purpose": (
        "özel dosya (aygıt, boru veya soket); bilerek okunmadı"
    ),
    "symbolic link skipped by the settings": "sembolik bağlantı ayarlar gereği atlandı",
    "not a Windows program file": "Windows program dosyası değil",
    "{count} bytes": "{count} bayt",
    "{sign}{count} bytes": "{sign}{count} bayt",
    "{seconds} s": "{seconds} sn",
    "({duration} earlier)": "({duration} önce)",
    "({duration} later)": "({duration} sonra)",
    "{days} days {hours} h": "{days} gün {hours} sa",
    "{hours} h {minutes} min": "{hours} sa {minutes} dk",
    "{minutes} min {seconds} s": "{minutes} dk {seconds} sn",
    "Content identical; only details changed: {fields}.": (
        "İçerik aynı; yalnızca şu bilgiler değişti: {fields}."
    ),
    "Something created, copied or extracted it after the baseline. Check whether that"
    " was expected (an update, an installer, a user). A renamed file shows up as one "
    "missing and one new file with the same hash.": (
        "Referanstan sonra bir şey bu öğeyi oluşturdu, kopyaladı veya arşivden çıkardı. "
        "Bunun beklenip beklenmediğini kontrol edin (güncelleme, kurulum programı, bir "
        "kullanıcı). Adı değiştirilen bir dosya, aynı özet değerine sahip bir eksik ve "
        "bir yeni dosya olarak görünür."
    ),
    "It was deleted, moved or renamed after the baseline. If a new file with the same"
    " hash appears in the list, it was most likely renamed or moved.": (
        "Referanstan sonra silindi, taşındı veya adı değiştirildi. Listede aynı özet "
        "değerine sahip yeni bir dosya varsa büyük olasılıkla adı değiştirilmiş ya da "
        "taşınmıştır."
    ),
    "The bytes are not the same as when the baseline was recorded. Even a one-"
    "character edit gives a completely different hash, so the hash alone does not say"
    " how much changed. Compare the size and the modified time to see when it "
    "happened, and check whether this file was supposed to change.": (
        "Dosyanın baytları referans kaydedildiği andakiyle aynı değil. Tek bir "
        "karakterlik değişiklik bile bambaşka bir özet değeri üretir; bu yüzden özet tek "
        "başına ne kadar değiştiğini söylemez. Ne zaman olduğunu görmek için boyutu ve "
        "değiştirilme zamanını karşılaştırın ve bu dosyanın değişmesinin beklenip "
        "beklenmediğini kontrol edin."
    ),
    "The data itself is unchanged (same hash). Only file-system details differ. "
    "Typical causes: the file was opened and saved without edits, copied, extracted "
    "from an archive, or its permissions or owner were changed.": (
        "Verinin kendisi değişmedi (özet aynı). Yalnızca dosya sistemi bilgileri farklı. "
        "Olağan nedenler: dosya açılıp değişiklik yapılmadan kaydedildi, kopyalandı, "
        "arşivden çıkarıldı ya da izinleri veya sahibi değiştirildi."
    ),
    "Nothing to do: this entry is exactly as recorded.": (
        "Yapılacak bir şey yok: bu öğe tam olarak kaydedildiği gibi."
    ),
    "Asgard could not read it, so it cannot say whether it changed. Such entries are "
    "never counted as unchanged. Fix the cause (permissions, a locked file, an "
    "unavailable drive) and compare again.": (
        "Asgard bu öğeyi okuyamadı, bu yüzden değişip değişmediğini söyleyemez. Böyle "
        "öğeler asla değişmemiş sayılmaz. Nedeni giderin (izinler, kilitli dosya, "
        "erişilemeyen sürücü) ve yeniden karşılaştırın."
    ),
    "Target processor": "Hedef işlemci",
    "Subsystem (window or console program)": "Alt sistem (pencereli veya konsol programı)",
    "Library (DLL)": "Kütüphane (DLL)",
    "Build time stamp": "Derleme zaman damgası",
    "Has a digital signature": "Dijital imzası var",
    "Exported functions": "Dışa açılan fonksiyonlar",
    "The file is signed, unchanged since signing, and the certificate chains to a "
    "trusted Microsoft root. This tells you who published it, not that it is safe.": (
        "Dosya imzalı, imzalandığından beri değişmemiş ve sertifika güvenilen bir "
        "Microsoft köküne bağlanıyor. Bu, dosyanın güvenli olduğunu değil, kimin "
        "yayımladığını gösterir."
    ),
    "There is no embedded signature. That is normal for many programs and for Windows"
    " system files that are signed through catalogs. The publisher cannot be "
    "confirmed.": (
        "Gömülü imza yok. Bu, birçok program ve katalogla imzalanan Windows sistem "
        "dosyaları için normaldir. Yayımcı doğrulanamaz."
    ),
    "The file was changed after it was signed: its content no longer matches the "
    "signature. Do not trust where this file came from.": (
        "Dosya imzalandıktan sonra değiştirilmiş: içeriği artık imzayla uyuşmuyor. "
        "Dosyanın kaynağına güvenmeyin."
    ),
    "The signature itself is intact, but the certificate does not lead to a trusted "
    "root, or it had expired when the file was signed without a time stamp.": (
        "İmzanın kendisi sağlam, ancak sertifika güvenilen bir köke bağlanmıyor ya da "
        "dosya zaman damgası olmadan imzalandığında sertifikanın süresi dolmuştu."
    ),
    "The signature data is damaged or malformed and could not be checked.": (
        "İmza verisi bozuk veya hatalı biçimde; denetlenemedi."
    ),
    "The signature uses a feature Asgard does not check yet. The result is unknown, not valid.": (
        "İmza, Asgard'ın henüz denetlemediği bir özellik kullanıyor. Sonuç geçerli değil,"
        " bilinmiyor."
    ),
    "This is not a Windows program file (EXE/DLL), so it cannot carry an Authenticode"
    " signature.": (
        "Bu bir Windows program dosyası (EXE/DLL) değil, bu yüzden Authenticode imzası taşıyamaz."
    ),
    "The file could not be read or checked.": "Dosya okunamadı veya denetlenemedi.",
    "At least one rule matched. Read the rule's description and the matched strings "
    "below to judge it: a match is a hint worth checking, not proof of malware.": (
        "En az bir kural eşleşti. Değerlendirmek için aşağıdaki kural açıklamasını ve "
        "eşleşen dizeleri okuyun: eşleşme incelenmeye değer bir ipucudur, zararlı yazılım"
        " kanıtı değildir."
    ),
    "None of the selected rules matched. This only means these rules found nothing; "
    "it does not prove the file is harmless.": (
        "Seçilen kuralların hiçbiri eşleşmedi. Bu yalnızca bu kuralların bir şey "
        "bulmadığı anlamına gelir; dosyanın zararsız olduğunu kanıtlamaz."
    ),
    "The file was not scanned (too large, a link or a special file), so nothing is "
    "known about it.": (
        "Dosya taranmadı (çok büyük, bağlantı veya özel dosya); bu yüzden hakkında bir "
        "şey bilinmiyor."
    ),
    "The file could not be read or the rules timed out on it.": (
        "Dosya okunamadı veya kurallar bu dosyada zaman aşımına uğradı."
    ),
    "The hashes taken before and after handling are identical (and the working copy, "
    "if made, matches too): the evidence was not changed while Asgard read it.": (
        "İşlemden önce ve sonra alınan özet değerleri aynı (çalışma kopyası yapıldıysa o "
        "da uyuşuyor): delil, Asgard okurken değişmedi."
    ),
    "A hash taken after handling, or the copy's hash, differs from the hash taken "
    "before. The evidence or the copy is not identical: record this and find out why "
    "before relying on the file.": (
        "İşlemden sonra alınan özet veya kopyanın özeti, önceki özetten farklı. Delil ya "
        "da kopya aynı değil: dosyaya güvenmeden önce bunu kayda geçirin ve nedenini "
        "araştırın."
    ),
    "One of the hash readings failed, so integrity could not be confirmed either way."
    " See the error under the reading that failed.": (
        "Özet okumalarından biri başarısız oldu, bu yüzden bütünlük ne doğrulanabildi ne "
        "de çürütülebildi. Başarısız okumanın altındaki hataya bakın."
    ),
    "modified: last time the content was written": "değiştirilme: içeriğin son yazıldığı an",
    "accessed: last read (often not updated by the system; unreliable)": (
        "erişim: son okunma (sistem çoğu zaman güncellemez; güvenilir değil)"
    ),
    "changed: last change of content or details such as permissions (Linux)": (
        "değişiklik: içeriğin veya izin gibi bilgilerin son değiştiği an (Linux)"
    ),
    "created: when the file was created on this file system": (
        "oluşturulma: dosyanın bu dosya sisteminde oluşturulduğu an"
    ),
    "The content looks like {mime}, which does not fit the extension '{extension}'. "
    "The file may have been renamed to hide what it is.": (
        "İçerik {mime} türünde görünüyor ve bu '{extension}' uzantısıyla uyuşmuyor. "
        "Dosyanın ne olduğunu gizlemek için adı değiştirilmiş olabilir."
    ),
    "{perm}: owner may {owner}; group may {group}; everyone else may {other}.": (
        "{perm}: sahip {owner}; grup {group}; diğer herkes {other} yetkisine sahip."
    ),
    "Content ({algorithm})": "İçerik ({algorithm})",
    "It could not be read {side}: {cause}.": "Okunamadı ({side}): {cause}.",
    "The two scans used different hash algorithms, so the contents cannot be "
    "compared. Scan again with the same algorithm as the baseline.": (
        "İki tarama farklı özet algoritmaları kullanmış, bu yüzden içerikler "
        "karşılaştırılamıyor. Referansla aynı algoritmayla yeniden tarayın."
    ),
    "The folder's contents could not be listed: {cause}.": (
        "Klasörün içeriği listelenemedi: {cause}."
    ),
    "Its parent folder {folder} could not be listed in one of the scans, so whether "
    "it exists there is unknown.": (
        "Üst klasörü {folder} taramalardan birinde listelenemedi, bu yüzden orada var "
        "olup olmadığı bilinmiyor."
    ),
    "New {kind}: it was not in the baseline.": "Yeni {kind}: referansta yoktu.",
    "Missing {kind}: it was in the baseline but is gone now.": (
        "Eksik {kind}: referansta vardı, şimdi yok."
    ),
    "Identical: content and compared details match the baseline.": (
        "Aynı: içerik ve karşılaştırılan bilgiler referansla uyuşuyor."
    ),
    "Type changed: was a {old}, now a {new}.": "Tür değişti: önce {old} idi, şimdi {new}.",
    "Content changed (same size, different bytes).": (
        "İçerik değişti (boyut aynı, baytlar farklı)."
    ),
    "Size changed.": "Boyut değişti.",
    "The link now points to a different target.": "Bağlantı artık başka bir hedefi gösteriyor.",
    "Version resource {key}: {old} → {new}": "Sürüm kaynağı {key}: {old} → {new}",
    "Section {name} has different content: {old} → {new}": (
        "{name} bölümünün içeriği farklı: {old} → {new}"
    ),
    "Library {dll}: {changes}.": "{dll} kütüphanesi: {changes}.",
    "Exported functions: {changes}.": "Dışa açılan fonksiyonlar: {changes}.",
    "unknown error": "bilinmeyen hata",
    "in both scans": "her iki taramada",
    "Content changed and the size changed by {delta}.": "İçerik değişti ve boyut {delta} değişti.",
    "Section {name} was added.": "{name} bölümü eklendi.",
    "Section {name} was removed.": "{name} bölümü kaldırıldı.",
    "Now uses the library {dll}.": "Artık {dll} kütüphanesini kullanıyor.",
    "No longer uses the library {dll}.": "Artık {dll} kütüphanesini kullanmıyor.",
    "A new build: the build time stamp or the version resource changed.": (
        "Yeni bir derleme: derleme zaman damgası veya sürüm kaynağı değişmiş."
    ),
    "Changed sections mean the program code or data differ (.text is usually code, "
    ".rdata/.data data, .rsrc icons and version information).": (
        "Değişen bölümler program kodunun veya verisinin farklı olduğunu gösterir (.text "
        "genellikle kod, .rdata/.data veri, .rsrc simgeler ve sürüm bilgisidir)."
    ),
    "The program now uses or offers different functions.": (
        "Program artık farklı fonksiyonlar kullanıyor veya sunuyor."
    ),
    "The signature appeared or disappeared between versions. A program that lost its "
    "signature deserves a closer look.": (
        "İmza sürümler arasında eklenmiş veya kaybolmuş. İmzasını kaybeden bir program "
        "daha yakından incelenmeyi hak eder."
    ),
    "nothing": "hiçbir şey",
    "when the baseline was recorded": "referans kaydedilirken",
    "in the current scan": "güncel taramada",
    "Size: {size}": "Boyut: {size}",
    "Modified time: {time}": "Değiştirilme zamanı: {time}",
    "Size in the baseline: {size}": "Referanstaki boyut: {size}",
    "Last modified time in the baseline: {time}": "Referanstaki son değiştirilme zamanı: {time}",
    "no longer calls {names}": "artık {names} çağırmıyor",
    "now also calls {names}": "artık {names} da çağırıyor",
    "removed {names}": "kaldırılan: {names}",
    "added {names}": "eklenen: {names}",
    "(none)": "(yok)",
    "read": "okuma",
    "write": "yazma",
    "run": "çalıştırma",
    "Clear results": "Sonuçları temizle",
    "Empties the result list, details and messages on this page. Recorded analyses "
    "stay in Analysis History.": (
        "Bu sayfadaki sonuç listesini, ayrıntıları ve mesajları boşaltır. Kayıtlı "
        "analizler Analiz Geçmişi'nde kalır."
    ),
    "Before and after hashes match: unchanged.": "Önceki ve sonraki özetler uyuşuyor: değişmedi.",
    "Hashes differ: the file or the copy is not identical.": (
        "Özetler farklı: dosya veya kopya aynı değil."
    ),
    "A reading failed: integrity not confirmed.": "Bir okuma başarısız: bütünlük doğrulanamadı.",
    "Summary": "Özet",
    "Hash checks": "Özet denetimleri",
    "What it means": "Ne anlama gelir",
    "Service note: {reason}": "Hizmet notu: {reason}",
    "Technical details": "Teknik ayrıntılar",
    "after": "sonra",
    "could not be read: {cause}": "okunamadı: {cause}",
    "modified: {time}": "değiştirilme: {time}",
    "accessed: {time}": "erişim: {time}",
    "working copy": "çalışma kopyası",
    "identical": "aynı",
    "DIFFERENT": "FARKLI",
    "Note: the access time changed while reading. This is done by the operating "
    "system and does not change the content.": (
        "Not: okuma sırasında erişim zamanı değişti. Bunu işletim sistemi yapar ve "
        "içeriği değiştirmez."
    ),
    "Warning: the modified time changed between the readings: something wrote to the "
    "file while it was being handled.": (
        "Uyarı: okumalar arasında değiştirilme zamanı değişti: dosya işlenirken bir şey ona yazdı."
    ),
    "before = {other}: {verdict}": "önce = {other}: {verdict}",
    "Explanation": "Açıklama",
    "What changed": "Neler değişti",
    "Not compared": "Karşılaştırılmayanlar",
    "{fields}: not available on one side (for example a scan made on another "
    "operating system), so not compared.": (
        "{fields}: bir tarafta mevcut değil (örneğin başka bir işletim sisteminde "
        "yapılmış tarama), bu yüzden karşılaştırılmadı."
    ),
    "permissions: {value}": "izinler: {value}",
    "A {mime} file of {size}.": "{size} boyutunda {mime} dosyası.",
    "Not fully read: {status}.": "Tam okunamadı: {status}.",
    "A {kind}.": "Bir {kind}.",
    "unknown type": "bilinmeyen tür",
    "Worth noting": "Dikkat çekenler",
    "Time stamps (UTC)": "Zaman damgaları (UTC)",
    "Access rights": "Erişim hakları",
    "Size: {value}": "Boyut: {value}",
    "Details": "Ayrıntılar",
    "Not available": "Kullanılamıyor",
    "The modified time is earlier than the creation time. This is normal for copied "
    "or extracted files (the copy keeps the old modified time) but can also mean the "
    "time stamps were altered.": (
        "Değiştirilme zamanı oluşturulma zamanından önce. Bu, kopyalanan veya arşivden "
        "çıkarılan dosyalarda normaldir (kopya eski değiştirilme zamanını korur), ancak "
        "zaman damgalarıyla oynandığını da gösterebilir."
    ),
    "Everyone on this computer may change this file.": (
        "Bu bilgisayardaki herkes bu dosyayı değiştirebilir."
    ),
    "The read-only flag is set: programs are asked not to change it.": (
        "Salt okunur bayrağı açık: programlardan dosyayı değiştirmemeleri istenir."
    ),
    "It is a Windows program with version information; see the company and product "
    "names below to check who made it.": (
        "Sürüm bilgisi olan bir Windows programı; kimin yaptığını görmek için aşağıdaki "
        "şirket ve ürün adlarına bakın."
    ),
    "Version information (PE)": "Sürüm bilgisi (PE)",
    "Hashes": "Özet değerleri",
    "{fields}: not provided by this operating system or file system.": (
        "{fields}: bu işletim sistemi veya dosya sistemi tarafından sağlanmıyor."
    ),
    "Signed and unchanged; publisher confirmed.": "İmzalı ve değişmemiş; yayımcı doğrulandı.",
    "No signature; publisher unknown.": "İmza yok; yayımcı bilinmiyor.",
    "Changed after signing!": "İmzadan sonra değiştirilmiş!",
    "Signed, but the certificate is not trusted.": "İmzalı, ancak sertifikaya güvenilmiyor.",
    "Signature damaged; cannot be checked.": "İmza bozuk; denetlenemiyor.",
    "Signature type not supported; result unknown.": "İmza türü desteklenmiyor; sonuç bilinmiyor.",
    "Not a program file.": "Program dosyası değil.",
    "Could not be read.": "Okunamadı.",
    "Who signed it": "Kim imzaladı",
    "The signer is the publisher named in the certificate; the issuer is the "
    "certificate authority that vouched for it.": (
        "İmzalayan, sertifikada adı geçen yayımcıdır; veren ise ona kefil olan sertifika "
        "otoritesidir."
    ),
    "Digital signature": "Dijital imza",
    "Program structure (PE)": "Program yapısı (PE)",
    "Program structure differences": "Program yapısı farkları",
    "{side}: {status} · signer {signer}": "{side}: {status} · imzalayan {signer}",
    "{side}: {kind} for {machine}, {subsystem}, file version {version}, {sections} "
    "sections, signature present: {signed}": (
        "{side}: {machine} için {kind}, {subsystem}, dosya sürümü {version}, {sections} "
        "bölüm, imza var: {signed}"
    ),
    "{side}: the program structure could not be read: {cause}": (
        "{side}: program yapısı okunamadı: {cause}"
    ),
    "What the rule looks for: {value}": "Kuralın aradığı: {value}",
    "Matched strings (the rule's pattern name, where in the file it was found, and "
    "how long the match is):": (
        "Eşleşen dizeler (kuraldaki desen adı, dosyada bulunduğu konum ve eşleşmenin uzunluğu):"
    ),
    "Still running (or Asgard was closed while it ran).": (
        "Hâlâ çalışıyor (veya Asgard çalışırken kapatıldı)."
    ),
    "Finished and every entry was read.": "Tamamlandı ve her öğe okundu.",
    "Finished, but some entries could not be read; they are listed as errors.": (
        "Tamamlandı, ancak bazı öğeler okunamadı; bunlar hata olarak listelenir."
    ),
    "Stopped by the user; the partial result was kept.": (
        "Kullanıcı tarafından durduruldu; yarım kalan sonuç saklandı."
    ),
    "Stopped by an error before it could finish.": "Bitmeden bir hata nedeniyle durdu.",
    "The record is sealed: its results can no longer be changed.": (
        "Kayıt mühürlü: sonuçları artık değiştirilemez."
    ),
    # -------------------------- revocation, risk assessment, folder monitoring
    "The signature is intact, but the certificate authority withdrew the certificate, for "
    "example because its key was stolen, and nothing proves that the file was signed "
    "before that. Do not trust this file.": (
        "İmza sağlam, ancak sertifika otoritesi sertifikayı iptal etmiş (örneğin anahtarı "
        "çalındığı için) ve dosyanın bundan önce imzalandığını gösteren bir kanıt yok. Bu "
        "dosyaya güvenmeyin."
    ),
    "Not checked.": "Denetlenmedi.",
    "The certificate authority has not withdrawn the certificates.": (
        "Sertifika otoritesi sertifikaları iptal etmemiş."
    ),
    "The certificate authority has withdrawn a certificate.": (
        "Sertifika otoritesi bir sertifikayı iptal etmiş."
    ),
    "No usable answer from the certificate authority (no internet connection?). The "
    "certificates may or may not have been withdrawn.": (
        "Sertifika otoritesinden kullanılabilir bir yanıt alınamadı (internet bağlantısı "
        "yok mu?). Sertifikalar iptal edilmiş olabilir de olmayabilir de."
    ),
    "There is a strong warning sign, or several at once. Do not open or run this file "
    "before you have found out why.": (
        "Güçlü bir uyarı işareti ya da aynı anda birden fazla uyarı var. Nedenini "
        "öğrenmeden bu dosyayı açmayın veya çalıştırmayın."
    ),
    "Something deserves a look. Check whether you expected this file here and in this form.": (
        "Bakılması gereken bir şey var. Bu dosyanın burada ve bu hâliyle bulunmasını "
        "bekleyip beklemediğinizi kontrol edin."
    ),
    "The checks that ran found nothing remarkable. That is not proof that the file is safe.": (
        "Yapılan denetimler dikkat çeken bir şey bulmadı. Bu, dosyanın güvenli olduğunu "
        "kanıtlamaz."
    ),
    "No level can be given: the file could not be read, a check failed, or none of the "
    "selected checks applies to it. Unknown does not mean harmless.": (
        "Düzey verilemiyor: dosya okunamadı, bir denetim başarısız oldu ya da seçilen "
        "denetimlerin hiçbiri bu dosyaya uygulanamıyor. Bilinmiyor, zararsız demek "
        "değildir."
    ),
    "The file could not be read.": "Dosya okunamadı.",
    "Signed, and unchanged since signing.": "İmzalı ve imzalandığından beri değişmemiş.",
    "A program without a signature: the publisher is unknown.": (
        "İmzasız bir program: yayımcısı bilinmiyor."
    ),
    "Changed after it was signed.": "İmzalandıktan sonra değiştirilmiş.",
    "Signed with a certificate that was withdrawn.": "İptal edilmiş bir sertifikayla imzalanmış.",
    "The signature is damaged.": "İmza bozuk.",
    "Asgard does not support this type of signature.": "Asgard bu imza türünü desteklemiyor.",
    "The signature could not be checked.": "İmza denetlenemedi.",
    "It could not be found out whether the certificate was withdrawn.": (
        "Sertifikanın iptal edilip edilmediği öğrenilemedi."
    ),
    "A YARA rule marked as severe matched.": "Ciddi olarak işaretlenmiş bir YARA kuralı eşleşti.",
    "A YARA rule matched.": "Bir YARA kuralı eşleşti.",
    "An informational YARA rule matched (no warning).": (
        "Bilgi amaçlı bir YARA kuralı eşleşti (uyarı değil)."
    ),
    "None of the YARA rules matched.": "YARA kurallarının hiçbiri eşleşmedi.",
    "Not scanned with YARA.": "YARA ile taranmadı.",
    "A program that changed since the baseline.": "Referanstan bu yana değişmiş bir program.",
    "Changed since the baseline.": "Referanstan bu yana değişmiş.",
    "New: not in the baseline.": "Yeni: referansta yok.",
    "Same content; only details such as time or permissions changed.": (
        "İçerik aynı; yalnızca zaman veya izin gibi bilgiler değişmiş."
    ),
    "Unchanged since the baseline.": "Referanstan bu yana değişmemiş.",
    "Could not be compared with the baseline.": "Referansla karşılaştırılamadı.",
    "strong warning": "güçlü uyarı",
    "warning": "uyarı",
    "hint": "ipucu",
    "not checked": "denetlenemedi",
    "no concern": "sorun yok",
    "{folder} is back in its recorded state.": "{folder} kaydedilen durumuna geri döndü.",
    "{folder}: {changes}.": "{folder}: {changes}.",
    "{folder} cannot be read. It may have been deleted, moved or unplugged.": (
        "{folder} okunamıyor. Silinmiş, taşınmış ya da sürücüsü çıkarılmış olabilir."
    ),
    "{folder} could not be checked. See the Folder Monitoring page.": (
        "{folder} denetlenemedi. Klasör İzleme sayfasına bakın."
    ),
    "{count} modified": "{count} değişti",
    "{count} deleted": "{count} silindi",
    "{count} added": "{count} eklendi",
    "{count} unreadable": "{count} okunamadı",
    "Risk Assessment": "Risk Değerlendirme",
    "Folder Monitoring": "Klasör İzleme",
    "Open Asgard": "Asgard'ı aç",
    "Quit": "Çık",
    "Asgard is watching {count} folder(s). If you quit, nobody checks them until you open "
    "Asgard again.": (
        "Asgard {count} klasörü izliyor. Çıkarsanız Asgard'ı yeniden açana kadar bu "
        "klasörler denetlenmez."
    ),
    "Keep watching in the background": "Arka planda izlemeyi sürdür",
    "Watching {count} folder(s)": "{count} klasör izleniyor",
    "Folder unchanged again": "Klasör eski hâline döndü",
    "One risk level per file: low, medium or high.": (
        "Her dosyaya tek risk düzeyi: düşük, orta veya yüksek."
    ),
    "Watch folders and be told when files change.": (
        "Klasörleri izleyin, dosyalar değişince haberiniz olsun."
    ),
    "Risk assessment": "Risk değerlendirme",
    "Asgard records the folder now and compares its content at every interval, as long as "
    "Asgard is open. You are told about modified, deleted and new files once, not at every"
    " check. Changes of only time stamps or permissions are not reported here.": (
        "Asgard klasörün şu anki durumunu kaydeder ve açık olduğu sürece içeriğini her "
        "aralıkta karşılaştırır. Değişen, silinen ve yeni dosyalar her denetimde değil, bir"
        " kez bildirilir. Yalnızca zaman damgası veya izin değişiklikleri burada "
        "bildirilmez."
    ),
    "Every {count} hours": "{count} saatte bir",
    "Every minute": "Dakikada bir",
    "Every {count} minutes": "{count} dakikada bir",
    "Every hour": "Saatte bir",
    "Once a day": "Günde bir",
    "Watch a folder": "Klasör izle",
    "Folder to watch": "İzlenecek klasör",
    "Start watching": "İzlemeye başla",
    "Check now": "Şimdi denetle",
    "Accept changes": "Değişiklikleri kabul et",
    "Records the folder as it is now; from then on only new changes are reported.": (
        "Klasörün şu anki hâlini kaydeder; bundan sonra yalnızca yeni değişiklikler bildirilir."
    ),
    "Pause": "Duraklat",
    "Stop watching": "İzlemeyi bırak",
    "Recorded analyses stay in Analysis History.": "Kayıtlı analizler Analiz Geçmişi'nde kalır.",
    "Select a folder to see what changed in it.": (
        "İçinde neyin değiştiğini görmek için bir klasör seçin."
    ),
    "Folder: {value}": "Klasör: {value}",
    "Watched since: {value} UTC": "İzlenme başlangıcı: {value} UTC",
    "Recording the folder": "Klasör kaydediliyor",
    "Resume": "Sürdür",
    "Problem": "Sorun",
    "Different from the recorded state": "Kaydedilen durumdan farklı olanlar",
    "What to do": "Ne yapmalı",
    "Choose a folder first.": "Önce bir klasör seçin.",
    "Folder": "Klasör",
    "Changes": "Değişiklikler",
    "Interval": "Aralık",
    "Last check (UTC)": "Son denetim (UTC)",
    "If you expected these changes, press 'Accept changes'. If not, open the analysis {id}"
    " in Analysis History or create a report from it.": (
        "Bu değişiklikleri bekliyorduysanız 'Değişiklikleri kabul et'e basın. "
        "Beklemiyorduysanız Analiz Geçmişi'nde {id} kimlikli analizi açın veya ondan rapor "
        "oluşturun."
    ),
    "No differences from the recorded state.": "Kaydedilen durumdan farkı yok.",
    "Cancelled; the folder is not watched.": "İptal edildi; klasör izlenmiyor.",
    "The folder is watched now, except {count} entries that cannot be read.": (
        "Klasör artık izleniyor; okunamayan {count} öğe izlenmiyor."
    ),
    "The folder is watched now.": "Klasör artık izleniyor.",
    "Changes accepted; the present state is the new normal.": (
        "Değişiklikler kabul edildi; karşılaştırma artık şu anki duruma göre yapılacak."
    ),
    "Checks chosen folders at regular intervals and tells you when files change.": (
        "Seçtiğiniz klasörleri düzenli aralıklarla denetler, dosyalar değişince haber verir."
    ),
    "Signatures of programs are always checked; rules and a baseline add more. High: one "
    "strong warning sign or two warnings. Medium: one warning or two hints. Low: nothing "
    "remarkable found, which is not proof that a file is safe.": (
        "Programların imzaları her zaman denetlenir; kurallar ve referans daha fazlasını "
        "ekler. Yüksek: bir güçlü uyarı veya iki uyarı. Orta: bir uyarı veya iki ipucu. "
        "Düşük: dikkat çeken bir şey bulunmadı; bu, dosyanın güvenli olduğunu kanıtlamaz."
    ),
    "Risk level: {value}": "Risk düzeyi: {value}",
    "Why": "Neden",
    "{count} files: {high} high, {medium} medium, {low} low, {unknown} unknown.": (
        "{count} dosya: {high} yüksek, {medium} orta, {low} düşük, {unknown} bilinmiyor."
    ),
    "Assess files": "Dosyaları değerlendir",
    "File or folder to assess": "Değerlendirilecek dosya veya klasör",
    "Optional: rule file (.yar/.yara) or folder of rules": (
        "İsteğe bağlı: kural dosyası (.yar/.yara) veya kural klasörü"
    ),
    "YARA rules": "YARA kuralları",
    "Compare with": "Karşılaştır",
    "Assess": "Değerlendir",
    "Select a file to see why it got its level.": (
        "Bir dosyanın neden bu düzeyi aldığını görmek için dosyayı seçin."
    ),
    "No comparison": "Karşılaştırma yok",
    "Assessing files": "Dosyalar değerlendiriliyor",
    "None of the selected checks applies to this file.": (
        "Seçilen denetimlerin hiçbiri bu dosyaya uygulanamıyor."
    ),
    "Assessment cancelled; no results to show.": (
        "Değerlendirme iptal edildi; gösterilecek sonuç yok."
    ),
    "No files were found.": "Dosya bulunamadı.",
    "{count} entries of the baseline are missing: {names}": (
        "Referanstaki {count} öğe artık yok: {names}"
    ),
    "Risk": "Risk",
    "Reasons": "Nedenler",
    "One level per file (low, medium, high) from signature, YARA and change results.": (
        "İmza, YARA ve değişiklik sonuçlarından her dosya için tek düzey (düşük, orta, yüksek)."
    ),
    "Embedded Authenticode signatures are verified by Asgard itself, the same way on "
    "Windows and every Linux, against Microsoft's root list (mscerts). Catalog-signed "
    "Windows system files show as 'not signed'. Only the first signature is verified "
    "(nested ones are counted). Unimplemented formats show as 'unsupported', never as "
    "valid. 'Not signed' is an observation, not a verdict.": (
        "Gömülü Authenticode imzaları, Windows'ta ve her Linux'ta aynı şekilde, Microsoft "
        "kök listesine (mscerts) göre Asgard'ın kendisi tarafından doğrulanır. Katalogla "
        "imzalanmış Windows sistem dosyaları 'imzasız' görünür. Yalnızca ilk imza "
        "doğrulanır (iç içe imzalar sayılır). Desteklenmeyen biçimler asla geçerli değil, "
        "'desteklenmiyor' olarak gösterilir. 'İmzasız' bir hüküm değil, gözlemdir."
    ),
    "Signed with a withdrawn certificate!": "İptal edilmiş bir sertifikayla imzalı!",
    "Also ask online whether the certificates were withdrawn (revoked)": (
        "Sertifikaların iptal edilip edilmediğini internetten de sor"
    ),
    "Needs an internet connection. Asgard asks the certificate authority named in the "
    "certificate, so the authority sees which certificate is being checked. Files are "
    "never sent.": (
        "İnternet bağlantısı gerekir. Asgard, sertifikada adı geçen sertifika otoritesine "
        "sorar; otorite hangi sertifikanın denetlendiğini görür. Dosyalar asla gönderilmez."
    ),
    "Withdrawn certificates (revocation)": "Sertifika iptali",
    "For {count} of them the certificate authority gave no usable answer about withdrawn "
    "certificates.": (
        "{count} dosya için sertifika otoritesinden iptal durumuna ilişkin kullanılabilir "
        "bir yanıt alınamadı."
    ),
    "Revoked certificate": "Sertifikası iptal edilmiş",
    "Low": "Düşük",
    "Medium": "Orta",
    "High": "Yüksek",
    "Unknown": "Bilinmiyor",
    "Watching": "İzleniyor",
    "Checking…": "Denetleniyor…",
    "Changes found": "Değişiklik var",
    "Folder not reachable": "Klasöre erişilemiyor",
    "Paused": "Duraklatıldı",
}
