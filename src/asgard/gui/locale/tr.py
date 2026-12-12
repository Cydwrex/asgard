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
    "size: {size} bytes": "boyut: {size} bayt",
    "Working copy": "Çalışma kopyası",
    "Source": "Kaynak",
    "Result": "Sonuç",
    "Hash before": "Önceki özet",
    "Hash after": "Sonraki özet",
    "Reason": "Gerekçe",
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
    "Differences:": "Farklar:",
    "Not compared (unsupported on one side): {fields}": (
        "Karşılaştırılmadı (bir tarafta desteklenmiyor): {fields}"
    ),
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
    "Note": "Not",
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
    "Size: {value} bytes": "Boyut: {value} bayt",
    "MIME type: {value} (detected by {source})": "MIME türü: {value} (tespit eden: {source})",
    "Timestamps (UTC):": "Zaman damgaları (UTC):",
    "Permissions: {value}": "İzinler: {value}",
    "Owner: {value}": "Sahip: {value}",
    "Group: {value}": "Grup: {value}",
    "Read-only: {value}": "Salt okunur: {value}",
    "yes": "evet",
    "no": "hayır",
    "Symlink target: {value}": "Sembolik bağlantı hedefi: {value}",
    "Version information (PE):": "Sürüm bilgisi (PE):",
    "Not available on this platform: {fields}": "Bu platformda kullanılamıyor: {fields}",
    "Analyse": "Analiz et",
    "Select a row for full details.": "Tüm ayrıntılar için bir satır seçin.",
    "Analysing metadata": "Üstveri analiz ediliyor",
    "Hashes:": "Özet değerleri:",
    "Notes:": "Notlar:",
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
    "Embedded Authenticode signatures are verified by Asgard itself, the same way on "
    "Windows and every Linux, against Microsoft's root list (mscerts). Catalog-signed "
    "Windows system files show as 'not signed'. Revocation (CRL/OCSP) is not checked, and "
    "only the first signature is verified (nested ones are counted). Unimplemented formats "
    "show as 'unsupported', never as valid. 'Not signed' is an observation, not a verdict.": (
        "Gömülü Authenticode imzaları, Windows'ta ve her Linux'ta aynı şekilde, Microsoft "
        "kök listesine (mscerts) göre Asgard'ın kendisi tarafından doğrulanır. Katalogla "
        "imzalanmış Windows sistem dosyaları 'imzasız' görünür. İptal durumu (CRL/OCSP) "
        "denetlenmez ve yalnızca ilk imza doğrulanır (iç içe imzalar sayılır). Desteklenmeyen "
        "biçimler asla geçerli değil, 'desteklenmiyor' olarak gösterilir. 'İmzasız' bir "
        "hüküm değil, gözlemdir."
    ),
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
    "old": "eski",
    "new": "yeni",
    "Choose both the old and the new version.": "Hem eski hem yeni sürümü seçin.",
    "Comparison cancelled; partial runs recorded.": (
        "Karşılaştırma iptal edildi; yarım kalan analizler kaydedildi."
    ),
    "{count} entries could not be read or parsed.": "{count} öğe okunamadı veya çözümlenemedi.",
    "PE differences:": "PE farkları:",
    "Files:": "Dosyalar:",
    "Signature ({side}): {status} · signer {signer}": (
        "İmza ({side}): {status} · imzalayan {signer}"
    ),
    "(unavailable)": "(kullanılamıyor)",
    "PE changes": "PE değişiklikleri",
    "Signature (new)": "İmza (yeni)",
    "PE ({side}): {machine}, {subsystem}, {kind}, file version {version}, {sections} "
    "sections, signature present: {signed}": (
        "PE ({side}): {machine}, {subsystem}, {kind}, dosya sürümü {version}, {sections} "
        "bölüm, imza var: {signed}"
    ),
    "PE analysis ({side}) failed: {code} {message}": (
        "PE analizi ({side}) başarısız: {code} {message}"
    ),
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
}
