# Asgard Kullanım Kılavuzu

*Dijital Adli Bilişim ve Yazılım Bütünlüğü Analizcisi · sürüm 0.4.0*

Bu kılavuz, Asgard'ın sekiz modülünün nasıl kullanılacağını ve sonuçlarının
nasıl okunacağını örneklerle anlatır. Örneklerdeki çıktılar uygulamanın Türkçe
arayüzünden alınmıştır; özet değerleri (hash) kısaltılmıştır.

> Asgard eğitim ve laboratuvar kullanımı için tasarlanmıştır. Ürettiği sonuçlar
> **teknik gözlemlerdir, tek başına hukuki kanıt değildir.**

---

## İçindekiler

1. Kurulum ve ilk açılış
2. Arayüz turu
3. Temel kavramlar
4. Dosya Bütünlüğü (Modül A)
5. Yazılım Karşılaştırma (Modül B)
6. Delil Analizi (Modül C)
7. Dijital İmza (Modül D)
8. Üstveri Analizi (Modül E)
9. YARA Tarayıcı (Modül F)
10. Risk Değerlendirme (Modül G)
11. Klasör İzleme (Modül H)
12. Analiz Geçmişi ve veritabanı doğrulama
13. Raporlar
14. Ayarlar
15. Sık sorulan sorular ve sorun giderme
16. Sözlük

---

## 1. Kurulum ve ilk açılış

GitHub'daki *Releases* sayfasında her sistem için iki seçenek vardır: kolay kurulum
için **kurulum dosyası** ve kurulum yapmadan çalıştırmak için **arşiv**.

| Sistem | Kurulum dosyası (önerilen) | Arşiv (kurulumsuz) |
|---|---|---|
| Windows 10/11 (64 bit) | `asgard-setup-windows-x64.exe` | `asgard-windows-x64.zip` |
| Ubuntu 24.04+ / Debian 13+ | `asgard-linux-amd64.deb` | `asgard-linux-x86_64.tar.gz` |

**Windows 10/11, kurulum dosyasıyla**

1. `asgard-setup-windows-x64.exe` dosyasını indirip çalıştırın.
2. Windows SmartScreen "Windows bilgisayarınızı korudu" derse **Ek bilgi → Yine de
   çalıştır** seçin. (Uygulama ticari bir kod imzalama sertifikasıyla imzalı değildir.)
3. Kurulum **yalnızca benim için** (yönetici izni gerekmez) veya **tüm kullanıcılar
   için** yapılabilir. İsterseniz masaüstü kısayolu da oluşturulur.
4. Başlat menüsünde *Asgard*, *Asgard Kullanım Kılavuzu* ve *Asgard kurulum denetimi*
   kısayolları bulunur. Kaldırmak için: **Ayarlar → Uygulamalar → Asgard → Kaldır**.

**Windows, zip arşiviyle (kurulumsuz)**

1. `asgard-windows-x64.zip` dosyasına sağ tıklayıp **Tümünü ayıkla** deyin.
2. Klasördeki `asgard.exe` dosyasını çalıştırın.

**Ubuntu / Debian, .deb paketiyle**

```
sudo apt install ./asgard-linux-amd64.deb
```

Gerekli sistem kütüphaneleri otomatik kurulur. Asgard uygulama menüsünde görünür;
terminalden `asgard` komutuyla da açılır. Kaldırmak için `sudo apt remove asgard`.

**Diğer Linux dağıtımları (x86-64, glibc 2.39 ve üzeri), arşivle**

```
tar -xzf asgard-linux-x86_64.tar.gz
./asgard/asgard
```

Kaldırma işlemi analiz veritabanınızı ve ayarlarınızı **silmez**; bunlar kullanıcı
klasörünüzde durur, çünkü delil kayıtları içerebilir.

**İndirilen dosyayı doğrulama (önerilir).** Aynı sayfadaki `SHA256SUMS.txt`,
paketlerin SHA-256 değerlerini içerir. Windows'ta PowerShell ile:

```
Get-FileHash .\asgard-setup-windows-x64.exe -Algorithm SHA256
```

Çıkan değer `SHA256SUMS.txt` içindekiyle aynıysa dosya indirilirken bozulmamıştır.

**Kurulumun çalıştığını denetleme.** Windows'ta Başlat menüsündeki *Asgard kurulum
denetimi* kısayolu (veya `asgard-cli.exe --self-check`), Linux'ta `asgard --self-check`
(arşivde `./asgard/asgard --self-check`) komutu tüm modülleri geçici bir klasörde
dener ve sonunda `Self-check passed.` yazar.

**Dil seçimi.** Sağ üstteki **Ayarlar** (dişli) → **Genel** sekmesi → **Dil**:
*Türkçe* seçip **Ayarları kaydet** deyin. Pencere yeni dilde yeniden açılır.

---

## 2. Arayüz turu

| Bölge | Ne işe yarar |
|---|---|
| **Sol menü** | Gösterge Paneli, *ANALİZ* başlığı altındaki sekiz modül, *KAYITLAR* altında Analiz Geçmişi ve Raporlar. |
| **Sağ üst** | **Hakkında** ve **Ayarlar** (dişli simgesi). |
| **Gösterge Paneli** | Hızlı işlem düğmeleri, toplam sayılar, A–H modül kartları, son karşılaştırma grafiği ve son analizler. |
| **Sonuçları temizle** | Her analiz sayfasının sağ üstündedir. Ekrandaki tabloyu, ayrıntıları ve mesajları boşaltır. **Kayıtlı analizler silinmez**; Analiz Geçmişi'nden her zaman yeniden açılabilir. |
| **Alt durum çubuğu** | Çalışan iş, veritabanı dosyası, YARA'nın kurulu olup olmadığı ve veritabanı bütünlük durumu. |

Her analiz sayfası aynı düzendedir: üstte giriş alanları ve başlat düğmesi, ortada
sonuç tablosu, sağda seçilen satırın **ayrıntı paneli**. Ayrıntı paneli her zaman
şu bölümlerle başlar:

- **■ Özet** – sonucun tek cümlelik açıklaması,
- **■ Neler değişti** – önceki → sonraki değerler, farkıyla birlikte,
- **■ Ne anlama gelir** – sonucun yorumu ve neyin kontrol edilmesi gerektiği,
- **■ Teknik ayrıntılar** – özet değerlerinin tamamı ve ham kayıt.

Tablodaki **Açıklama** sütunu, Özet cümlesinin kısa hâlidir.

Asgard analiz ettiği dosyaları **yalnızca okur**; hiçbir dosyayı değiştirmez, taşımaz
veya silmez.

---

## 3. Temel kavramlar

**Özet değeri (hash).** Bir dosyanın içeriğinden hesaplanan parmak izidir. Asgard
varsayılan olarak SHA-256 ve SHA-512 kullanır. İçerikte tek bir bayt değişse bile
özet tamamen farklı çıkar; özetler aynıysa içerik aynıdır.

**Referans (baseline).** Bir klasörün belirli bir andaki durumunun kaydıdır:
her dosyanın özeti, boyutu, zamanları ve izinleri. Sonraki taramalar bu kayıtla
karşılaştırılır.

**Üstveri (metadata).** Dosyanın içeriği dışındaki bilgileri: boyut, değiştirilme
ve oluşturulma zamanı, izinler, sahip. Üstveri değişebilir ama içerik aynı kalabilir.

**Mühür.** Her analiz bittiğinde sonuçlarının özeti alınır ve kayıt mühürlenir.
Mühürlü bir analizin sonuçları veritabanında değiştirilirse doğrulama bunu yakalar.

**Denetim izi.** Asgard'ın yaptığı her işlem zincirleme bir kayda yazılır. Her
kayıt bir öncekinin özetini içerdiği için aradan bir kayıt silinirse ya da
değiştirilirse zincir kırılır.

---

## 4. Dosya Bütünlüğü (Modül A)

**Ne işe yarar?** Bir klasörde neyin eklendiğini, silindiğini, içeriğinin veya
üstverisinin değiştiğini bulur. Örneğin bir programın kurulu klasörünü, bir
yapılandırma klasörünü ya da teslim edilen bir proje klasörünü izlemek için.

**Adım adım**

1. **Referans oluştur** kartında *Konum* olarak klasörü seçin, *Ad* verin
   (ör. `guncelleme-oncesi`) ve **Referans oluştur**'a basın.
2. Zaman geçtikten (ya da bir güncelleme yaptıktan) sonra **Referansla karşılaştır**
   kartında referansı seçin. *Konum*u boş bırakırsanız aynı klasör yeniden taranır.
3. **Karşılaştır**'a basın. Tablodaki renkli düğmeler sonuçları türe göre süzer;
   *Yola göre süz* kutusu dosya adına göre arar.

**Sonuç türleri**

| Sonuç | Anlamı | Ne yapmalı |
|---|---|---|
| **+ Eklendi** | Referansta yoktu, şimdi var. | Beklenen bir ekleme mi (güncelleme, kurulum, kullanıcı)? |
| **− Silindi** | Referansta vardı, şimdi yok. | Aynı özete sahip yeni bir dosya varsa ad değişikliği ya da taşımadır. |
| **Değişti** | İçerik (özet) farklı. | Bu dosyanın değişmesi bekleniyor muydu? Değiştirilme zamanına bakın. |
| **◆ Üstveri Değişti** | İçerik aynı, yalnızca zaman/izin/sahip farklı. | Genellikle zararsız (kaydetme, kopyalama, izin değişikliği). |
| **✓ Değişmedi** | İçerik ve bilgiler aynı. | Bir şey yapmaya gerek yok. |
| **! Hata** | Okunamadı; değişip değişmediği bilinmiyor. | Nedeni giderip yeniden karşılaştırın. Asla "değişmedi" sayılmaz. |

**Örnek 1 – içeriği değişen dosya**

```
Yol: config.ini
Sonuç: Değişti

■ Özet
İçerik değişti ve boyut +7 bayt değişti.

■ Neler değişti
• İçerik (SHA-256): 7ed957d4…672005c8 → 361fff35…f1677535
• Boyut: 7 bayt → 14 bayt (+7 bayt)
• Değiştirilme zamanı: 2026-12-12 21:43:46 UTC → 2026-12-12 21:43:47 UTC (1 sn sonra)
```

*Nasıl okunur?* Dosyaya 7 bayt eklenmiş ve içerik değişmiş. Değiştirilme zamanı,
değişikliğin ne zaman yapıldığını gösterir. Yapılandırma dosyası beklenmedik
şekilde değiştiyse kimin değiştirdiğini araştırmak gerekir.

**Örnek 2 – yalnızca izinleri değişen dosya**

```
Yol: fatura.pdf
Sonuç: ◆ Üstveri Değişti

■ Özet
İçerik aynı; yalnızca şu bilgiler değişti: İzinler.

■ Neler değişti
• İzinler: rw-r--r-- (644) → rw-rw-rw- (666)
```

*Nasıl okunur?* PDF'in içeriği aynı, ancak artık herkes dosyaya yazabilir
(`rw-rw-rw-`). İçerik güvende; erişim izni gevşetilmiş.

**Örnek 3 – silinen ve eklenen dosyalar**

```
Yol: silinecek.txt     Sonuç: − Silindi
■ Özet  Eksik dosya: referansta vardı, şimdi yok.

Yol: yeni.exe          Sonuç: + Eklendi
■ Özet  Yeni dosya: referansta yoktu.
```

*İpucu:* Silinen dosyanın özeti eklenen bir dosyanınkiyle aynıysa (Teknik ayrıntılar
bölümünde karşılaştırın) dosyanın adı değiştirilmiş demektir.

**Örnek 4 – okunamayan dosya**

```
Sonuç: ! Hata
■ Özet
Okunamadı (güncel taramada): erişim reddedildi: Asgard'ı çalıştıran hesabın okuma izni yok [OS_EACCES].
```

*Ne yapmalı?* Asgard'ı dosyayı okuyabilen bir hesapla çalıştırın veya dosyayı
kullanan programı kapatın, sonra yeniden karşılaştırın.

**Bilmeniz gerekenler**

- FAT/exFAT biçimli USB belleklerde zamanlar 2 saniyelik adımlarla saklanır.
  Gereksiz "Üstveri Değişti" sonuçlarını önlemek için **Ayarlar → Karşılaştırma →
  Zaman toleransı**'nı 2000 ms yapın.
- Windows'ta alınan bir referans Linux'ta karşılaştırılırsa, bir sistemde olmayan
  bilgiler (ör. POSIX izinleri) karşılaştırılmaz ve **Karşılaştırılmayanlar**
  bölümünde listelenir.

---

## 5. Yazılım Karşılaştırma (Modül B)

**Ne işe yarar?** Bir uygulamanın iki sürümünü (iki klasör) dosya dosya karşılaştırır.
EXE/DLL dosyalarında ayrıca program yapısını (PE) ve sürüm bilgisini karşılaştırır,
isteğe bağlı olarak dijital imzaları denetler.

**Adım adım**

1. *Eski sürümün klasörü* ve *Yeni sürümün klasörü*nü seçin, isterseniz etiket
   verin (ör. `1.0` ve `1.1`).
2. İmzaları da görmek için *EXE/DLL dosyalarının Authenticode imzalarını denetle*
   kutusunu işaretli bırakın.
3. **Sürümleri karşılaştır**'a basın.

Tablodaki *PE değişiklikleri* sütunu, program yapısında kaç fark bulunduğunu
gösterir. Bir satır seçince ayrıntılar şöyle görünür:

```
■ Program yapısı (PE)
Eski sürüm: AMD64 için EXE, WINDOWS_GUI, dosya sürümü 1.0.0, 5 bölüm, imza var: evet
Yeni sürüm: AMD64 için EXE, WINDOWS_GUI, dosya sürümü 1.1.0, 5 bölüm, imza var: hayır

■ Program yapısı farkları
• Sürüm kaynağı FileVersion: 1.0.0 → 1.1.0
• .text bölümünün içeriği farklı: 81920 bytes 3f2a9c… → 82432 bytes 9b1c04…
• ws2_32.dll kütüphanesi: artık connect da çağırıyor.
• Dijital imzası var: evet → hayır

Yeni bir derleme: derleme zaman damgası veya sürüm kaynağı değişmiş.
Değişen bölümler program kodunun veya verisinin farklı olduğunu gösterir …
İmza sürümler arasında eklenmiş veya kaybolmuş. İmzasını kaybeden bir program daha yakından incelenmeyi hak eder.
```

*Nasıl okunur?* Sürüm numarası arttığına göre bu beklenen bir güncellemedir; kod
bölümü (`.text`) değişmiştir. Ancak yeni sürüm **ağ fonksiyonu** (`connect`)
kullanmaya başlamış ve **imzasını kaybetmiştir**. Resmî bir güncellemede imzanın
kaybolması olağan değildir; dosyanın kaynağı doğrulanmalıdır.

| PE alanı | Anlamı |
|---|---|
| Hedef işlemci | Programın derlendiği işlemci (AMD64, I386, ARM64). |
| Alt sistem | Pencereli (GUI) veya konsol programı. |
| Derleme zaman damgası | Derleyicinin yazdığı tarih; yeni derlemede değişir. |
| Bölümler | `.text` kod, `.data`/`.rdata` veri, `.rsrc` simge ve sürüm bilgisi. |
| Kütüphaneler / fonksiyonlar | Programın kullandığı sistem fonksiyonları; yeni bir ağ veya şifreleme fonksiyonu dikkat çekicidir. |

---

## 6. Delil Analizi (Modül C)

**Ne işe yarar?** Delil dosyalarını işlemeden **önce** ve **sonra** özetler; ikisi
aynı mı diye bakar. İsteğe bağlı olarak doğrulanmış bir **çalışma kopyası** oluşturur.
Her şey bir gözetim kaydına (denetim izi) yazılır.

**Adım adım**

1. **Dosya ekle…** veya **Klasör ekle…** ile delilleri listeye ekleyin.
2. İsterseniz *Dosya etiketi* girin (ör. `DOSYA-2026-014`).
3. **Yerinde analiz et (salt okunur)** ya da **Doğrulanmış çalışma kopyasını şuraya
   oluştur** seçeneğini seçin. Kopya klasörü delilin içinde olamaz.
4. **Özetle ve doğrula**'ya basın.
5. Aylar sonra aynı delilin değişmediğini göstermek için **Önceki delili yeniden
   doğrula** kartından eski analizi seçip **Yeniden doğrula**'ya basın.

**Sonuçlar**

| Sonuç | Anlamı |
|---|---|
| **Doğrulandı** | Önceki ve sonraki özetler (ve varsa kopya) aynı: delil değişmedi. |
| **Uyuşmazlık** | Özetlerden biri farklı: delil veya kopya aynı değil. Kayda geçirip nedenini araştırın. |
| **Eksik** | Okumalardan biri başarısız; bütünlük doğrulanamadı. |

**Örnek**

```
Kaynak: /vaka/kanit.jpg
Sonuç: Doğrulandı

■ Özet
Önceki ve sonraki özetler uyuşuyor: değişmedi.

■ Özet denetimleri
✓ SHA-256: önce = sonra: aynı
✓ SHA-512: önce = sonra: aynı
```

Okuma sırasında **erişim zamanı** değişirse ayrıntılarda bir *Not* görünür: bu,
işletim sisteminin davranışıdır ve içeriği değiştirmez. **Değiştirilme zamanı**
değişirse *Uyarı* görünür: dosya işlenirken bir şey ona yazmıştır.

> Gerçek delillerde donanımsal yazma engelleyici, salt okunur bağlama veya imaj
> kopyası kullanın. Asgard dosyaları salt okunur açsa da işletim sistemi erişim
> zamanını güncelleyebilir.

---

## 7. Dijital İmza (Modül D)

**Ne işe yarar?** EXE ve DLL dosyalarındaki Authenticode imzasını denetler: dosya
imzalı mı, imzadan sonra değiştirilmiş mi, kim imzalamış, sertifika güvenilir mi.

**Adım adım:** bir EXE/DLL dosyası ya da bu dosyaları içeren bir klasör seçip
**İmzaları denetle**'ye basın.

| Durum | Anlamı | Ne yapmalı |
|---|---|---|
| **✓ Geçerli** | İmzalı, değişmemiş, sertifika güvenilen köke bağlı. | Yayımcı doğrulandı. Bu "güvenli" demek değildir, yalnızca kimin yaptığını gösterir. |
| **○ İmzasız** | Gömülü imza yok. | Birçok program ve katalogla imzalı Windows dosyaları için normal. Yayımcı bilinmiyor. |
| **İmzadan sonra değiştirilmiş** | İçerik imzayla uyuşmuyor. | Dosyaya güvenmeyin; kaynağını araştırın. |
| **! Güvenilmeyen** | İmza sağlam ama sertifika güvenilen köke bağlanmıyor veya süresi dolmuş. | Yayımcıyı başka yoldan doğrulayın. |
| **Sertifikası iptal edilmiş** | Sertifika otoritesi sertifikayı iptal etmiş (yalnızca internetten sorulursa). | Dosyaya güvenmeyin. |
| **Geçersiz** | İmza verisi bozuk. | Dosya hasarlı veya kurcalanmış olabilir. |
| **? Desteklenmiyor** | Asgard'ın henüz denetlemediği bir imza özelliği. | Sonuç bilinmiyor, geçerli sayılmaz. |

**Örnek ayrıntı**

```
Dosya: setup.exe
Durum: ✓ Geçerli

■ Ne anlama gelir
Dosya imzalı, imzalandığından beri değişmemiş ve sertifika güvenilen bir Microsoft
köküne bağlanıyor. Bu, dosyanın güvenli olduğunu değil, kimin yayımladığını gösterir.

■ Kim imzaladı
İmzalayan: CN=Örnek Yazılım A.Ş., O=Örnek Yazılım A.Ş., C=TR
Veren: CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1, …
```

**Sertifika iptali.** Bir sertifika otoritesi, örneğin anahtarı çalınan bir sertifikayı
süresi dolmadan iptal edebilir. *Sertifikaların iptal edilip edilmediğini internetten de
sor* kutusunu işaretlerseniz Asgard bunu otoritenin sunucusuna (OCSP, olmazsa CRL) sorar:

- Kutu her zaman kapalı başlar; işaretlemezseniz Asgard internete bağlanmaz.
- Otorite hangi sertifikanın sorulduğunu görür. Dosyalarınız gönderilmez.
- Yanıt alınamazsa imza **Geçerli** kalır, ama ayrıntılarda ve üstteki mesajda iptal
  durumunun bilinmediği yazar.
- Doğrulanmış zaman damgası iptal tarihinden önceyse imza geçerli kalır.

**Sınırlar:** yalnızca ilk imza doğrulanır; zaman damgası sertifikasının iptali sorulmaz.
Katalogla imzalanan Windows sistem dosyaları "İmzasız" görünür.

---

## 8. Üstveri Analizi (Modül E)

**Ne işe yarar?** Bir dosya ya da klasördeki her öğenin türünü (içeriğe bakarak),
boyutunu, zaman damgalarını, izinlerini, sahibini ve EXE/DLL ise sürüm bilgisini
gösterir. Uzantısı ile içeriği uyuşmayan dosyaları işaretler.

**Adım adım:** dosya veya klasör seçip **Analiz et**'e basın. Tablodaki ⚠ işareti,
ayrıntılarda **Dikkat çekenler** bölümü olduğunu gösterir.

**Örnek – uzantısı değiştirilmiş dosya**

```
Ad: kanit.jpg

■ Özet
16 bayt boyutunda application/pdf dosyası.

■ Dikkat çekenler
• İçerik application/pdf türünde görünüyor ve bu '.jpg' uzantısıyla uyuşmuyor.
  Dosyanın ne olduğunu gizlemek için adı değiştirilmiş olabilir.

■ Zaman damgaları (UTC)
2026-12-12T21:44:03Z  ·  değiştirilme: içeriğin son yazıldığı an
2026-12-12T21:44:03Z  ·  oluşturulma: dosyanın bu dosya sisteminde oluşturulduğu an

■ Erişim hakları
rw-r--r--: sahip okuma/yazma; grup okuma; diğer herkes okuma yetkisine sahip.
```

*Nasıl okunur?* Dosyanın adı `.jpg` olsa da içeriği bir PDF belgesidir. Bu, dosyanın
gizlenmek için yeniden adlandırıldığına işaret edebilir.

| Zaman damgası | Anlamı |
|---|---|
| Değiştirilme | İçeriğin son yazıldığı an. |
| Erişim | Son okunma; sistemler çoğu zaman güncellemez, güvenilir değildir. |
| Değişiklik (Linux) | İçerik veya izin gibi bilgilerin son değiştiği an. |
| Oluşturulma | Dosyanın bu dosya sisteminde oluşturulduğu an. Kopyalanan dosyada kopyalama anıdır. |

*İpucu:* Değiştirilme zamanı oluşturulma zamanından önceyse dosya büyük olasılıkla
kopyalanmış ya da arşivden çıkarılmıştır; Asgard bunu da **Dikkat çekenler**'de belirtir.

---

## 9. YARA Tarayıcı (Modül F)

**Ne işe yarar?** Dosyaları YARA kurallarıyla tarar. YARA kuralları belirli bayt
dizilerini veya desenleri arayan metin dosyalarıdır (`.yar`). Asgard deneme için
zararsız örnek kurallarla gelir (PE, ELF, ZIP, PDF dosyalarını tanıyan kurallar).

**Adım adım**

1. *Taranacak dosya veya klasör*ü seçin.
2. *Kural dosyası* olarak bir `.yar` dosyası ya da kural klasörü seçin.
3. **Tara**'ya basın.

**Örnek**

```
Dosya: kanit.jpg
Durum: ! Kural eşleşti

■ Eşleşen kurallar
Kural: Sample_PDF_Document
  Kural dosyası: samples.yar
  Kuralın aradığı: PDF document
  $header, konum 0 (5 bayt)
```

*Nasıl okunur?* `Sample_PDF_Document` kuralındaki `$header` deseni (PDF başlığı
`%PDF-`) dosyanın 0. baytında bulunmuş. Yani `.jpg` adlı bu dosya aslında bir PDF.

| Durum | Anlamı |
|---|---|
| **Kural eşleşti** | En az bir kural eşleşti. Bu bir ipucudur, zararlı yazılım kanıtı değildir. |
| **Eşleşme yok** | Seçilen kurallar bir şey bulmadı; dosyanın zararsız olduğunu kanıtlamaz. |
| **Taranmadı** | 256 MiB'den büyük, bağlantı veya özel dosya. |
| **Hata** | Okunamadı veya kural 60 saniyede bitmedi. |

YARA isteğe bağlıdır. Kurulu değilse durum çubuğunda *YARA: kurulu değil* yazar ve
uygulamanın geri kalanı normal çalışır. (Windows ve Linux paketlerinde kuruludur.)

---

## 10. Risk Değerlendirme (Modül G)

**Ne işe yarar?** İmza, YARA ve değişiklik denetimlerini tek seferde yapar ve her
dosyaya tek bir düzey verir: **düşük**, **orta** veya **yüksek**. Teknik sonuçları tek
tek yorumlamadan önce hangi dosyaya bakmanız gerektiğini gösterir.

**Adım adım**

1. *Konum* olarak dosya veya klasör seçin. Programların imzası her zaman denetlenir.
2. İsterseniz *YARA kuralları* ve *Karşılaştır* alanında bir referans seçin. Ne kadar
   çok denetim seçilirse sonuç o kadar anlamlı olur.
3. **Değerlendir**'e basın. En riskli dosyalar en üstte listelenir. Bir satır seçince
   **Neden** bölümü düzeyin gerekçelerini gösterir.

| Düzey | Ne zaman verilir |
|---|---|
| **▲ Yüksek** | Bir güçlü uyarı ya da iki uyarı var. |
| **! Orta** | Bir uyarı ya da iki ipucu var. |
| **✓ Düşük** | Denetimler dikkat çeken bir şey bulmadı. Güvenli olduğunu kanıtlamaz. |
| **? Bilinmiyor** | Dosya okunamadı, bir denetim başarısız oldu ya da hiçbir denetim bu dosyaya uygulanamadı. |

| Ağırlık | Örnekler |
|---|---|
| Güçlü uyarı | İmzalandıktan sonra değiştirilmiş; sertifikası iptal edilmiş; ciddi olarak işaretlenmiş YARA kuralı. |
| Uyarı | Güvenilmeyen veya bozuk imza; YARA kuralı eşleşti; referanstan beri değişen program. |
| İpucu | İmzasız program; yeni dosya; değişen belge. |

YARA kurallarının ağırlığı kuralın `severity` (`info`, `low`, `medium`, `high`,
`critical`) veya `score` (0-100) bilgisinden alınır; ikisi de yoksa eşleşme uyarı sayılır.

**Örnek**

```
Dosya: tatil.jpg
Risk düzeyi: ! Orta

■ Neden
• İmzasız bir program: yayımcısı bilinmiyor. (ipucu)
• Yeni: referansta yok. (ipucu)
```

*Nasıl okunur?* Adı resim gibi görünen bu dosya aslında imzasız bir programdır ve
referans alındıktan sonra eklenmiştir. Tek başına küçük olan iki işaret birlikte
bakmaya değer.

---

## 11. Klasör İzleme (Modül H)

**Ne işe yarar?** Seçtiğiniz klasörleri düzenli aralıklarla kendiliğinden denetler;
bir dosya değişince, silinince veya eklenince haber verir.

**Adım adım**

1. Klasörü ve aralığı (dakikada bir ile günde bir arası) seçip **İzlemeye başla**'ya
   basın. Asgard klasörün şu anki durumunu kaydeder.
2. Değişiklik bulunursa bildirim çıkar ve klasörün durumu **Değişiklik var** olur.
   Satırı seçince değişen dosyalar listelenir.
3. Değişikliği siz yaptıysanız **Değişiklikleri kabul et**'e basın. Karşılaştırma
   bundan sonra yeni duruma göre yapılır.

| Düğme | Ne yapar |
|---|---|
| Şimdi denetle | Aralığı beklemeden denetler. |
| Değişiklikleri kabul et | Şu anki durumu yeni karşılaştırma noktası yapar. |
| Duraklat / Sürdür | Denetimi geçici olarak durdurur. |
| İzlemeyi bırak | Klasörü listeden çıkarır; kayıtlı analizler silinmez. |

**Bilmeniz gerekenler**

- İzleme yalnızca **Asgard açıkken** çalışır. Klasör izlenirken pencereyi kapatırsanız
  Asgard sorar: *Arka planda izlemeyi sürdür* derseniz sistem tepsisinde (saatin
  yanında) çalışmaya devam eder. Bilgisayarı yeniden başlatınca Asgard'ı açmanız
  gerekir; süresi geçmiş denetimler o zaman hemen yapılır.
- Sistem tepsisi olmayan masaüstlerinde (ör. eklentisiz GNOME) bildirim yalnızca
  Asgard penceresinde görünür ve pencere kapanınca izleme durur.
- Aynı değişiklik bir kez bildirilir. İki denetim arasında değişip eski hâline dönen
  bir dosya fark edilmez.
- Yalnızca zaman damgası veya izin değişirse haber verilmez; bunlar için Dosya
  Bütünlüğü'nü kullanın.
- Klasör silinir ya da sürücü çıkarılırsa tüm dosyalar "silindi" sayılmaz; durum
  **Klasöre erişilemiyor** olur.
- Her uyarı, Analiz Geçmişi'nde mühürlü bir analiz olarak saklanır ve raporlanabilir.
  Değişiklik bulunmayan denetimler veritabanını büyütmemek için kaydedilmez.

---

## 12. Analiz Geçmişi ve veritabanı doğrulama

Her analiz benzersiz bir kimlikle kaydedilir. **Analiz Geçmişi** sayfasında bir
analiz seçince parametreleri, özeti ve denetim izi görünür.

| Analiz durumu | Anlamı |
|---|---|
| Tamamlandı | Bitti ve her öğe okundu. |
| Hatalarla tamamlandı | Bitti ama bazı öğeler okunamadı; hata olarak listelenir. |
| İptal edildi | Kullanıcı durdurdu; yarım kalan sonuç saklandı. |
| Başarısız | Bir hata nedeniyle bitmeden durdu. |

**Veritabanı bütünlüğünü doğrula** düğmesi denetim zincirini, her sonuç satırını ve
mühürlü analizleri yeniden hesaplar. Asgard her açılışta bu denetimi arka planda da
yapar; sonucu durum çubuğunda *Bütünlük: doğrulandı* veya *Bütünlük: N sorun bulundu*
olarak görürsünüz. Sorun bulunursa veritabanı Asgard dışında değiştirilmiş olabilir.

---

## 13. Raporlar

1. **Raporlar** sayfasında tamamlanmış bir analiz seçin.
2. Biçimleri işaretleyin: **PDF** (okumak ve yazdırmak için), **JSON** (makinelerin
   okuması için), **CSV** (Excel'de açmak için).
3. *Kayıt yeri*ni seçip **Oluştur**'a basın.

Rapor yazılmadan önce analizin bütünlüğü denetlenir. Her raporun SHA-256 değeri
kaydedilir; **Dosyayı doğrula** düğmesi raporun sonradan değiştirilip
değiştirilmediğini gösterir. Raporlar şimdilik İngilizcedir.

---

## 14. Ayarlar

| Sekme | Ayar | Açıklama |
|---|---|---|
| Genel | Dil | English / Türkçe. Kaydedince pencere yeni dilde açılır. |
| Tarama | Özet algoritmaları | SHA-256 ve SHA-512 (ikisi tek geçişte hesaplanır). |
| Tarama | Sembolik bağlantılar | Kaydet (asla izlenmez) veya atla. |
| Tarama | Hariç tutulan desenler | Her satıra bir desen, ör. `*.tmp`, `node_modules`. |
| Karşılaştırma | Zaman toleransı | FAT/exFAT için 2000 ms. |
| Karşılaştırma | Karşılaştırılan üstveri | Hangi bilgiler değişince "Üstveri Değişti" denileceği. |
| Depolama | Veritabanı dosyası | Analizlerin saklandığı SQLite dosyası. |

Analiz ayarları yalnızca yeni analizlere uygulanır.

---

## 15. Sık sorulan sorular ve sorun giderme

**Bir dosyayı açıp hiçbir şey değiştirmeden kaydettim; neden "Üstveri Değişti"?**
Kaydetme, içerik aynı kalsa bile değiştirilme zamanını günceller. İçerik özeti aynı
olduğu için Asgard bunu "Değişti" değil, "Üstveri Değişti" olarak gösterir.

**Çok sayıda "Hata" görüyorum.** Genellikle izin sorunudur (*erişim reddedildi*).
Asgard'ı yetkili bir hesapla çalıştırın veya o klasörleri **Hariç tutulan
desenler**'e ekleyin.

**"Sonuçları temizle" kayıtlarımı siler mi?** Hayır. Yalnızca ekranı boşaltır.
Kayıtlı analizler Analiz Geçmişi'nde ve Raporlar'da durur.

**Bir dosya adında `\xff` gibi bir ifade görüyorum.** Linux'ta dosya adları
UTF-8 olmak zorunda değildir (örneğin eski Türkçe kodlamayla yazılmış adlar).
Asgard çözülemeyen her baytı `\xHH` biçiminde gösterir ve dosyayı yine de analiz
eder; bu, dosyanın değiştiği anlamına gelmez.

**"Artık normal bir dosya değil" veya "dosya okunurken değişti" hatası.**
Dosya, tarama sırasında bir bağlantıyla (symlink) veya başka bir dosyayla
değiştirilmiş demektir. Asgard böyle bir dosyayı okumaz ve sonucu güvenilir
saymaz; analizi tekrar çalıştırın.

**Windows SmartScreen uyarı veriyor.** Uygulama ticari bir sertifikayla imzalı
olmadığı için normaldir. İndirdiğiniz zip'in SHA-256 değerini `SHA256SUMS.txt` ile
karşılaştırın.

**Program açılmıyor.** Günlük dosyası Windows'ta
`%LOCALAPPDATA%\Asgard\Logs\asgard.log`, Linux'ta `~/.local/state/Asgard/log/asgard.log`
konumundadır. `--self-check` komutunun çıktısıyla birlikte paylaşın.

---

## 16. Sözlük

| Terim | Açıklama |
|---|---|
| Özet (hash) | İçeriğin parmak izi; içerik değişirse değişir. |
| SHA-256 / SHA-512 | Asgard'ın kullandığı özet algoritmaları. |
| Referans (baseline) | Bir klasörün kaydedilmiş durumu. |
| Üstveri | Zaman, izin, sahip gibi içerik dışı bilgiler. |
| Mühür | Analiz sonuçlarının değiştirilemez hâle getirilmesi. |
| Denetim izi | Her işlemin zincirleme kaydı. |
| PE | Windows program dosyalarının (EXE/DLL) biçimi. |
| Authenticode | Windows programlarındaki dijital imza standardı. |
| MIME türü | İçeriğe bakılarak bulunan dosya türü (ör. `application/pdf`). |
| YARA | Dosyalarda desen arayan kural dili. |
| UTC | Eşgüdümlü evrensel zaman; Türkiye saati UTC+3'tür. |
