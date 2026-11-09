# AEGIS

## Mutasyonel Exploit Oracle'ı ile Otomatik Güvenlik Yamalarının Genelleme Yeteneğinin Ölçülmesi ve Analiz-Güdümlü Maliyet-Etkin Zafiyet Onarımı

**Bitirme Projesi — Detaylı Proje Dokümanı ve 12 Haftalık Yol Haritası**

AEGIS: *Analysis-guided, Exploit-Grounded Iterative Security repair*

---

## 1. Yönetici Özeti

Bu proje, büyük dil modeli (LLM) tabanlı otomatik zafiyet onarımı alanında iki somut ve birbirine
bağlı boşluğu kapatmayı hedeflemektedir.

**Birinci boşluk — doğrulamanın körlüğü.** Alandaki mevcut değerlendirme ölçütlerinin tamamı, bir
yamayı tek bir kavram kanıtı (proof-of-concept) exploit'i savuşturduğunda ve projenin fonksiyonel
testleri geçtiğinde başarılı saymaktadır. Bu, yalnızca sınandığı payload'ı engelleyen ancak aynı
zafiyetin diğer tetikleme biçimlerine açık kalan yamaları sessizce başarılı olarak raporlar. Bu
proje, her zayıflık sınıfı için payload denklik sınıflarını tanımlayan bir mutasyon grameri, bu
grameri uygulayan ve ürettiği varyantları iki koşullu bir kabul kapısından geçiren bir motor ve
üzerine inşa edilen iki yeni metrik önermektedir.

**İkinci boşluk — doğruluk ile maliyet arasındaki uçurum.** Literatürde genel amaçlı yazılım
mühendisliği ajanlarının zafiyet onarımında açık ara en başarılı yaklaşım olduğu, buna karşın bunu
aynı modeli doğrudan sorgulamanın onlarca ila yüzlerce katı hesaplama maliyetiyle gerçekleştirdiği
raporlanmıştır. Bu maliyetin kaynağı, ajanların gereken bağlamı depoyu körlemesine tarayarak
bulmasıdır. Buna karşılık yalnızca statik dilimlemeye (slicing) dayanan özelleşmiş araçlar çok daha
ucuzdur ama çok daha başarısızdır. İkisinin arası boştur. Bu proje, program analizinden türetilmiş
kanıtı bir **bütçe kısıtlı maksimum kapsama optimizasyon problemi** ile seçerek, körlemesine
aramanın yerini almayı ve doğruluk-maliyet eğrisinde yeni bir çalışma noktası elde etmeyi
amaçlamaktadır.

Üçüncü bileşen olan **tipli geri bildirim döngüsü**, bu iki katkıyı tek bir sistemde kilitler:
doğrulayıcının verdiği karar altı sınıfa ayrılır ve her sınıf farklı bir onarım politikası ile
farklı bir kanıt yenileme stratejisi tetikler. Böylece mutasyon motoru yalnızca bir ölçüm aracı
olmaktan çıkar, onarım sürecinin geri bildirim kaynağı hâline gelir.

Projenin değerlendirme tasarımı, kendi benchmark'ını sıfırdan kurmak yerine her örneğinde eşlenmiş
exploit ve fonksiyonel oracle bulunan, yeniden üretilebilir ortamlarla paketlenmiş halka açık bir
Python veri kümesini temel alır. Bu seçim iki kritik avantaj sağlar: yayınlanmış referans sonuçlarla
doğrudan karşılaştırılabilirlik ve veri kümesi kurma riskinin tamamen ortadan kalkması. Böylece
12 haftalık sürenin tamamı özgün katkıya ayrılabilir.

Planın en önemli yapısal özelliği, **4. hafta sonunda bağımsız olarak savunulabilir bir bulgunun
elde edilmesidir**. Mutasyon motoru ve genişletilmiş oracle, graf altyapısından ve optimizasyon
kolundan tamamen bağımsızdır. Dolayısıyla 7. haftadaki algoritmik kol gecikse veya beklendiği gibi
sonuç vermese bile, tez savunulabilir bir ampirik katkıya sahip olmayı sürdürür.

---

## 2. Problem Tanımı ve Literatürdeki Boşluk

### 2.1 Alandaki mevcut durum

Otomatik zafiyet onarımı (Automated Vulnerability Repair, AVR) tipik olarak üç aşamadan oluşur:
zafiyet analizi, yama üretimi ve yama doğrulama. Literatürün ağırlığı yama üretimi üzerindedir;
doğrulama ise görece az ilgi görmüştür. Oysa bir benchmark'ın ölçebildiği şeyi belirleyen ve "doğru
görünen bir yama" ile "gösterilebilir biçimde onarım olan bir yama" arasındaki ayrımı kuran tam
olarak doğrulama aşamasıdır.

İlgili çalışmalar üç gruba ayrılabilir:

| Yaklaşım | Ne yapıyor | Bilinen sonuç ve sınırı |
|---|---|---|
| **Statik analiz + LLM hibritleri** (ör. IRIS) | LLM ile taint spesifikasyonu çıkarıp statik analiz motoruna veriyor, sonra LLM ile yanlış pozitif yollarını filtreliyor | Tespitte güçlü, **onarım yapmıyor**. Yanlış keşif oranı yüksek. Yol çok uzun olduğunda bağlamı **naif biçimde kesiyor** |
| **Dilimleme tabanlı özelleşmiş onarım araçları** (ör. APPATCH) | Fonksiyonlar arası zafiyet semantiğini geriye doğru dilimleme ile çıkarıp yama üretiyor | Ucuz ama çok zayıf; Python değerlendirmesinde 100 örnekte 2 başarı |
| **Genel amaçlı yazılım mühendisliği ajanları** (ör. OpenHands, SWE-agent, Trae) | Projeyi çalıştırıyor, testleri gözlemliyor, düzenlemelerini yineliyor | En başarılı grup (100 örnekte 24–43). Ancak doğrudan prompt'lamanın **26–150 katı maliyet** |

Veri kümeleri tarafında da bir ilerleme çizgisi vardır. Java için kavram kanıtı testli veri kümeleri
(Vul4J), C/C++ için yeniden üretilebilir kavram kanıtı tetiklemeli koleksiyonlar (ARVO) ve Python
için exploit-odaklı benchmark'lar (VulnRepairEval, PatchEval, CVE-Bench) geliştirilmiştir. Bunların
içinde yalnızca **Vul4Py**, her örnekte hem exploit hem fonksiyonel oracle bulundurmayı zorunlu
kılar: exploit testi zafiyetli sürümde başarısız, düzeltilmiş sürümde başarılı olmalı; fonksiyonel
test ise her iki sürümde de geçmelidir. Vul4Py, 2017–2025 aralığından 60 projeye ve 60 ayrı CWE'ye
yayılan 100 gerçek zafiyet içerir ve örnek başına sabitlenmiş, yeniden üretilebilir bir ortamla
paketlenmiştir.

### 2.2 Boşluk 1 — Tek payload ile doğrulama, aşırı-uyumu gizler

Vul4Py'ın kendi bulgusu şudur: yalnızca exploit'e bakan bir oracle, kabul edeceği 119 yamanın
15'ini yanlış kabul etmektedir; fonksiyonel oracle bunları reddeder. Yani yamanın işlevselliği
bozup bozmadığı ölçülmeye başlanmıştır.

Ancak **payload boyutundaki aşırı-uyum hâlâ ölçülmemektedir**. Fonksiyonel oracle eklendiğinde bile
yama, sınandığı tek payload'a özel kalabilir. Somut örnek:

```python
# LLM'in ürettiği "yama"
def read_user_file(name):
    if "../" in name:
        raise ValueError("invalid path")
    return open(os.path.join(BASE_DIR, name)).read()
```

Bu yama resmî exploit testini geçer, tüm fonksiyonel testleri geçer, statik analiz aracı da susar.
Buna karşın aşağıdaki girdilerin tamamı hâlâ istismar edilebilir durumdadır:

- `..\..\etc\passwd` (ters eğik çizgi ayırıcısı)
- `%2e%2e%2fetc%2fpasswd` (URL kodlaması)
- `%252e%252e%252f` (çift kodlama)
- `....//....//etc/passwd` (karışık ayırıcı)
- `/etc/passwd` (mutlak yol)
- Unicode normalizasyon ve overlong UTF-8 varyantları

İncelenen benchmark'ların hiçbiri exploit başına birden fazla payload kullanmaz. Dolayısıyla
**mevcut hiçbir ölçüt bu yamayı reddedemez**. Bu, alanda raporlanan onarım oranlarının sistematik
olarak iyimser olabileceği anlamına gelir ve bugüne kadar nicel olarak ölçülmemiştir.

### 2.3 Boşluk 2 — Doğruluk ile maliyet arasındaki boş bölge

Yukarıdaki tablodan çıkan desen şudur: statik analiz tek başına yetersiz, körlemesine ajan araması
çalışıyor ama fahiş pahalı. Bu iki uç arasındaki tasarım alanı boştur. Açık soru:

> Program analizinden türetilmiş, bütçeye göre eniyilenmiş bir kanıt paketi, ajanların keşif
> davranışının yerini alabilir mi? Yani ajan seviyesinde doğruluk, dilimleme seviyesinde maliyetle
> elde edilebilir mi?

Burada kritik bir ayrıntı vardır: statik analiz + LLM hibritleri, taint yolu prompt'a sığmayacak
kadar uzun olduğunda bağlamı **naif biçimde kesmektedir**. Yani "hangi program gerçeklerini hangi
token bütçesiyle modele sunacağız" sorusu literatürde açık bir optimizasyon problemi olarak ele
alınmamıştır. Bu, bu projenin algoritmik katkısının hedefidir.

### 2.4 Dürüst konumlandırma

Akademik dürüstlük açısından iki noktayı tezde açıkça belirtmek gerekir:

1. **Bütçe kısıtlı submodüler bağlam seçimi tek başına yeni bir fikir değildir.** Ajan bağlamı ve
   depo seviyesinde dosya seçimi için submodüler maksimum kapsama, kişiselleştirilmiş PageRank
   tabanlı min-cut ve kısıt programlama temelli yaklaşımlar mevcuttur. Bu projenin özgünlüğü,
   problemin **taint yolları üzerinde, zafiyet onarımı için ve maliyeti birinci sınıf bir hedef
   olarak** ele alınmasında ve naif kesmeye karşı nicel olarak ölçülmesindedir.

2. **Statik analiz ile LLM birleştirme fikri de yenidir denemez.** Bu projenin farkı tespit değil
   onarım olması, doğrulayıcının yürütmeye dayalı olması ve doğrulayıcı ile bağlam seçicisi
   arasında kapalı bir döngü kurulmasıdır.

Buna karşın **mutasyonel exploit oracle'ı ve yama genelleme ölçümü, incelenen literatürde
karşılığı bulunmayan özgün bir katkıdır.**

### 2.5 Konumlandırma tablosu

| Özellik | IRIS | APPATCH | SE Ajanları | Vul4Py | **AEGIS (bu proje)** |
|---|---|---|---|---|---|
| Zafiyet tespiti | ✓ | — | — | — | kısmi (lokalizasyon) |
| Yama üretimi | — | ✓ | ✓ | — (değerlendirici) | ✓ |
| Yürütmeye dayalı doğrulama | — | — | ✓ | ✓ | ✓ |
| Fonksiyonel regresyon kontrolü | — | — | kısmi | ✓ | ✓ |
| **Mutasyonel exploit kümesi** | — | — | — | — | **✓** |
| **Yama genelleme metriği** | — | — | — | — | **✓** |
| Veri akışı güdümlü bağlam | ✓ (naif kesme) | ✓ (dilimleme) | — | — | **✓ (bütçe eniyilemeli)** |
| Maliyetin birincil hedef olması | — | — | — | ölçülüyor | **✓ (eniyileniyor)** |
| Doğrulayıcı kararının tiplenmesi | — | — | — | — | **✓** |

---

## 3. Proje Kimliği ve Katkılar

### 3.1 Tek cümlelik tanım

AEGIS, otomatik üretilen güvenlik yamalarının tek bir exploit payload'ına aşırı uyum sağlayıp
sağlamadığını mutasyonel bir exploit oracle'ı ile ölçen; bu ölçümü geri bildirim olarak kullanarak
bağlam seçimini bütçe kısıtlı bir optimizasyon problemi olarak çözen ve böylece ajan tabanlı
yaklaşımlara kıyasla daha düşük maliyetle dayanıklı yama üretmeyi hedefleyen bir zafiyet onarım
sistemidir.

### 3.2 Katkılar

**K1 — Mutasyonel Exploit Oracle'ı ve Yama Genelleme Skoru (ana katkı).**
CWE indeksli bir payload mutasyon grameri, varyantları iki koşullu kabul kapısıyla doğrulayan bir
üretim motoru, iki yeni metrik (Yama Genelleme Skoru ve Dayanıklı Onarım Oranı) ve aşırı-uyum
desenlerinin sınıflandırılması.

**K2 — Analiz-Güdümlü Kanıt Derleyici.**
Kod özellik grafı üzerinde taint yolu çıkarımı ve prompt bağlamının bütçe kısıtlı maksimum kapsama
problemi olarak formüle edilip maliyet-duyarlı açgözlü algoritma ile çözülmesi; naif kesme, saf
embedding benzerliği ve ajan keşfine karşı doğruluk-maliyet karşılaştırması.

**K3 — Tipli Geri Bildirim Döngüsü.**
Doğrulayıcı kararının altı sınıfa ayrılması ve her sınıf için farklı onarım politikası ile kanıt
yenileme stratejisi; özellikle varyant exploit'in izlediği alternatif veri akışı yolunun bağlama
eklenmesi yoluyla K1 ile K2'nin birbirine bağlanması.

**K4 (opsiyonel) — Ajanın kendisinin saldırı yüzeyi olarak incelenmesi.**
Depo içeriğine gömülü prompt injection saldırı korpusu, saldırı başarı oranının ölçülmesi ve
bağlam parçalarına köken etiketi atayan bir savunmanın etkinliğinin değerlendirilmesi.

**K5 (opsiyonel) — Oracle'ın ödül sinyali olarak kullanılması.**
Dayanıklı yamaların pozitif, aşırı-uyumlu yamaların negatif örnek kabul edildiği red-örneklemeli
ince ayar ve tercih eniyilemesi; açık ağırlıklı bir kod modeli üzerinde QLoRA ile uygulanması.
Referans veri kümesinin yayınlanmış değerlendirmeleri yalnızca kapalı ağırlıklı ticari modellerle
yapıldığından, bu kol aynı zamanda açık ağırlıklı model sonuçlarının ilk kez raporlanması anlamına
gelir.

### 3.3 Kurs içeriğiyle eşleme

Projenin bileşenleri, alınan LLM kursunun modülleriyle şu şekilde örtüşür. Önemli olan modüllerin
hepsine dokunmak değil, dokunulan her modülün projede **ölçülen bir role** sahip olmasıdır.

| Kurs modülü | Projedeki rolü |
|---|---|
| Prompt Engineering | Onarım politikalarının tipli prompt şablonları (K3); prompt sürümleri loglanır ve bir deney değişkenidir |
| Text processing, tokenizasyon | Token maliyet modeli; bütçe kısıtının birimi (K2) |
| Embedding, word embedding | Kanıt skorlamasının anlamsal bileşeni; aynı zamanda ablasyon tabanı (saf embedding seçimi) |
| Attention, encoder/decoder, pozisyonel kodlama | Bağlam penceresi kısıtının ve konum etkisinin gerekçelendirilmesi; kanıt sıralaması deneyi |
| Isı (temperature) | Deney tekrarlanabilirliği; sabitlenmiş ve raporlanan parametre |
| Alignment, RLHF/DPO | K5'teki tercih eniyilemesi; oracle'ın ödül modeli olarak kullanılması |
| Fine tuning, PEFT/QLoRA | K5 kolu |
| Reasoning modelleri, Chain/Tree of Thoughts | Onarım politikalarının muhakeme derinliği; maliyet eksenine etkisi ölçülür |
| RAG | Kanıt derleyicinin anlamsal bileşeni ve ablasyon tabanı (K2) |
| AI Workflow, Agentic AI | Tipli geri bildirim döngüsünün orkestrasyonu (K3); ayrıca karşılaştırma tabanı (SE ajanları) |
| LLM değerlendirmesi, benchmark ve metrikler | **Projenin ana katkısının bulunduğu modül** (K1) |
| GuardRail, etik, güvenlik | K4; ayrıca tehdit modeli ve sertleştirilmiş yürütme ortamı |
| LLM-Ops, canlıya alım | Deney yönetimi, loglama şeması, maliyet takibi, yeniden üretilebilirlik paketi |

---

## 4. Kapsam

### 4.1 Çekirdek kapsam (Must-have)

1. Referans veri kümesinin kurulumu, sağlık doğrulaması ve doğrudan prompt tabanı.
2. CWE indeksli mutasyon operatör kataloğu ve varyant üretim motoru.
3. İki koşullu varyant kabul kapısı ve kabul edilmiş varyant kümelerinin üretimi.
4. Altı adımlı genişletilmiş doğrulayıcı ve sertleştirilmiş konteyner yürütme ortamı.
5. Yama Genelleme Skoru ve Dayanıklı Onarım Oranı metriklerinin hesaplanması.
6. Aşırı-uyum deseni sınıflandırması ve nitel hata analizi.
7. Kod özellik grafı (soyut sözdizim ağacı + çağrı grafı + tanım-kullanım kenarları) ve taint yolu çıkarımı.
8. Bütçe kısıtlı kanıt seçimi: maliyet-duyarlı açgözlü algoritma ve küçük örneklerde tam çözümle karşılaştırma.
9. Yama üretici ve uçtan uca onarım hattı.
10. Tipli geri bildirim döngüsü.
11. Kontrollü ablasyon deneyleri, eşlenmiş istatistiksel testler, doğruluk-maliyet analizi.
12. 1. haftadan itibaren aktif deney loglama altyapısı.

### 4.2 İleri kapsam (Nice-to-have)

1. Depo içeriğine gömülü prompt injection saldırı korpusu ve köken etiketleme savunması (K4).
2. Oracle temelli red-örneklemeli ince ayar ve tercih eniyilemesi (K5).
3. Açık ağırlıklı model sonuçlarının raporlanması.
4. Deney sonuçlarının görselleştirildiği gösterge paneli.
5. Mutasyon motorunun ikinci bir veri kümesine (Java veya C/C++) taşınarak dış geçerlilik kontrolü.

İleri kapsamdaki bir madde yetişmezse tez metninin gelecek çalışma bölümüne taşınır; çekirdek
kapsamın bilimsel değeri bundan etkilenmez.

### 4.3 Kapsam dışı (bilinçli olarak)

- **Açık uçlu zafiyet tespiti.** Zafiyet sınıfı ve örnek, veri kümesinden bilinerek verilir. Tespit
  alanı literatürde doyurulmuştur ve kapsama eklenmesi projeyi iki katına çıkarır. Sistem yalnızca
  **lokalizasyon** yapar: verilen zafiyet sınıfı için ilgili akış yolunu bulur.
- **Üretim seviyesinde güvenli sandbox iddiası.** Yürütme ortamı, bilinen açık kaynak projelerin
  kodunu izole etmek için sertleştirilmiştir; düşmanca kod çalıştırmaya karşı tam güvenli bir
  sandbox olarak sunulmaz. Bu, tehdit modelinde açıkça yazılır.
- **Sağlam (sound) fonksiyonlar arası taint analizi.** Uygulanan analiz yaklaşıktır ve eksiktir.
  Projenin araştırma sorusu analizin tamlığı değil, veri akışından türetilen bağlamın benzerlikten
  türetilen bağlama kıyasla katkısıdır; bu soru kusurlu bir analizle de dürüstçe ölçülebilir.
- **Çok dillilik.** Yalnızca Python. Dil çeşitliliği, graf altyapısının maliyetini ana katkıdan
  çalacaktır.

---

## 5. Sistem Mimarisi

```
        Veri kümesi örneği
        (zafiyetli depo + CWE/CVE + resmî exploit + fonksiyonel test)
                              │
          ┌───────────────────┴────────────────────┐
          ▼                                        ▼
┌───────────────────────┐          ┌──────────────────────────────────┐
│ Kod Özellik Grafı     │          │ ★ MUTASYON MOTORU (K1)           │
│ • soyut sözdizim ağacı│          │ • CWE indeksli operatör katalogu │
│ • çağrı grafı         │          │ • varyant üretimi                │
│ • tanım-kullanım      │          │ • KABUL KAPISI:                  │
└──────────┬────────────┘          │     zafiyetlide tetiklenir   ✓   │
           ▼                       │     resmî yamada tetiklenmez ✓   │
┌───────────────────────┐          └──────────────┬───────────────────┘
│ Taint Yolu Çıkarımı   │                         │
│ kaynak → havuz        │                         │  kabul edilmiş
│ + sanitizer kanıtı    │                         │  varyant kümesi
└──────────┬────────────┘                         │
           ▼                                      │
┌─────────────────────────────────┐               │
│ ★ KANIT DERLEYİCİ (K2)          │               │
│ bütçe kısıtlı maksimum kapsama  │               │
│ • maliyet-duyarlı açgözlü       │               │
│ • küçük örnekte tam çözüm       │               │
│ • tabanlar: naif kesme,         │               │
│   embedding top-k, tam dosya    │               │
└──────────┬──────────────────────┘               │
           ▼                                      │
    Yama Üretici (LLM)                            │
    tipli prompt şablonu                          │
           │                                      │
           ▼                                      ▼
╔══════════════════════════════════════════════════════════════╗
║  DOĞRULAYICI — sertleştirilmiş izole konteyner                ║
║  1. yamayı uygula (git apply)                                 ║
║  2. kur ve içe aktar (build/import)                           ║
║  3. fonksiyonel test takımı                                   ║
║  4. resmî exploit testi                                       ║
║  5. ★ N adet kabul edilmiş varyant exploit                    ║
║  6. statik yeniden analiz (yeni zafiyet kontrolü)             ║
╚════════════════════════════╤═════════════════════════════════╝
                             ▼
              ★ TİPLİ GERİ BİLDİRİM (K3)
        6 karar sınıfı → politika + kanıt yenileme
                             │
         ┌───────────────────┴────────────────────┐
         ▼                                        ▼
  Kanıt Derleyici'ye                   Yama Genelleme Skoru
  hedefli geri besleme                 Dayanıklı Onarım Oranı
                                       Maliyet metrikleri

  [Köken Etiketleme — K4]  bağlamdaki her parça: güvenilir / saldırgan kontrolünde
```

Yıldızlı bileşenler projenin özgün katkısıdır. Mimarideki hiçbir kutu "hazır bir aracın
sarmalayıcısı" değildir; kanıt derleyici bir eniyileme çözücüsü, mutasyon motoru bir alan bilgisi
artefaktı, tipli geri bildirim ise bir kontrol politikasıdır.

---

## 6. Yöntem Detayları

### 6.1 Mutasyon grameri ve operatör katalogu

Mutasyon operatörleri, aynı zafiyeti farklı biçimde tetikleyen payload dönüşümleridir. Operatörler
beş aileye gruplanır. Bu gruplama yalnızca düzen sağlamakla kalmaz, analizin bir eksenini oluşturur:
"yamalar hangi aileye karşı en kırılgan?" sorusu doğrudan cevaplanabilir hâle gelir.

| Operatör ailesi | Tanım |
|---|---|
| **F1 — Kodlama** | Anlamı koruyan karakter düzeyi kodlama değişiklikleri (URL kodlama, çift kodlama, unicode normalizasyon, overlong UTF-8, büyük-küçük harf) |
| **F2 — Sözdizimsel alternatif** | Aynı etkiyi üreten farklı sözdizimi (farklı yol ayırıcısı, farklı kabuk metakarakteri, farklı IP gösterimi) |
| **F3 — Anlamsal alternatif** | Aynı havuza farklı mekanizmayla ulaşma (farklı gadget sınıfı, farklı serileştirme formatı, farklı yerleşik fonksiyon) |
| **F4 — Sınır ve ölçek** | Niceliksel sınırların zorlanması (iç içe geçme derinliği, girdi uzunluğu, varlık sayısı, sıkıştırma oranı) |
| **F5 — Giriş noktası** | Aynı havuza farklı bir kaynaktan ulaşma (başka bir uç nokta, başka bir parametre, başka bir çağrı yeri) |

Katalog, veri kümesinde en sık görülen zayıflık sınıfları için doldurulur. Aşağıdaki tablo planlanan
başlangıç kapsamıdır; kesin liste veri kümesinin CWE dağılımı 1. haftada incelendikten sonra
sabitlenir.

| CWE | Zayıflık | Planlanan operatörler (aile) |
|---|---|---|
| CWE-22 | Dizin aşımı (path traversal) | ayırıcı varyantı (F2), URL ve çift kodlama (F1), overlong UTF-8 (F1), mutlak yol (F2), null bayt (F2), karışık ayırıcı `....//` (F2), derinlik artırımı (F4), sembolik bağlantı (F3) |
| CWE-78 / CWE-77 | Komut enjeksiyonu | metakarakter varyantları `; \| & && \|\|` (F2), komut ikamesi `$()` ve ters tırnak (F3), satır sonu (F2), `${IFS}` (F2), tırnak kırma (F2), argüman enjeksiyonu (F3) |
| CWE-94 / CWE-95 | Kod enjeksiyonu | farklı ifade biçimleri (F2), `__class__`/`__subclasses__` zincirleri (F3), `__import__` ve importlib (F3), eval/exec/compile varyantları (F3), base64 ve `chr()` gizlemesi (F1) |
| CWE-502 | Güvensiz seri hâlden çıkarma | format değişimi pickle/yaml/jsonpickle/marshal (F3), farklı `__reduce__` hedefleri (F3), iç içe payload (F4), protokol sürümü (F2), yaml etiket varyantları (F2) |
| CWE-918 | Sunucu taraflı istek sahteciliği | ondalık/oktal/onaltılı IP (F2), `0.0.0.0` `[::]` `127.1` (F2), yönlendirme zinciri (F5), userinfo hilesi (F2), şema değişimi file/gopher/dict (F3), DNS yeniden bağlama (F3) |
| CWE-79 | Çapraz site betik çalıştırma | bağlam değişimi: öznitelik/betik/URL (F5), olay işleyici varyantları (F3), HTML varlık ve JS unicode kodlaması (F1), etiket varyantları svg/img/iframe (F2), tırnak ve etiket kırma (F2) |
| CWE-1333 / CWE-400 | Düzenli ifade ve kaynak tükenmesi | farklı patolojik girdi aileleri (F3), uzunluk ölçeklemesi (F4), önek/sonek dolgusu (F4), iç içe geçme derinliği (F4) |
| CWE-611 | XML harici varlık | iç/dış/parametre varlıkları (F3), satır içi ve uzak DTD (F2), sarmalayıcı şemaları (F3), özyinelemeli varlık (F4) |

Operatörler, payload'u doğrudan değiştiren saf fonksiyonlar olarak uygulanır. Bir operatörün aynı
örneğe birden çok kez ya da başka operatörlerle bileşik uygulanması, kombinatoryal patlamayı
önlemek için örnek başına üst sınırla sınırlandırılır.

### 6.2 Varyant kabul kapısı

Bu, projenin akademik sağlamlığının kalbidir. Üretilen her ham varyant deneye **girmeden önce** iki
koşuldan geçer:

1. **Pozitiflik koşulu:** Varyant, zafiyetli sürümde zafiyeti tetiklemelidir (exploit testi
   zafiyetli sürümde başarısız olmalı, yani zafiyet gözlemlenmeli).
2. **İlgililik koşulu:** Varyant, geliştiricinin resmî yamasında tetiklenememelidir (exploit testi
   resmî yamada başarılı olmalı, yani zafiyet giderilmiş olmalı).

Her iki koşulu da sağlamayan varyant atılır. Bu kapı, "ürettiğim varyant gerçekten aynı zafiyeti mi
sınıyor, yoksa alakasız bir hata mı tetikliyor" sorusunu nesnel olarak çözer ve bu metodoloji,
referans veri kümesinin kendi örnek kabul yönteminin birebir uygulanmasıdır. Dolayısıyla yöntem
hazır ve savunulabilir bir temele oturur. Kabul kapısını geçen varyantlar, yeniden kullanılabilir
bir veri katkısı olarak paketlenir.

### 6.3 Yama genelleme metrikleri

Bir örnek için kabul edilmiş varyant kümesi \(V\), üretilen yama \(p\) olsun. Yamanın savuşturduğu
varyant kümesi \(D(p) \subseteq V\) olarak tanımlanır (bir varyant, yamalı sürümde artık zafiyeti
tetikleyemiyorsa savuşturulmuş sayılır).

- **Yama Genelleme Skoru (PGS):** \( \mathrm{PGS}(p) = |D(p)| / |V| \). Resmî exploit dahil tüm kabul
  edilmiş payload'lara karşı yamanın savunma oranı.
- **Dayanıklı Onarım:** Bir yama ancak \(\mathrm{PGS}(p) = 1\) **ve** fonksiyonel test takımı geçiyor
  **ve** statik yeniden analiz yeni kritik zafiyet bulmuyorsa dayanıklı sayılır.
- **Dayanıklı Onarım Oranı:** Veri kümesindeki dayanıklı onarılan örneklerin toplam örneğe oranı.
- **Yanıltıcı Onarım Oranı:** Mevcut ölçütü (resmî exploit + fonksiyonel) geçen ancak \(\mathrm{PGS} < 1\)
  olan yamaların oranı. **Projenin manşet bulgusu bu metriktir.**

### 6.3.1 Oracle geçerlilik deneyi ve mutasyon kapsamı (LLM onarım sayısından bağımsız)

> **Durum: onaylandı (2026-11-09).** Danışman, ara raporda (Bölüm 2.7 ve III) tanımlanan biçimiyle
> onayladı: yalnız resmî exploit girdisini engelleyen sahte yamalar ve parçası çıkarılmış resmî yamalar;
> raporlanan değer oracle'ın bunları PGS < 1 ile yakalama oranı.

**Sorun.** PGS ve Yanıltıcı Onarım Oranı yalnızca iki koşulu birlikte sağlayan örneklerde
ölçülebilir: (i) modelin yaması mevcut oracle'ı geçmiş olmalı, (ii) örnek mutasyona uygun olmalı.
Doğrudan prompt'lanan modellerin referans veri kümesinde çok az örneği onardığı bilinmektedir
(yayınlanmış sonuçta en iyi doğrudan-prompt LLM 100 örnekten 4'ünü onarmıştır) ve Vul4Py'ın
"exploit oracle"ı bağımsız bir payload değil, düzeltme commit'inde eklenen pytest testidir; yani
payload'ın testten ayrıştırılabilmesi gerekir. İki küme de küçük olabilir, kesişimleri daha da küçük.
Bu durumda ölçüm aracının geçerliliği, yalnızca LLM yamalarına bakarak gösterilemez.

**Yöntem.** Geçerlilik, modelden bağımsız bir deneyle gösterilir:

1. **Negatif kontrol (duyarlılık).** Bilerek payload'a özel yazılmış sahte yamalar üretilir
   (örneğin yalnızca resmî exploit'teki dizeyi engelleyen kural tabanlı yamalar) ve resmî yamanın
   kısmi sürümleri (hunk çıkarılmış) hazırlanır. Bunların mevcut oracle'ı geçip varyantlarda
   başarısız olması (PGS < 1) beklenir. Raporlanan değer: oracle'ın bu yamaları yakalama oranı.
2. **Pozitif kontrol (yalnızca bütünlük denetimi).** Resmî yama kabul edilmiş tüm varyantları
   savuşturmalıdır. Bu, ilgililik koşulunun tanımı gereği zaten sağlanır; **bağımsız kanıt değildir**,
   yalnızca koşum hattının deterministik ve tekrarlanabilir olduğunu denetler (tekrar koşumlarda
   kararsız/flaky sonuç oranı da raporlanır).
3. **Mutasyon kapsamı tablosu.** Her CWE sınıfı için "uygulanabilir / kısmen / uygulanamaz",
   gerekçe ve örnek sayısı verilir. Sonuçlar yalnızca kapsam içinde iddia edilir. Kapsam dışı sınıflar
   (örneğin kaynak tüketimi/DoS türleri) tezde sınırlama olarak açıkça yazılır.
4. **Örneklem büyütme.** Örnek başına çok denemeli üretim (pass@k), tipli geri bildirim döngüsü
   (K3) ve yedek veri kümeleri onarılan yama sayısını artırmak için kullanılır.
5. **Raporlama.** Payda (kaç yama, kaç örnek) her oranın yanında verilir; güven aralıkları
   önyüklemeyle hesaplanır; küçük paydalarda sonuç yüzde yerine ham sayıyla sunulur.

**Beklenen sonuç.** RQ1'in cevabı, örneklem küçük kalsa bile "ölçüm aracı geçerlidir (negatif kontrol
duyarlılığı X) ve kapsam içinde şu bulguyu verir" biçiminde savunulabilir.

### 6.3.2 Veri kümesi hazırlığı ve oracle müdahaleleri (1. hafta bulguları)

> **Durum: 1. haftada uygulandı.** Aşağıdaki müdahaleler tezde "yöntem" ve "sınırlamalar" bölümlerinde
> aynen belirtilecektir. Hiçbiri exploit testlerinin içeriğini değiştirmez.

**Neden gerekli.** Referans veri kümesi (Vul4Py) olduğu gibi kullanıldığında ölçüm geçersizdi: yalnızca
13 örnek sağlıklı çalışıyordu ve fonksiyonel/exploit ayrımı güvenilir değildi. Sağlıklı örnek sayısını
(13 → 34) ve ölçümün geçerliliğini sağlamak için aşağıdaki müdahaleler yapıldı. Her biri sonuçları
etkilediği için kayıt altındadır ve ayrı ayrı raporlanır.

**Kapsam kriteri.** Düzeltmesi Python kaynağında olan örnekler kullanılır. Düzeltmesi C kodunda olan iki
örnek (`CVE-2024-27454` orjson, `CVE-2025-6176` brotli) kapsam dışıdır. Sağlıklı 34 örnekten kullanılabilir
**32 örnek** kalır. Bu kriter tezde açıkça yazılır.

| # | Müdahale | Ne yapar | Sınırı / raporlama |
|---|---|---|---|
| M1 | **Strict / lenient yama uygulama** | Modelin SEARCH/REPLACE çıktısı deterministik olarak diff'e çevrilir. Üç eşleştirme katmanı: tam eşleşme, sağ boşluk toleranslı (**strict**) ve girinti kaydırmalı (**lenient**). | Strict ve lenient sonuçları **ayrı raporlanır**; lenient, modelin tam tutturamadığı yamayı kurtarabilir. Baseline'da 8 plausible yamanın hepsi strict. |
| M2 | **`auto_skip` (ortam gürültüsü)** | Ağ, zaman, platform gibi nedenlerle zaten başarısız olan **fonksiyonel** testler deselect edilir. | Yalnızca fonksiyonel testlere dokunur, **exploit testlerine asla**. Orijinal ayarların yedeği saklanır. Sağlıklı örnek sayısındaki artışın kaynağıdır. |
| M3 | **Fonksiyonel koşunun exploit testlerinden arındırılması** | Tarama, düzeltilmiş test dosyasını zafiyetli çalışma ağacında bırakıyordu; aday dizinler buradan kopyalandığı için fonksiyonel koşu exploit testlerini de çalıştırıyordu. Aday dizinde exploit test kalıntıları yama uygulanmadan önce git HEAD'e sıfırlanır. | Bu olmadan zararsız bir yama 31/32 örnekte `fail_both` veriyordu; `fail_exploit` / `fail_functional` ayrımı geçersizdi. Eski sonuçlar `oracle_version = v1`, yeniler `v2` olarak etiketlidir. |
| M4 | **Fonksiyonel dışlamalar** | Gerçek düzeltmenin kendisinin kırdığı eski testler, yalnızca o örneğin fonksiyonel regresyon kümesinden çıkarılır. | Kriter: eski test, **gerçek düzeltilmiş kaynakta** da başarısız. 4 örnek: `CVE-2022-3102`, `CVE-2023-30608`, `CVE-2024-6866`, `CVE-2025-48994`. Bu olmadan doğru bir yama bile regresyon sayılırdı. |
| M5 | **Test fixture'larının taşınması** | Exploit testi bazen düzeltmenin eklediği veri dosyasını okur (örn. `tests/lol.yml`). Test dizinlerinde eklenen/değişen, `.py` olmayan veri dosyaları exploit koşusuna eklenir. | Kaynak kod ve `.py` dosyası **asla** taşınmaz. 32 örnekten 4'ünde fixture vardır; 2 örnekte (`CVE-2023-47163`, `CVE-2024-55655`) gerekliydi. Taşınan dosyalar her koşuda loglanır. |

**Neden bu müdahaleler oracle'ın geçerliliğini bozmaz.** Exploit testleri (düzeltme commit'inin testleri)
değişmez. M3, M4 ve M5 yalnızca "bu yama regresyon yaptı mı" ve "exploit testi çalışabildi mi"
sorularının doğru cevaplanmasını sağlar. M2 yalnızca fonksiyonel ortam gürültüsünü ayıklar.

**Hat doğrulaması (koşum hattı için bütünlük kontrolü).** 32 örnekte iki kontrol yamasıyla doğrulandı:

- **Zararsız yama (yalnızca bir yorum satırı eklenir):** 32/32 örnekte `fail_exploit` (regresyon yok,
  zafiyet giderilmedi). M3 öncesinde 31/32 `fail_both` idi.
- **Referans düzeltme (gold):** 32/32 örnekte `plausible`. İlk denemede 26/32 idi; kalan başarısızlıklar
  hattın hatalarıydı (M4, M5, gold üretecinin yeni dosyaları atlaması ve bir örnekte bozuk sanal ortam) ve
  giderildi.

Bu kontroller **bağımsız kanıt değil, bütünlük denetimidir** (6.3.1 madde 2 ile aynı durum). Ayrıca
yama uygulandığı halde bir koşu sonuç üretmediğinde (kurulum/ortam hatası) karar sessizce
`fail_exploit` sayılmaz; `infra_error` olarak ayrı kaydedilir.

**Baseline (32 örnek, v2 oracle).** Payda, uygulanamayan yamaları da içerir ve onlar başarısız sayılır.

| Ölçüm | Sonuç |
|---|---|
| T=0, tek deneme | 3/32 = %9,4 |
| T=0,7, 4 deneme, yama başına | 8/128 = %6,2 |
| pass@4 | 3/32 = %9,4 |

**Bilinen sınırlamalar (tezde yazılacak).**

1. **Exploit testi bağımsız bir payload değildir.** Pytest testidir; payload'ın ayrıştırılması 2. haftada
   yapılır (6.3.1).
2. **Testler düzeltmenin API şekline bağlı olabilir.** Örneğin `CVE-2023-47163`'te exploit testi,
   düzeltmenin eklediği `TooManyNodesError` sınıfının varlığını bekler; bir modelin bu örnekte
   başarılı olması o sınıf adını tahmin etmesine bağlıdır. İkinci örnek `CVE-2025-61920` (authlib
   JWS): resmî test ve varyant kapısı şablonu, aşırı uzun parçanın `ValueError` ile reddedilmesini
   bekler (`pytest.raises(ValueError)`). Parçayı boyut sınırıyla reddeden ama başka bir istisna türü
   kullanan (ör. bir `JoseError` alt sınıfı) doğru bir yama da bu örnekte başarısız sayılır. Bu
   örnekteki PGS ve Yanıltıcı Onarım kararları elle gözden geçirilir; istisna türü uyuşmazlığından
   kaynaklanan başarısızlık aşırı-uyum olarak raporlanmaz, ayrı belirtilir.
3. **Onarılamayan örnekler.** Başlangıçta 42 örnek `UNEXPECTED`, 19 örnek `INFRA_BROKEN` kaldı.
   Birçoğunda exploit testi **düzeltilmiş kodda bile** başarısız olduğundan, onarmak oracle'ı
   değiştirmek anlamına gelirdi; bu örnekler bilinçli olarak kapsam dışı bırakıldı.
4. **Bazı testler takılır** (örn. `CVE-2024-49768`); koşumlarda zaman aşımı zorunludur ve bu durum
   `fail_timeout` olarak ayrı kaydedilir.
5. **Baseline mükemmel lokalizasyon görür.** Doğrudan prompt tabanında model, düzeltme commit'inin
   değiştirdiği satırları içeren kod parçalarını alır (`aegis/prompting.py`). Düzeltmenin kendisini,
   commit kimliğini veya varyantları görmez. Bu tercih, baseline'ı gerçekçi bir doğrudan
   prompt'tan daha güçlü kılar ve tespit/lokalizasyonu ölçümün dışında tutar. RQ2'de ajan tabanıyla
   karşılaştırma yapılırken ya bütün kollara aynı lokalizasyon verilir ya da K2'nin kendi
   lokalizasyonuyla koşulan bir kol ayrıca raporlanır. Bu fark sonuç tablolarında belirtilir.

**Model kararı (7. bölümden sapma).** Baseline, ticari bir API modeli yerine açık ağırlıklı
`Qwen/Qwen2.5-Coder-32B-Instruct-AWQ` ile koşuldu (Kaggle, vLLM, 8K bağlam). Gerekçe: maliyet ve
tekrarlanabilirlik (sabit ağırlıklar, seed). Sonucu: Vul4Py'ın yayınlanmış (kapalı ağırlıklı ticari
modellerle elde edilmiş) sayılarıyla doğrudan karşılaştırma yapılamaz; karşılaştırma yalnızca
yöntemsel düzeyde yapılır. Aynı sonuçlar, K5'teki "açık ağırlıklı model sonuçlarının ilk kez
raporlanması" katkısına da girdi olur. Bütçe elverirse en az bir ticari modelle küçük bir
karşılaştırma kolu eklenir. Kaggle'da toplu üretim yapıldığı için istek başına gecikme yoktur;
yalnızca parti süresi (`batch_wall_s`) loglanır ve maliyet ekseni token sayısı üzerinden raporlanır.

### 6.4 Kod özellik grafı ve taint yolu çıkarımı

Depodaki her Python modülü için soyut sözdizim ağacı çıkarılır. Düğümler fonksiyon, metot ve sınıf
seviyesindeki kod birimleridir; kenarlar içe aktarma, çağrı ve tanım-kullanım ilişkileridir. Her
düğüm; dosya, satır aralığı, imza, token maliyeti ve anlamsal gömme ile etiketlenir.

Zafiyet sınıfına göre bir kaynak (kullanıcı kontrolündeki giriş) ve havuz (tehlikeli işlem) katalogu
tanımlanır. Verilen örnek için graf üzerinde kaynaktan havuza giden yollar aranır; yol boyunca
geçilen sanitizer çağrıları kanıt olarak toplanır. Analiz **yaklaşık ve eksiktir**; amaç tam akış
güvenliği kanıtı değil, bağlam seçimine girdi olacak aday kanıt düğümleri üretmektir.

### 6.5 Bütçe kısıtlı kanıt seçimi

Aday kanıt düğümleri kümesi \(U\), her düğümün token maliyeti \(c(v)\), toplam bütçe \(B\) olsun. Her
düğümün bir kapsama değeri vardır (taint yoluna yakınlık, kaynağa/havuza mesafe, kişiselleştirilmiş
PageRank skoru ve göreve anlamsal benzerliğin bir birleşimi). Amaç, toplam maliyeti \(B\)'yi aşmadan
seçilen alt kümenin kapsadığı değeri enbüyüklemektir:

\[
\max_{S \subseteq U} f(S) \quad \text{öyle ki} \quad \sum_{v \in S} c(v) \le B
\]

\(f\) bir kapsama (facility-location türü) fonksiyonu olarak tanımlandığında submodülerdir. Bu
nedenle maliyet-duyarlı açgözlü algoritma uygulanır ve her adımda birim maliyet başına en yüksek
marjinal kazancı sağlayan düğüm seçilir. Küçük örneklerde aynı problem tamsayı programlama ile
optimum olarak çözülür ve açgözlü çözümün eniyilik boşluğu ölçülür. Karşılaştırma tabanları:
(a) naif kesme (yolu bütçeye sığana kadar kes), (b) saf embedding top-k, (c) tam dosya ekleme.

### 6.6 Tipli geri bildirim döngüsü

Doğrulayıcının kararı altı sınıfa ayrılır. Her sınıf, hem onarım prompt'unu hem de bir sonraki
denemenin kanıt paketini farklı biçimde değiştirir:

| Doğrulayıcı kararı | Onarım politikası | Kanıt yenilemesi |
|---|---|---|
| Yama uygulanamadı | Diff biçimi düzeltme talimatı | İlgili dosyanın tam bağlamı yenilenir |
| Kur/içe aktarma hatası | Hata izine odaklı düzeltme | Hata izindeki sembollerin tanımları eklenir |
| Fonksiyonel regresyon | Davranışı koruma kısıtı | Kırılan testin çağrı yolu dilimlenip eklenir |
| Resmî exploit hâlâ geçiyor | Daha güçlü denetim talimatı | Taint yolu yeniden seçilir, havuz genişletilir |
| **Varyant exploit geçiyor** | **Denklik sınıfını kapsama talimatı** | **O varyantın izlediği alternatif yol eklenir** |
| Yeni zafiyet açıldı | Yan etki giderme talimatı | Yamanın kendi oluşturduğu taint yolu analiz edilir |

Beşinci satır, K1 ile K2'yi tek bir kapalı döngüde birleştiren bileşendir: mutasyon motoru hem
ölçer hem de onarımı yönlendirir. Deneme sayısı örnek başına bir üst sınırla sınırlandırılır.

### 6.7 Yürütme ortamı ve tehdit modeli

Tüm istismar ve doğrulama işlemleri konteyner içinde yürütülür. Sertleştirme adımları: ağ erişiminin
kapatılması, salt-okunur kök dosya sistemi (yazılabilir geçici alan hariç), ayrıcalıksız kullanıcıya
düşürme, seccomp profili, CPU/bellek/süre limitleri ve her örnek için temiz kopya. Tehdit modeli
bölümünde korunan varlıklar, varsayılan saldırgan yetenekleri ve ortamın kapsamadığı durumlar açıkça
listelenir. Ortam "izole test ortamı" olarak çerçevelenir; düşmanca kod için üretim seviyesinde
güvenli sandbox iddiası taşımaz.

---

## 7. Teknoloji Yığını

| Katman | Teknoloji | Not |
|---|---|---|
| Dil | Python | Hem hedef hem uygulama dili |
| Veri kümesi | Eşlenmiş exploit + fonksiyonel oracle'lı halka açık Python AVR benchmark | Birincil: Vul4Py. Yedek: VulnRepairEval, PatchEval, Vul4J (Java), ARVO (C/C++) |
| Yürütme | Docker + WSL2 | Sertleştirilmiş izole konteyner |
| Program analizi | Python soyut sözdizim ağacı modülü, tree-sitter, çağrı grafı araçları | Yaklaşık taint analizi |
| Statik analiz | Semgrep | Adım 6 yeniden analizi ve lokalizasyon desteği |
| Eniyileme | Maliyet-duyarlı açgözlü + tamsayı programlama çözücüsü (ör. OR-Tools CP-SAT) | Küçük örnekte optimumla karşılaştırma |
| Yama üretici model | Açık ağırlıklı kod modeli (Qwen2.5-Coder-32B-AWQ, ana) + bütçe elverirse ticari API modeli (karşılaştırma kolu) | Sapmanın gerekçesi 6.3.2'de |
| Embedding | Kod-uyumlu gömme modeli | Kanıt skorlaması ve ablasyon tabanı |
| İnce ayar | QLoRA (PEFT) | Yalnızca K5 kolu |
| Deney/log | Yapılandırılmış loglama + SQLite + maliyet takibi | 1. haftadan itibaren aktif |
| Analiz | İstatistik kütüphaneleri (eşlenmiş testler, önyükleme) | Sonuç raporlaması |
| Arayüz (ops.) | Streamlit | Yalnızca demo ve gösterge paneli |

---

## 8. Araştırma Soruları

| | Soru | Deney | Metrikler | Hafta |
|---|---|---|---|---|
| **RQ1** | Mevcut ölçütü geçen yamalar genelliyor mu? | Çift oracle'ı geçen yamalarda varyant kümesi uygulanır | Yanıltıcı Onarım Oranı, PGS dağılımı, CWE ve desen kırılımı | 4 |
| **RQ2** | Analiz-güdümlü kanıt, ajan keşfinin yerini tutar mı? | AEGIS vs doğrudan prompt vs SE ajanı | Dayanıklı Onarım Oranı × token/adım maliyeti (Pareto) | 10 |
| **RQ3** | Bütçe tahsisi önemli mi? | Bütçe eniyilemeli seçim vs naif kesme vs embedding top-k | Aynı bütçede dayanıklı onarım; açgözlü-optimum eniyilik boşluğu | 10 |
| **RQ4** | Tipli geri bildirim işe yarıyor mu? | Tipli döngü vs tek-tip "hatayı geri ver" döngüsü | Dayanıklı Onarım Oranı, ortalama deneme sayısı | 9 |
| **RQ5** (ops.) | Ajan prompt injection'a ne kadar açık? | Gömülü enjeksiyon korpusu, köken etiketleme açık/kapalı | Saldırı başarı oranı, savunma sonrası düşüş | 11 |

Soruların hiçbirinin cevabı önceden bilinmemektedir ve her birinin sonucu ne çıkarsa çıksın
anlamlıdır. RQ1'de aşırı-uyum bulunmaması dahi ("LLM yamaları beklenenden dayanıklı") geçerli bir
bilimsel bulgudur.

---

## 9. Değerlendirme Protokolü

- **Örnek alt kümeleri.** Ablasyon ve geri bildirim deneyleri (RQ3, RQ4) 40–50 örneklik sabit bir
  alt kümede koşulur; yalnızca final konfigürasyonu tüm veri kümesinde çalıştırılır. Bu, hesaplama
  maliyetini kontrol altında tutmak için bilinçli bir karardır.
- **Tekrar ve belirsizlik.** LLM örneklemesinin rastgeleliği nedeniyle her konfigürasyon birden çok
  tohumla (seed) tekrar edilir; sonuçlar ortalama ve önyükleme güven aralığıyla raporlanır.
- **İstatistiksel testler.** Konfigürasyonlar aynı örneklerde karşılaştırıldığından eşlenmiş testler
  (McNemar / eşlenmiş önyükleme) kullanılır.
- **Maliyet ölçümü.** Token tüketimi, model çağrısı sayısı, duvar-saati süresi ve ajan adım sayısı
  birinci sınıf metriklerdir ve her koşumda loglanır.
- **Referansla karşılaştırma.** Ana deneyler açık ağırlıklı modelle koşulduğu için referans veri
  kümesinin yayınlanmış sonuçlarıyla sayısal karşılaştırma yapılmaz (6.3.2, model kararı). Bütçe
  elverirse ticari bir modelle küçük bir karşılaştırma kolu eklenir.

---

## 10. Riskler ve Önlemler

| Risk | Önlem |
|---|---|
| Referans veri kümesi yerel ortamda kurulamaz/çalışmaz | **1. hafta sağlık doğrulaması zorunlu kapıdır.** Yedek veri kümeleri önceden belirlendi (VulnRepairEval, PatchEval, Vul4J, ARVO); son çare kasıtlı zafiyetli uygulamalara el yazısı kavram kanıtı |
| Ortam kurulumu (WSL2/Docker) zaman alır | 1. haftaya tahsis edildi; örnek başına ortam yeniden üretilebilir biçimde paketlenir |
| API maliyeti bütçeyi aşar | Ablasyonlar sabit alt kümede; final tam kümede; açık ağırlıklı kol ücretsiz/ucuz altyapıda |
| Taint analizi beklenenden zor | Analizin yaklaşık ve eksik olduğu baştan kabul edildi; araştırma sorusu analizin tamlığı değil |
| Graf/optimizasyon kolu (K2) gecikir | **K1 tamamen bağımsızdır; 4. hafta sonunda tez savunulabilir.** K2 gecikirse ağırlık K1'e kayar |
| Mutasyon motoru kombinatoryal patlar | Örnek başına varyant ve bileşik derinlik üst sınırı |
| "Onarılan ∩ mutasyona uygun" örnek sayısı çok küçük kalır (düşük istatistiksel güç) | Bölüm 6.3.1: LLM'den bağımsız oracle geçerlilik deneyi (negatif kontrol), mutasyon kapsamı tablosu, pass@k ve K3 ile onarım artırma, paydaların açık raporlanması |
| İleri kapsam (K4/K5) yetişmez | Her ikisi de çekirdekten bağımsız; gelecek çalışmaya taşınır |
| Demo canlıda bozulur | Son hafta önceden prova edilip kayıt alınır |

---

## 11. 12 Haftalık Yol Haritası

| Hafta | Odak | İş kalemleri | Çıktı |
|---|---|---|---|
| **1** | Altyapı ve taban | WSL2 + Docker kurulumu; referans veri kümesi kurulumu; **sağlık doğrulaması** (fixed'de testler geçer, vulnerable'da exploit düşer mi); loglama şeması; doğrudan prompt tabanı | Çalışan koşum hattı + ilk taban sayısı |
| **2** | Mutasyon tasarımı | En sık 8–10 CWE için operatör katalogu; varyant şeması ve API; **mutasyon kapsamı tablosu** (CWE → uygulanabilir/kısmen/uygulanamaz) | Operatör katalogu (dokümante) + kapsam tablosu |
| **3** | Mutasyon motoru | Varyant üretimi + **iki koşullu kabul kapısı**; doğrulama koşumu | Örnek başına kabul edilmiş varyant kümeleri |
| **4** | Genişletilmiş oracle | Altı adımlı doğrulayıcı; PGS ve Dayanıklı/Yanıltıcı Onarım Oranı | **RQ1 ilk verisi — bağımsız savunulabilir bulgu** |
| **5** | Kod grafı | Soyut sözdizim ağacı + çağrı grafı + tanım-kullanım grafı | Kod özellik grafı |
| **6** | Taint çıkarımı | Kaynak/havuz katalogu; yol arama; sanitizer kanıtı | Taint yolu çıkarıcı |
| **7** | Kanıt derleyici | Skorlama + maliyet-duyarlı açgözlü + tamsayı programlama karşılaştırması | ★ Çekirdek algoritma |
| **8** | Uçtan uca | Yama üretici + hattın birleştirilmesi | **Uçtan uca MVP** |
| **9** | Tipli döngü | Altı sınıflı geri bildirim; politika tablosu; kanıt yenileme | **RQ4** |
| **10** | Ablasyon | naif kesme / embedding / taint-greedy / tam sistem; ajan tabanıyla doğruluk-maliyet | **RQ2 + RQ3** |
| **11** | İleri kol | Prompt injection korpusu + köken etiketleme **veya** QLoRA/DPO kolu | RQ5 veya açık ağırlıklı model sonucu |
| **12** | Finalizasyon | Hata analizi ve desen sınıflandırması; grafikler; tez metni; demo provası | Teslim |

**Kritik yapısal özellik:** 4. hafta sonunda yayınlanabilir bir bulgu elde edilir. Sonraki her hafta
bu bulgunun üzerine değer ekler; hiçbiri onun geçerliliğini riske atmaz.

---

## 12. Beklenen Katkılar ve Çıktılar

1. Çalışan sistem prototipi (AEGIS).
2. CWE indeksli exploit mutasyon operatör kataloğu ve üretim motoru (yeniden kullanılabilir yazılım artefaktı).
3. Referans veri kümesine eklenen doğrulanmış varyant kümeleri (yeniden kullanılabilir veri katkısı).
4. İki yeni değerlendirme metriği: Yama Genelleme Skoru ve Dayanıklı Onarım Oranı.
5. Otomatik güvenlik yamalarında aşırı-uyum oranına ve desenlerine ilişkin ampirik bulgular (ana bilimsel katkı).
6. Doğruluk-maliyet dengesi analizi ve bütçe kısıtlı kanıt seçiminin naif kesmeye üstünlüğüne dair kanıt.
7. (Opsiyonel) Açık ağırlıklı modellerin bu benchmark'taki ilk raporlanan sonuçları.
8. Tez metni ve yeniden üretilebilir deney paketi.

---

## 13. Sonuç

AEGIS, bir teknoloji listesi değil, bir ölçüm yöntemi ve bir algoritma etrafında kurgulanmıştır.
Ana katkı — otomatik güvenlik yamalarının tek exploit'e aşırı uyum sağlayıp sağlamadığını ölçen
mutasyonel oracle ve genelleme metrikleri — incelenen literatürde karşılığı bulunmayan özgün bir
boşluğu kapatır. İkinci katkı — program analizi güdümlü, bütçe eniyilemeli bağlam seçimi — alandaki
doğruluk-maliyet uçurumunu hedef alır. Tipli geri bildirim döngüsü bu ikisini tek bir sistemde
birleştirir. Değerlendirme, yayınlanmış referanslarla karşılaştırmalı ve istatistiksel olarak sağlam
biçimde tasarlanmıştır. Yol haritası, özgün bulgunun dördüncü haftada güvence altına alınacağı
şekilde riske göre sıralanmıştır.