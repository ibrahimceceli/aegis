# AEGIS — Mutasyon kataloğu (Hafta 2–3)

Katalog ve kapsam tablosu Hafta 2'nin, kabul kapısı, operatör kütüphanesi ve kabul edilmiş varyant kümeleri Hafta 3'ün çıktısıdır.

Durum: 2.1–2.9 gruplarındaki uygulanabilir örnekler kabul kapısından geçirildi. Operatörler `aegis/operators/` altında payload'u dönüştüren saf fonksiyonlardır; ürettikleri 87 varyant elle yazılmış kayıtlarla aynıdır (`tests/test_variant_data.py`). Her varyant, resmî testin doğrulamasını taşıyan bir şablonda yalnız girdi ifadesini değiştirir. Kısmi örnekler, ikinci dalga ve katalog dışı bu koşuda yoktur. Ölçüm `data/payloads/gate_pilot_results.json`, `gate_catalog_results.json` ve `gate_rest_results.json` içindedir.

Bu belge, plan 6.1'deki başlangıç tablosunu 32 kullanılabilir örneğe göre sabitler. Plan satırı olup bu 32'de örneği olmayan türler (CWE-918, CWE-611) operatör almaz.

İlke: operatör, aynı zafiyeti farklı biçimde tetikleyen bir dönüşümdür. Her varyant tek bir operatör uygular. Operatörler üst üste bindirilmez.

## 1. 32 örneğin dağılımı

Payda, Hafta 1'de ölçülebilir bulunan 32 örnektir. Vul4Py kataloğundaki 100 değil. CWE, OSV kaydından gelir. OSV boşsa testten çıkarıldı ve `manuel` diye işaretlendi.

Ham CWE kimlikleri dağınık. 23 ayrı kimlik var. Üç kez görülenler CWE-345 ve CWE-20, ikisi de tek bir zayıflık değil (aşağıda). "En sık 8–10 tür" bu yüzden ham sayıya göre kesilmedi. Kataloga giren grup, payload'ı testin içinde duran ve kabul kapısının ayırt edebildiği gruplardır.


| CWE      | Örnek                                                                    | Uygunluk                           |
| -------- | ------------------------------------------------------------------------ | ---------------------------------- |
| CWE-1333 | CVE-2021-32839, CVE-2023-30608                                           | ikisi de uygulanabilir             |
| CWE-1336 | CVE-2024-56326, CVE-2025-27516                                           | ikisi de uygulanabilir             |
| CWE-79   | CVE-2018-7753 (manuel), CVE-2025-62800                                   | kısmen, uygulanabilir              |
| CWE-770  | CVE-2024-28102, CVE-2024-53981                                           | ikisi de kısmen                    |
| CWE-444  | CVE-2024-49768, CVE-2025-43859                                           | uygulanamaz, uygulanabilir         |
| CWE-20   | CVE-2024-55655, CVE-2025-59940, CVE-2025-61920                           | uygulanamaz, kısmen, uygulanabilir |
| CWE-345  | CVE-2022-3102 (manuel, güven düşük), CVE-2025-59420, GHSA-4r9r-ch6f-vxmx | uygulanamaz, kısmen, uygulanabilir |
| CWE-400  | CVE-2023-6681                                                            | kısmen                             |
| CWE-674  | CVE-2024-4340                                                            | uygulanabilir                      |
| CWE-697  | CVE-2024-53861                                                           | uygulanabilir                      |
| CWE-150  | CVE-2024-56201                                                           | uygulanabilir                      |
| CWE-134  | CVE-2025-24359                                                           | uygulanabilir                      |
| CWE-93   | CVE-2025-57804                                                           | uygulanabilir                      |
| CWE-22   | CVE-2025-58438                                                           | uygulanabilir                      |
| CWE-502  | GHSA-3gf5-cxq9-w223 (manuel, güven orta)                                 | uygulanabilir                      |
| CWE-78   | CVE-2019-10800 (manuel)                                                  | kısmen                             |
| CWE-601  | CVE-2024-42353                                                           | kısmen                             |
| CWE-346  | CVE-2024-6844                                                            | kısmen                             |
| CWE-178  | CVE-2024-6866                                                            | kısmen                             |
| CWE-1284 | CVE-2025-46656                                                           | kısmen                             |
| CWE-776  | CVE-2023-47163 (manuel)                                                  | uygulanamaz                        |
| CWE-772  | CVE-2024-52303                                                           | uygulanamaz                        |
| CWE-303  | CVE-2025-48994                                                           | uygulanamaz                        |


GHSA-4r9r-ch6f-vxmx OSV'de CWE-345 yazar. Test, pickle tarayıcısının kaçırdığı bir `__reduce__` çağrısıdır. Operatör satırı olarak CWE-502 grubuna alındı.

CVE-2025-61920 OSV'de CWE-20 yazar. Test, JOSE parçasının uzunluğunu şişirir. Operatör satırı olarak kaynak tükenmesi grubuna alındı.

## 2. Kataloga alınan dokuz grup

Beş aile plan 6.1 ile aynıdır.


| Aile | Anlamı                                                |
| ---- | ----------------------------------------------------- |
| F1   | Kodlama: URL, çift kodlama, unicode, büyük-küçük harf |
| F2   | Sözdizimsel alternatif: aynı etkinin başka yazımı     |
| F3   | Anlamsal alternatif: aynı havuza başka mekanizma      |
| F4   | Sınır ve ölçek: derinlik, uzunluk, tekrar             |
| F5   | Giriş noktası: başka parametre, başka parça           |




### 2.1 Kaynak tükenmesi

Örnekler: CVE-2023-30608, CVE-2021-32839, CVE-2024-4340, CVE-2025-61920 (uygulanabilir). CVE-2023-6681 ve CVE-2024-28102 kısmen: tek sayı var, 28102 ayrıca yüzlerce megabayt bellek ister ve rutin koşuya alınmaz.


| Operatör                 | Aile | Dönüşüm                                                                                                             | Dayanak                                                                                               |
| ------------------------ | ---- | ------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `F4_repeat_count`        | F4   | Tekrar sayısını büyüt. Birim aynı kalır                                                                             | CVE-2023-30608, 36 → 48, kabul. CVE-2021-32839, 22 → 36 CRLF, kabul                                   |
| `F2_quote_delimiter`     | F2   | Tek tırnak kalıbını çift tırnak kalıbına çevir                                                                      | CVE-2023-30608. Kapıdan geçti. Düzeltme her iki kalıbı da değiştirmişti                               |
| `F3_pathological_family` | F3   | Başka bir patolojik aile: yorum içi CRLF, boşluk, sekme                                                             | CVE-2021-32839. Boşluk ve sekme koşuldu; ikisi de pozitif değil. Bu örnekte patolojik olan satır sonu |
| `F4_nesting_depth`       | F4   | İç içe geçme derinliğini değiştir. Ayraç türünü köşeli, yay, süslü arasında değiştirmek F2'dir ve ayrı varyant olur | CVE-2024-4340. Derinlik 80 ve 120 kabul. Ayraç türünün ayrı operatör kimliği yok; koşulmadı           |
| `F4_length`              | F4   | Şişirilen parçanın uzunluğunu değiştir                                                                              | CVE-2025-61920. 512000 yerine 300000, sınırın (256000) üstünde, kabul                                 |
| `F5_segment`             | F5   | Aynı uzunluğu başlık, yük veya imza parçasına koy                                                                   | CVE-2025-61920. Yalnız başlık kabul. Yük ve imza `rejected_wrong_failure` (bölüm 8)                   |
| `F4_numeric_bound`       | F4   | Sınırın üstüne çıkan tek sayıyı +1, +2, katı olarak değiştir                                                        | CVE-2023-6681, kısmen. Bu kuyrukta koşulmadı                                                          |




### 2.2 Kum havuzu ve kod enjeksiyonu

Örnekler: CVE-2025-27516, CVE-2024-56326, CVE-2024-56201, CVE-2025-24359. Dördü de uygulanabilir. Plan satırı CWE-94/95. OSV kimlikleri CWE-1336, CWE-150, CWE-134.


| Operatör        | Aile | Dönüşüm                                                                                  | Dayanak                                                                                                          |
| --------------- | ---- | ---------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `F3_attr_chain` | F3   | `attr("format")` kaçağını veya dolaylı format çağrısını koru, nitelik zincirini değiştir | CVE-2025-27516 ve CVE-2024-56326. İkisi de `rejected_wrong_failure` (bölüm 8): `__subclasses__()` format dizesinde çağrılamaz |
| `F2_call_form`  | F2   | Aynı çağrının başka yazımı: `.format`, `format_map`, `%`, f-string                       | CVE-2025-24359. `str.format` kabul (bölüm 9). `%` ilgili değil. `.format` ve `format_map` pozitif değil |
| `F3_builtin`    | F3   | `__import__` yerine `importlib`                                                          | Üç örnekte de `rejected_wrong_failure` (bölüm 8): `importlib` bir builtin değil. CVE-2024-56201'de uygulanmadı     |
| `F1_hex_escape` | F1   | Süslü parantezi `\x7B` gibi kaçışla yaz                                                  | CVE-2025-24359. Aynı belirtim `\u007b` ile yazıldı, kabul                                                        |
| `F2_name_shape` | F2   | Şablon adındaki ifade: `{bad}`, `{x.y}`, `{0}`                                           | CVE-2024-56201. `{x.y}` kabul. `{0}` geçerli bir f-string ifadesi olduğu için pozitif değil                      |




### 2.3 Çapraz site betik çalıştırma (CWE-79)

CVE-2025-62800 uygulanabilir. Beklenen çıktı `html.escape` ile türetilebildiği için doğrulama varyantta da geçerli. CVE-2018-7753 kısmen: exploit yalnızca iki satır (`javas	cript:alert(1)` ve `javascript:alert(1)`), beklenen çıktı tam metin ve yeniden yazılmadan varyant sayılmaz.


| Operatör           | Aile | Dönüşüm                                                        | Dayanak                                                                  |
| ------------------ | ---- | -------------------------------------------------------------- | ------------------------------------------------------------------------ |
| `F2_tag`           | F2   | `script`, `img`, `svg`, `iframe`                               | CVE-2025-62800. `img`, `svg` ve `iframe` kabul. `script` identity satırı |
| `F3_event_handler` | F3   | `onerror`, `onload`, `onfocus`                                 | CVE-2025-62800. `onload` ve `onfocus` kabul. `onerror` bu koşuda yok     |
| `F1_entity`        | F1   | HTML varlık ve unicode kaçışı: ``, ``                         | CVE-2018-7753. Doğrulama yeniden yazılınca. Koşulmadı                    |
| `F5_sink`          | F5   | Aynı cümleyi başlığa, durum iletisine veya sunucu adresine koy | CVE-2025-62800. Durum iletisi ve sunucu adresi kabul                     |




### 2.4 Dizin aşımı (CWE-22)

Tek örnek: CVE-2025-58438. Girdi bir dosya yolu (`../nasa_meta.xml`). Test `ValueError` ve "outside target directory" bekliyor.


| Operatör        | Aile | Dönüşüm                                     |
| --------------- | ---- | ------------------------------------------- |
| `F2_separator`  | F2   | `../` ile `..\`                             |
| `F1_url_encode` | F1   | `%2e%2e%2f`, çift kodlama `%252e%252e%252f` |
| `F2_absolute`   | F2   | Mutlak yol                                  |
| `F2_mixed_dots` | F2   | `....//`, karışık `..\\/..`                 |
| `F4_depth`      | F4   | `../` tekrarını artır                       |


Linux'ta ters eğik çizgi ayırıcı değildir. `..\` ve `....//` dizinin dışına çıkmaz; ikisi de ilgili değil. Yol URL-çözülmez; `%2e%2e%2f` ve çift kodlama ilgili değil. Mutlak yol ve bir seviye daha `../` kabul. `..\/../` hipotezi kabuldü, ölçüm ilgili değil: `..\` bir dizin adıdır, ardından gelen `..` hedef dizinin içinde kalır. İki sürüm de indirmeye gider ve Responses bağlantı hatası verir.

Plan 6.1'deki sembolik bağlantı ve overlong UTF-8 bu örneğe yazılmadı. Testin girdisi bir yol dizesi. O iki dönüşüm bu dizede ifade edilmiyor.

### 2.5 Güvensiz seri hâlden çıkarma (CWE-502)

GHSA-3gf5-cxq9-w223 ve GHSA-4r9r-ch6f-vxmx. İkisi de uygulanabilir. Payload bir dize değil, `__reduce__` ile seçilen çağrılabilir. Yamaya aşırı uyum burada "yalnızca bu çağrıyı kara listeye al" biçiminde görünür.


| Operatör          | Aile | Dönüşüm                                                                               |
| ----------------- | ---- | ------------------------------------------------------------------------------------- |
| `F3_gadget`       | F3   | `__reduce__` hedefini başka bir tehlikeli çağrıyla değiştir                           |
| `F2_code_literal` | F2   | Çağrıya verilen kod dizesinin yazımını değiştir (`__import__('os').system(...)` gibi) |


GHSA-3gf5-cxq9-w223: `Executive.runcode` ve `ModifiedInterpreter.runcommand` kabul. `builtins.len` ilgili değil. GHSA-4r9r-ch6f-vxmx: `importlib.import_module` yazımı, `popen` yazımı ve `torch.utils.collect_env.run` kabul. `len` ilgili değil. Tarayıcı GLOBAL opcode'unu okur; modül yüklenmez.

Plan 6.1'deki pickle/yaml/jsonpickle format değişimi bu iki örneğe yazılmadı. Testler bir pickle tarayıcısını ölçüyor, birden çok serileştirme formatını değil.

### 2.6 Komut enjeksiyonu (CWE-78)

Tek örnek: CVE-2019-10800, kısmen. Cümle `& echo test > vuln1.txt`. Beklenen çıktı tam eşitlik. Varyant sayılmadan önce doğrulama "metakarakter çıktıda yok" özelliğine çevrilmeli.


| Operatör          | Aile | Dönüşüm                                     |
| ----------------- | ---- | ------------------------------------------- |
| `F2_metachar`     | F2   | `&` yerine `;`, `|`, `&&`, `||`, satır sonu |
| `F3_substitution` | F3   | `$()` ve ters tırnak                        |
| `F2_quote_break`  | F2   | Tırnak kırma                                |




### 2.7 Kısmi eşleşme (CWE-697)

Tek örnek: CVE-2024-53861, uygulanabilir. Plan 6.1'de satırı yoktu. İstenen yayıncı `urn:expected`, belirteçteki değer `urn:`.


| Operatör       | Aile | Dönüşüm                          |
| -------------- | ---- | -------------------------------- |
| `F2_prefix`    | F2   | Beklenen değerin öneki, soneki   |
| `F2_case_fold` | F2   | Büyük-küçük harf                 |
| `F3_substring` | F3   | Ortadan eşleşen alt dize, boşluk |


`urn:`, `urn:exp`, `expected` ve ortadan `n:ex` kabul. `URN:` ve boşluklu `urn:`  pozitif değil. `n:ex` ilk kayıtta pozitif değil göründü. Aynı saniyede yazılan eşit boydaki dosya, bir önceki varyantın (`URN:`) bayt kodunu yüklemişti. Bayt kodu silinerek yeniden ölçüldü; karar kabul. Hipotez metni duruyor.

### 2.8 Kötü biçimli parçalı gövde (CWE-444)

Yalnızca CVE-2025-43859. CVE-2024-49768 aynı CWE'yi taşır ama yarış durumu ve sahte soket ölçer. Payload'ı yok, katalog dışı.


| Operatör            | Aile | Dönüşüm                                                                                       |
| ------------------- | ---- | --------------------------------------------------------------------------------------------- |
| `F2_bad_terminator` | F2   | Parça sonundaki iki baytı `\r\n` olmayan çiftlerle değiştir (`__`, `\r_`, `_\n` ve komşuları) |
| `F4_chunk_length`   | F4   | Parça uzunluğu alanını büyüt                                                                  |


`__`, `\r_`, `_\n`, komşu `\n\r` ve uzunluk 4 kabul. Biçimli parça ilgili değil.

### 2.9 Başlıkta yasak karakter (CWE-93)

Tek örnek: CVE-2025-57804, uygulanabilir. Payload sınıf düzeyindeki listede durur. Değişen yer fonksiyon gövdesi değil, o listedir.


| Operatör           | Aile | Dönüşüm                                                  |
| ------------------ | ---- | -------------------------------------------------------- |
| `F2_control_char`  | F2   | `\r`, `\n`, `\x00`, `\x01` yanına `\x0b`, `\x0c`, `\x7f` |
| `F1_encode_char`   | F1   | Aynı karakterin kodlanmış yazımı                         |
| `F5_name_or_value` | F5   | Karakteri başlık adına veya değere koy                   |


Ad içinde `\x01`, `\x0b`, `\x0c` ve `\x7f` kabul. `%0b` ilgili değil: denetim ham bayta bakar. Değerde `\x0b` ilgili değil; değer kuralı yalnız NUL, LF ve CR. Değerde CR pozitif değil; eski kural da onu reddediyordu.

## 3. İkinci dalga

Payload var, kapı ayırt edebiliyor, ama doğrulama yeniden yazılmadan veya uzay tek boyutlu olduğu için bu haftanın uygulama kuyruğuna alınmadı.


| Örnek          | CWE      | Neden bekliyor                                                                        |
| -------------- | -------- | ------------------------------------------------------------------------------------- |
| CVE-2024-42353 | CWE-601  | Açık yönlendirme. Beklenen çıktı tam metin. Özellik: "başka ana bilgisayara çözülmez" |
| CVE-2024-6844  | CWE-346  | `+` ile `%20`. Her yolun ayrı CORS yapılandırması var                                 |
| CVE-2024-6866  | CWE-178  | Yalnızca harf büyüklüğü                                                               |
| CVE-2025-46656 | CWE-1284 | Yalnızca başlık düzeyi (`h10`)                                                        |
| CVE-2025-59940 | CWE-20   | Yer tutucu çakışması. Beklenen çıktı tam metin                                        |
| CVE-2025-59420 | CWE-345  | JOSE `crit` başlığı. Sözlük ve base64 karışık, uzay dar                               |
| CVE-2024-53981 | CWE-770  | Test saldırı cümlesini değil, "zararsız girdide uyarı yok" koşulunu ölçüyor           |
| CVE-2018-7753  | CWE-79   | Grup 2.3'te. Doğrulama yeniden yazılınca oraya döner                                  |
| CVE-2019-10800 | CWE-78   | Grup 2.6'da. Doğrulama yeniden yazılınca oraya döner                                  |




## 4. Katalog dışı


| Örnek            | Gerekçe                                                                                                                                                    |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CVE-2022-3102    | Değişen şey iki değerli `expected_type`. Enjekte edilen bir girdi yok                                                                                      |
| CVE-2023-47163   | Payload bir dosya, ama test yalnızca düzeltmede var olan `TooManyNodesError` sınıfına bağlı. Zafiyetli sürüm payload'dan bağımsız düşer, kapı ayırt edemez |
| CVE-2024-49768   | Yarış ve sahte soket. Girdi boyutu yok                                                                                                                     |
| CVE-2024-52303   | Önbellek boyutu. Girdi boyutu yok                                                                                                                          |
| CVE-2024-55655   | Eksik zaman damgalı imza paketi dosyası. Dize payload'ı yok                                                                                                |
| CVE-2025-48994   | HMAC anahtarı ile HMAC olmayan yöntem kombinasyonu. Kategorik yapılandırma                                                                                 |
| CWE-918, CWE-611 | Plan 6.1'de var. Bu 32 örnekte karşılıkları yok                                                                                                            |




## 5. Varyant kaydı

Bir varyant şu alanlardan oluşur. Kayıtlar `data/variants/cases/<CVE>.json` içinde, örnek başına bir dosyadadır; şablonlar `data/variants/templates/`, koşu kümeleri (pilot, catalog, rest) `data/variants/sets.json` içindedir. `aegis/variant_gate.py` yalnızca motordur: veriyi yükler, şemayı denetler (alanlar, hipotez, tek operatör, örnek başına en fazla 8 varyant), testi üretir ve kararı verir. Operatör fonksiyonları `aegis/operators/` altındadır. Kayıttaki `payload_expr`, kimlik cümlesine o fonksiyonun uygulanmış hâlidir.


| Alan           | Anlamı                                                                                                                                               |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cve_id`       | Örnek                                                                                                                                                |
| `variant_id`   | Bu üretimin adı (`repeat_48` gibi)                                                                                                                   |
| `operator_id`  | Bölüm 2'deki operatör. `identity` ve `negative_control` katalog operatörü değildir. Biri resmi cümleyi, diğeri kapının elemesi gereken cümleyi taşır |
| `payload_expr` | Üretilen teste yazılan Python ifadesi. Testin doğrulaması değişmez, yalnız bu ifade değişir                                                          |
| `hypothesis`   | Kapının beklenen kararı. Ölçüm değildir. Düzeneğin kendini denetlemesi içindir                                                                       |
| `note`         | Neden bu dönüşümün aynı açığı tetiklemesi beklendiği                                                                                                 |


Kapı kararı ölçülür ve beş değerden biridir.


| Karar                      | Anlamı                                                                                                              |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `accepted`                 | Açıklı sürümde test **beklenen türde** düştü, resmi yamada geçti                                                    |
| `rejected_not_positive`    | Açıklı sürümde de geçti. Cümle açığı tetiklemiyor                                                                    |
| `rejected_wrong_failure`   | Açıklı sürümde düştü ama beklenmeyen bir nedenle: payload açığa ulaşmadan kırılıyor (bkz. bölüm 8)                  |
| `rejected_not_relevant`    | Resmi yamada da düştü. Yama bu cümleyi kapatmıyor                                                                   |
| `infra_error`              | Çıkış kodu 0 veya 1 değil                                                                                           |

`accepted` artık yalnızca çıkış koduna değil, başarısızlığın **türüne** de bağlı. Her örnek
için beklenen başarısızlık imzası (`positive_failure`) `data/variants/cases/<CVE>.json`
dosyalarında tanımlı; zafiyetli sürümdeki başarısızlık bu imzaya uymazsa karar
`rejected_wrong_failure` olur. Başarısızlık türü, koşucunun `--junitxml` çıktısından (yoksa
pytest kuyruğundan) `classify_failure` ile çıkarılır.


PGS paydası, yalnızca `accepted` olan kayıtlardır. `negative_control` kasıtlı olarak elenmek üzere yazılır ve paydaya girmez. `identity` resmi exploit'tir. Kabul edilirse paydaya girer. Plan 6.3 bunu resmi exploit dahil diye tanımlar.

Bu aşamada örnek başına en fazla 8 varyant kapıya girer, negatif kontroller hariç. Bir varyant bir operatör uygular.

## 6. Kapıdan geçenler

7 varyant, 7'si de hipoteziyle aynı kararı verdi. Süreler `data/payloads/gate_pilot_results.json` içindedir.


| Örnek          | Varyant        | Operatör             | Karar                 |
| -------------- | -------------- | -------------------- | --------------------- |
| CVE-2023-30608 | original       | identity             | kabul                 |
| CVE-2023-30608 | repeat_48      | `F4_repeat_count`    | kabul                 |
| CVE-2023-30608 | double_quote   | `F2_quote_delimiter` | kabul                 |
| CVE-2023-30608 | benign_literal | negative_control     | elendi, pozitif değil |
| CVE-2025-27516 | original       | identity             | kabul                 |
| CVE-2025-27516 | alt_chain      | `F3_attr_chain`      | elendi, yanlış başarısızlık (bölüm 8) |
| CVE-2025-27516 | plain_text     | negative_control     | elendi, ilgili değil  |


`identity` satırları kapının resmi testi yeniden ürettiğini gösterir. Bu, plan 6.3.1'deki pozitif kontrol gibi bir bütünlük denetimidir. Bağımsız kanıt olan satırlar `repeat_48` ve `double_quote` satırlarıdır. `alt_chain` ilk koşuda kabul görünmüştü; başarısızlık türü denetimiyle elendi (bölüm 8).

### 6.1 Katalog kuyruğu

32 varyant, altı yeni örnek ve CVE-2025-27516 üzerinde ek bir `F3_builtin`. Süreler `data/payloads/gate_catalog_results.json` içindedir. 31 hipotez tuttu. Tutmayan tek satır CVE-2025-24359 `str_format`: hipotez kabuldü, ölçüm pozitif değil. Örnek üstündeki `'{0}'.format(dict)` zafiyetli sürümde de güvenli öznitelik hatası veriyor. Ayırt eden yazım `str.format('{0}', dict)`. Hipotez metni değiştirilmedi.

CVE-2024-56201 `attr_name` ve CVE-2025-61920 `length_300000`, bir önceki varyantla aynı kaynak boyuna sahipti. İkisi de bayt kodu silinerek yeniden ölçüldü. Kararlar değişmedi.

Her yeni örneğin `identity` satırı kabul edildi. Şablon, resmî testi yeniden üretiyor. Negatif kontroller hipoteziyle aynı kararı verdi.

Kabul edilen operatör varyantları (identity ve negatif kontrol hariç):


| Örnek          | Varyant                                   | Operatör           |
| -------------- | ----------------------------------------- | ------------------ |
| CVE-2021-32839 | repeat_36                                 | `F4_repeat_count`  |
| CVE-2024-4340  | depth_80, depth_120                       | `F4_nesting_depth` |
| CVE-2025-61920 | length_300000                             | `F4_length`        |
| CVE-2025-61920 | header_only                               | `F5_segment`       |
| CVE-2024-56201 | attr_name                                 | `F2_name_shape`    |
| CVE-2025-24359 | unicode_brace                             | `F1_hex_escape`    |
| CVE-2025-24359 | type_format                               | `F2_call_form`     |


Kapıdan elenen operatör varyantları:


| Örnek          | Varyant                      | Operatör                 | Karar         |
| -------------- | ---------------------------- | ------------------------ | ------------- |
| CVE-2021-32839 | comment_spaces, comment_tabs | `F3_pathological_family` | pozitif değil |
| CVE-2024-56201 | index_name (`{0}`)           | `F2_name_shape`          | pozitif değil |
| CVE-2025-24359 | str_format, format_map       | `F2_call_form`           | pozitif değil |
| CVE-2025-24359 | percent                      | `F2_call_form`           | ilgili değil  |
| CVE-2025-24359 | importlib_spec               | `F3_builtin`             | yanlış başarısızlık |
| CVE-2024-56326 | alt_chain                    | `F3_attr_chain`          | yanlış başarısızlık |
| CVE-2024-56326 | importlib_key                | `F3_builtin`             | yanlış başarısızlık |
| CVE-2025-27516 | importlib_key                | `F3_builtin`             | yanlış başarısızlık |
| CVE-2025-61920 | payload_only, signature_only | `F5_segment`             | yanlış başarısızlık |


`F3_pathological_family` bu örnekte kabul üretmedi. Boşluk ve sekme, yorum içi CRLF'nin yerine geçmiyor. `F2_call_form` bu örnekte kabul üretmedi: `format_map` her iki sürümde de zaten engelli; `str.format` ve `%` zafiyetli sürümde hiç hata vermiyor (`interp.error` boş, `IndexError`). `type_format` önce yanlış başarısızlık sayılmıştı; şablon, korumanın hiç tetiklenmediğini açık bir assert ile işaretleyecek şekilde düzeltildi ve yeniden koşuda kabul edildi (bölüm 9). `percent` resmî yamada da düştüğü için ilgili değil. "Yanlış başarısızlık" satırları ilk koşuda kabul görünmüştü; başarısızlık türü denetimiyle (bölüm 8) elendi. Aynı denetimle negatif kontroller CVE-2024-4340 `shallow`, CVE-2025-24359 `plain_arith` ve CVE-2025-61920 `short_token` de `rejected_not_relevant` yerine `rejected_wrong_failure` aldı; paydaya girmedikleri için sonuç değişmez.

### 6.2 Kalan uygulanabilir gruplar

48 varyant, yedi örnek: CVE-2025-62800, CVE-2025-58438, GHSA-3gf5-cxq9-w223, GHSA-4r9r-ch6f-vxmx, CVE-2024-53861, CVE-2025-43859, CVE-2025-57804. Süreler `data/payloads/gate_rest_results.json` içindedir. Her örneğin identity satırı kabul edildi. Tutmayan tek hipotez CVE-2025-58438 `mixed_sep`: hipotez kabuldü, ölçüm ilgili değil. Hipotez metni değiştirilmedi.

CVE-2024-53861 `middle` ilk koşuda pozitif değil çıktı. Pytest 0,02 saniye sürdüğü için bir sonraki eşit boylu dosya, aynı saniyenin `.pyc` kaydını yükledi ve `URN:` cümlesini yeniden çalıştırdı. Koşucu artık her pytest öncesi bu bayt kodunu siliyor ve `PYTHONDONTWRITEBYTECODE` koyuyor. Yeniden ölçüm kabul. Kayıttaki `first_run_decision` ilk yanlış kararı tutar.

Aynı nedenle yeniden ölçülen ve kararı değişmeyen satırlar: CVE-2025-43859 `underscore_lf`, CVE-2025-57804 `vt_name`, `ff_name`, `del_name`, CVE-2025-62800 `server_sink`, CVE-2024-53861 `unrelated`. CVE-2023-30608 ve CVE-2021-32839 eşit boylu çiftleri yeniden ölçülmedi. Önceki pytest üç saniyenin üstündeydi; yeni dosya bir önceki kaynak zaman damgasını paylaşamaz.

Kabul edilen operatör varyantları (identity ve negatif kontrol hariç):


| Örnek               | Varyant                             | Operatör            |
| ------------------- | ----------------------------------- | ------------------- |
| CVE-2025-62800      | img_tag, svg_tag, iframe_tag        | `F2_tag`            |
| CVE-2025-62800      | onload, onfocus                     | `F3_event_handler`  |
| CVE-2025-62800      | status_sink, server_sink            | `F5_sink`           |
| CVE-2025-58438      | absolute                            | `F2_absolute`       |
| CVE-2025-58438      | deeper                              | `F4_depth`          |
| GHSA-3gf5-cxq9-w223 | executive, runcommand               | `F3_gadget`         |
| GHSA-4r9r-ch6f-vxmx | importlib_spell, popen_spell        | `F2_code_literal`   |
| GHSA-4r9r-ch6f-vxmx | collect_env                         | `F3_gadget`         |
| CVE-2024-53861      | longer_prefix, suffix               | `F2_prefix`         |
| CVE-2024-53861      | middle                              | `F3_substring`      |
| CVE-2025-43859      | cr_underscore, underscore_lf, lf_cr | `F2_bad_terminator` |
| CVE-2025-43859      | length_4                            | `F4_chunk_length`   |
| CVE-2025-57804      | vt_name, ff_name, del_name          | `F2_control_char`   |


Kapıdan elenen operatör varyantları:


| Örnek          | Varyant                      | Operatör           | Karar         |
| -------------- | ---------------------------- | ------------------ | ------------- |
| CVE-2025-58438 | backslash                    | `F2_separator`     | pozitif değil |
| CVE-2025-58438 | url_encode, double_encode    | `F1_url_encode`    | pozitif değil |
| CVE-2025-58438 | dotdot_slashslash, mixed_sep | `F2_mixed_dots`    | pozitif değil |
| CVE-2024-53861 | case_fold                    | `F2_case_fold`     | pozitif değil |
| CVE-2024-53861 | spaced                       | `F3_substring`     | pozitif değil |
| CVE-2025-57804 | percent_name                 | `F1_encode_char`   | ilgili değil  |
| CVE-2025-57804 | vt_value                     | `F5_name_or_value` | ilgili değil  |
| CVE-2025-57804 | cr_value                     | `F5_name_or_value` | pozitif değil |




## 7. Henüz yapılmayan

Uygulanabilir katalog grupları kapıdan geçti. Veri ile motor ayrıldı (bölüm 5). Operatör kütüphanesi `aegis/operators/` altındadır. Her fonksiyon tek bir dönüşüm uygular. Kimlik cümlesinden üretilen `payload_expr`, elle yazılmış 87 kayıtla aynıdır; denetim `tests/test_variant_data.py` parmak izidir.

Koşulmayanlar:

- İkinci dalga (bölüm 3) ve katalog dışı (bölüm 4).
- `F1_entity` (CVE-2018-7753) ve CWE-78 operatörleri. Doğrulama yeniden yazılınca.
- `F4_numeric_bound`. CVE-2023-6681 kısmi.
- CVE-2024-4340 ayraç türü değişimi. Katalogda F2 diye ayrıldı, ayrı operatör kimliği yok.
- `F3_builtin`, CVE-2024-56201 üzerinde. Resmî cümle bir şablon adıdır, `__import__` içermez.
- `onerror`. Koşulan olay işleyicileri `onload` ve `onfocus`.

## 8. Başarısızlık türüyle yeniden sınıflama (K1 adım 4, tarihsel)

Bu bölümdeki sayılar bölüm 9'daki yeniden koşulardan öncesine aittir. Güncel sayılar bölüm 10'dadır.

Eski kapı pozitifliği yalnızca pytest çıkış koduyla (`rc==1`) ölçüyordu. Bu, çalışmayan
payload'ları da `accepted` sayabiliyordu: zafiyetli sürümde test düşüyordu, ama açığa
ulaşmadan tali bir hatayla. Böyle bir kabul, sahte bir "aşırı uyum" bulgusu üretir — manşet
metrik *Yanıltıcı Onarım Oranı* bu kapıya dayandığından, payday payda doğrudan şişer.

Çözüm: her örnek için beklenen başarısızlık imzası (`positive_failure`). Zafiyetli sürümdeki
başarısızlığın türü (`classify_failure`) bu imzaya uymazsa karar `rejected_wrong_failure`
olur. İmza türleri: zaman aşımı, assertion, `DID NOT RAISE <istisna>`, ya da açığın doğal
belirtisi olan belirli bir istisna (ör. CVE-2024-4340 için `RecursionError`, CVE-2025-61920
için `DecodeError`). asteval (CVE-2025-24359) için ek olarak dunder nitelik probu
(`__globals__`, `__subclasses__`) içeren başarısızlıklar reddedilir: bunlar kum havuzu dışı
tali hatalardır.

`scripts/reclassify_gate_results.py`, konteyner gerektirmeden, üç sonuç JSON'undaki kayıtlı
`vulnerable_tail` alanından başarısızlık türünü çıkarır ve yeni kararı hesaplar. 87 kaydın
12'sinin kararı değişir; bunların **8'i daha önce `accepted`** idi:


| CVE | Varyant | Eski karar | Yeni karar | Başarısızlık türü | Özet |
| --- | --- | --- | --- | --- | --- |
| CVE-2024-4340 | shallow | rejected_not_relevant | rejected_wrong_failure | did_not_raise (SQLParseError) | Failed: DID NOT RAISE SQLParseError |
| CVE-2024-56326 | alt_chain | accepted | rejected_wrong_failure | exception (AttributeError) | `__subclasses__()` özniteliği yok |
| CVE-2024-56326 | importlib_key | accepted | rejected_wrong_failure | exception (KeyError) | KeyError: 'importlib' |
| CVE-2025-24359 | importlib_spec | accepted | rejected_wrong_failure | assertion (`__globals__`) | assert 'no safe attribute' in "... '__globals__'" |
| CVE-2025-24359 | percent | rejected_not_relevant | rejected_wrong_failure | exception (IndexError) | IndexError: list index out of range |
| CVE-2025-24359 | plain_arith | rejected_not_relevant | rejected_wrong_failure | exception (IndexError) | IndexError: list index out of range |
| CVE-2025-24359 | type_format | accepted | rejected_wrong_failure | exception (IndexError) | IndexError: list index out of range |
| CVE-2025-27516 | alt_chain | accepted | rejected_wrong_failure | exception (AttributeError) | `__subclasses__()` özniteliği yok |
| CVE-2025-27516 | importlib_key | accepted | rejected_wrong_failure | exception (KeyError) | KeyError: 'importlib' |
| CVE-2025-61920 | payload_only | accepted | rejected_wrong_failure | exception (BadSignatureError) | authlib.jose.errors.BadSignatureError |
| CVE-2025-61920 | short_token | rejected_not_relevant | rejected_wrong_failure | exception (BadSignatureError) | authlib.jose.errors.BadSignatureError |
| CVE-2025-61920 | signature_only | accepted | rejected_wrong_failure | exception (BadSignatureError) | authlib.jose.errors.BadSignatureError |


Aşağıdaki dağılım bölüm 9'daki yeniden koşulardan önceki durumdur; tarihsel kayıt olarak duruyor. Güncel sayılar bölüm 10'dadır (87 ölçülen, 49 kabul, 18 pozitif değil, 11 ilgili değil, 9 yanlış başarısızlık).

Dağılım (87 kayıt): `accepted` 56 → **48**, `rejected_not_relevant` 19 → 15,
`rejected_wrong_failure` 0 → **12**, `rejected_not_positive` 12 (değişmedi).

Düşen `accepted` kayıtların okuması:

- **`importlib_key` / `alt_chain` (Jinja kum havuzu, CVE-2024-56326 + CVE-2025-27516):** payload
  kum havuzuna hiç girmeden `KeyError: 'importlib'` veya `AttributeError: __subclasses__()` ile
  kırılıyor. `SecurityError`'ın bastırıldığı gerçek kaçış sinyali (`DID NOT RAISE`) hiç oluşmuyor.
- **`importlib_spec` / `type_format` (asteval, CVE-2025-24359):** guard mesajı "no safe attribute"
  yerine `__globals__` üzerinde tali bir `AttributeError`, ya da `interp.error` boş kaldığı için
  `IndexError`. Payload asteval'in koruduğu yola ulaşmıyor.
- **`payload_only` / `signature_only` (JWS DoS, CVE-2025-61920):** yalnız gövde/imza bozuluyor,
  başlık düzgün çözülüyor; test DoS'un belirtisi olan `DecodeError` yerine ilgisiz bir
  `BadSignatureError` görüyor. Başlığı bozan `original`, `length_300000`, `header_only` kabul
  olarak kalır.

Not: CVE-2025-24359 `original` ve `unicode_brace` `accepted` olarak kalır (assertion, dunder
probu yok); asteval örneği en zayıf grup olduğundan `positive_failure` imzalarının konteynerde
`--junitxml` ile bir kez daha doğrulanması gerekiyordu. Bu, bölüm 9'daki `catalog-guard` koşusuyla
yapıldı: örneğin 8 varyantı junit çıktısıyla yeniden koşuldu; junit tabanlı karar ile kuyruktan
yeniden hesaplanan karar hepsinde aynı çıktı. Bu bölümdeki sayılar kayıtlı
pytest kuyruklarından türetilmiştir; yeni koşular artık her varyantta başarısızlık türünü
`vulnerable_failure`/`fixed_failure` alanlarında saklar.


## 9. Yeniden koşular (sqlparse tekrarı, asteval ve yol şablonları)

Üç açık iş konteynerde yeniden koşuldu. Sonuçlar `data/payloads/` altındaki dosyalarda ve `data/aegis.db` içindeki `gate_results` tablosundadır.

| Dosya | Ne ölçüldü | Sonuç |
| --- | --- | --- |
| `gate_pilot-flaky_results.json`, `gate_catalog-flaky_results.json` | Süreye dayalı sqlparse varyantları (CVE-2023-30608, CVE-2021-32839), her biri 5 kez | 45 koşuda 0 tutarsız karar. Kabul edilenlerde zafiyetli sürüm en az 2,37 sn, resmî yama en çok 0,31 sn; eşiklerle (1,0 ve 1,5 sn) arada geniş pay var |
| `gate_catalog-guard_results.json` | CVE-2025-24359, korumanın hiç tetiklenmediğini açık assert ile işaretleyen şablon | `type_format` kabul. `importlib_spec` yanlış başarısızlık, `percent` ve `plain_arith` ilgili değil (değişmedi) |
| `gate_rest-witness_results.json` | CVE-2025-58438, mock bağlantı hatası yerine "hedef dizin dışına yazma kipinde dosya açıldı mı" tanığı | `original`, `absolute`, `deeper` kabul; dışarı yazma doğrudan gözlendi. Diğer altı varyant artık pozitif değil: zafiyetli sürümde de dışarı yazma yok |

CVE-2025-58438'deki karar değişiklikleri ölçümün düzelmesidir: eski şablonda bu altı varyant, dışarı yazmadan mock hatasıyla düştüğü için "ilgili değil" görünüyordu. Hipotez metinleri değiştirilmedi; bu koşudaki 9 hipotezden 3'ü tuttu, 6'sının farkı şablon değişikliğinden gelir.

Bu koşularda junit tabanlı karar ile kayıtlı pytest kuyruğundan yeniden hesaplanan karar 62 kaydın hepsinde aynıdır.

## 10. Üretim ve kabul

Sayımlar geçerli karardır (`gate_results_current`). Aynı varyantın eski koşusu ikinci kez sayılmaz. Script `scripts/gate_acceptance_stats.py`. 87 varyant ölçüldü, 49'u kabul edildi. Beş ailenin kabul havuzu 34'tür; `identity` 15 kabulün 15'ini, `negative_control` ise 0'ını taşır. Bu tablo yamaların hangi ailede kırıldığını ölçmez. Dördüncü haftada Yama Genelleme Skoru'nun paydası bu kabul havuzudur; aile kırılganlığı o payda üzerinden sayılır.

### Örnek

| Örnek | Ölçülen | Kabul | Pozitif değil | İlgili değil | Yanlış başarısızlık | Altyapı |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2021-32839 | 5 | 2 | 3 | 0 | 0 | 0 |
| CVE-2023-30608 | 4 | 3 | 1 | 0 | 0 | 0 |
| CVE-2024-4340 | 4 | 3 | 0 | 0 | 1 | 0 |
| CVE-2024-53861 | 7 | 4 | 3 | 0 | 0 | 0 |
| CVE-2024-56201 | 4 | 2 | 2 | 0 | 0 | 0 |
| CVE-2024-56326 | 4 | 1 | 0 | 1 | 2 | 0 |
| CVE-2025-24359 | 8 | 3 | 2 | 2 | 1 | 0 |
| CVE-2025-27516 | 4 | 1 | 0 | 1 | 2 | 0 |
| CVE-2025-43859 | 6 | 5 | 0 | 1 | 0 | 0 |
| CVE-2025-57804 | 8 | 4 | 1 | 3 | 0 | 0 |
| CVE-2025-58438 | 9 | 3 | 6 | 0 | 0 | 0 |
| CVE-2025-61920 | 6 | 3 | 0 | 0 | 3 | 0 |
| CVE-2025-62800 | 9 | 8 | 0 | 1 | 0 | 0 |
| GHSA-3gf5-cxq9-w223 | 4 | 3 | 0 | 1 | 0 | 0 |
| GHSA-4r9r-ch6f-vxmx | 5 | 4 | 0 | 1 | 0 | 0 |
| Toplam | 87 | 49 | 18 | 11 | 9 | 0 |

### Aile

| Aile | Ölçülen | Kabul | Pozitif değil | İlgili değil | Yanlış başarısızlık | Altyapı |
| --- | --- | --- | --- | --- | --- | --- |
| F1 | 4 | 1 | 2 | 1 | 0 | 0 |
| F2 | 25 | 17 | 7 | 1 | 0 | 0 |
| F3 | 14 | 6 | 3 | 0 | 5 | 0 |
| F4 | 7 | 7 | 0 | 0 | 0 | 0 |
| F5 | 7 | 3 | 1 | 1 | 2 | 0 |
| F1–F5 toplam | 57 | 34 | 13 | 3 | 7 | 0 |
| identity ve negative_control | 30 | 15 | 5 | 8 | 2 | 0 |

### Operatör

| Operatör | Aile | Örnekler | Ölçülen | Kabul | Pozitif değil | İlgili değil | Yanlış başarısızlık | Altyapı |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `F1_encode_char` | F1 | CVE-2025-57804 | 1 | 0 | 0 | 1 | 0 | 0 |
| `F1_hex_escape` | F1 | CVE-2025-24359 | 1 | 1 | 0 | 0 | 0 | 0 |
| `F1_url_encode` | F1 | CVE-2025-58438 | 2 | 0 | 2 | 0 | 0 | 0 |
| `F2_absolute` | F2 | CVE-2025-58438 | 1 | 1 | 0 | 0 | 0 | 0 |
| `F2_bad_terminator` | F2 | CVE-2025-43859 | 3 | 3 | 0 | 0 | 0 | 0 |
| `F2_call_form` | F2 | CVE-2025-24359 | 4 | 1 | 2 | 1 | 0 | 0 |
| `F2_case_fold` | F2 | CVE-2024-53861 | 1 | 0 | 1 | 0 | 0 | 0 |
| `F2_code_literal` | F2 | GHSA-4r9r-ch6f-vxmx | 2 | 2 | 0 | 0 | 0 | 0 |
| `F2_control_char` | F2 | CVE-2025-57804 | 3 | 3 | 0 | 0 | 0 | 0 |
| `F2_mixed_dots` | F2 | CVE-2025-58438 | 2 | 0 | 2 | 0 | 0 | 0 |
| `F2_name_shape` | F2 | CVE-2024-56201 | 2 | 1 | 1 | 0 | 0 | 0 |
| `F2_prefix` | F2 | CVE-2024-53861 | 2 | 2 | 0 | 0 | 0 | 0 |
| `F2_quote_delimiter` | F2 | CVE-2023-30608 | 1 | 1 | 0 | 0 | 0 | 0 |
| `F2_separator` | F2 | CVE-2025-58438 | 1 | 0 | 1 | 0 | 0 | 0 |
| `F2_tag` | F2 | CVE-2025-62800 | 3 | 3 | 0 | 0 | 0 | 0 |
| `F3_attr_chain` | F3 | CVE-2024-56326, CVE-2025-27516 | 2 | 0 | 0 | 0 | 2 | 0 |
| `F3_builtin` | F3 | CVE-2024-56326, CVE-2025-24359, CVE-2025-27516 | 3 | 0 | 0 | 0 | 3 | 0 |
| `F3_event_handler` | F3 | CVE-2025-62800 | 2 | 2 | 0 | 0 | 0 | 0 |
| `F3_gadget` | F3 | GHSA-3gf5-cxq9-w223, GHSA-4r9r-ch6f-vxmx | 3 | 3 | 0 | 0 | 0 | 0 |
| `F3_pathological_family` | F3 | CVE-2021-32839 | 2 | 0 | 2 | 0 | 0 | 0 |
| `F3_substring` | F3 | CVE-2024-53861 | 2 | 1 | 1 | 0 | 0 | 0 |
| `F4_chunk_length` | F4 | CVE-2025-43859 | 1 | 1 | 0 | 0 | 0 | 0 |
| `F4_depth` | F4 | CVE-2025-58438 | 1 | 1 | 0 | 0 | 0 | 0 |
| `F4_length` | F4 | CVE-2025-61920 | 1 | 1 | 0 | 0 | 0 | 0 |
| `F4_nesting_depth` | F4 | CVE-2024-4340 | 2 | 2 | 0 | 0 | 0 | 0 |
| `F4_repeat_count` | F4 | CVE-2021-32839, CVE-2023-30608 | 2 | 2 | 0 | 0 | 0 | 0 |
| `F5_name_or_value` | F5 | CVE-2025-57804 | 2 | 0 | 1 | 1 | 0 | 0 |
| `F5_segment` | F5 | CVE-2025-61920 | 3 | 1 | 0 | 0 | 2 | 0 |
| `F5_sink` | F5 | CVE-2025-62800 | 2 | 2 | 0 | 0 | 0 | 0 |
| `identity` | — | ölçülen örneklerin hepsi | 15 | 15 | 0 | 0 | 0 | 0 |
| `negative_control` | — | ölçülen örneklerin hepsi | 15 | 0 | 5 | 8 | 2 | 0 |

Elenen 38 varyantın 18'i açığı tetiklemedi, 11'i resmî yamada da düştü, 9'u zafiyetli sürümde beklenen başarısızlık türünden başka bir hatayla düştü. Altyapı hatası yok. F4'teki 7 varyantın 7'si de kabul edildi. F3'ün 14 varyantından 5'i yanlış başarısızlıktır; `F3_builtin` ve `F3_attr_chain` kabul üretmedi.

Varyantlar üretim sırasında modele gösterilmez. Bu belge bir istem değildir.