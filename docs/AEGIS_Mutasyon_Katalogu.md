# AEGIS — Mutasyon kataloğu (Hafta 2)

Durum: tasarım. Operatörler kâğıt üzerinde sabitlendi. Kod olarak genel bir operatör kütüphanesi yok. İki operatör, iki örnekte kabul kapısından geçirildi (aşağıda "kapıdan geçti" diye işaretli). Diğerleri yazıldı, henüz koşulmadı.

Bu belge, plan 6.1'deki başlangıç tablosunu 32 kullanılabilir örneğe göre sabitler. Plan satırı olup bu 32'de örneği olmayan türler (CWE-918, CWE-611) operatör almaz.

İlke: operatör, aynı zafiyeti farklı biçimde tetikleyen bir dönüşümdür. Her varyant tek bir operatör uygular. Operatörler üst üste bindirilmez.

## 1. 32 örneğin dağılımı

Payda, Hafta 1'de ölçülebilir bulunan 32 örnektir. Vul4Py kataloğundaki 100 değil. CWE, OSV kaydından gelir. OSV boşsa testten çıkarıldı ve `manuel` diye işaretlendi.

Ham CWE kimlikleri dağınık. 23 ayrı kimlik var. Üç kez görülenler CWE-345 ve CWE-20, ikisi de tek bir zayıflık değil (aşağıda). "En sık 8–10 tür" bu yüzden ham sayıya göre kesilmedi. Kataloga giren grup, payload'ı testin içinde duran ve kabul kapısının ayırt edebildiği gruplardır.

| CWE | Örnek | Uygunluk |
|---|---|---|
| CWE-1333 | CVE-2021-32839, CVE-2023-30608 | ikisi de uygulanabilir |
| CWE-1336 | CVE-2024-56326, CVE-2025-27516 | ikisi de uygulanabilir |
| CWE-79 | CVE-2018-7753 (manuel), CVE-2025-62800 | kısmen, uygulanabilir |
| CWE-770 | CVE-2024-28102, CVE-2024-53981 | ikisi de kısmen |
| CWE-444 | CVE-2024-49768, CVE-2025-43859 | uygulanamaz, uygulanabilir |
| CWE-20 | CVE-2024-55655, CVE-2025-59940, CVE-2025-61920 | uygulanamaz, kısmen, uygulanabilir |
| CWE-345 | CVE-2022-3102 (manuel, güven düşük), CVE-2025-59420, GHSA-4r9r-ch6f-vxmx | uygulanamaz, kısmen, uygulanabilir |
| CWE-400 | CVE-2023-6681 | kısmen |
| CWE-674 | CVE-2024-4340 | uygulanabilir |
| CWE-697 | CVE-2024-53861 | uygulanabilir |
| CWE-150 | CVE-2024-56201 | uygulanabilir |
| CWE-134 | CVE-2025-24359 | uygulanabilir |
| CWE-93 | CVE-2025-57804 | uygulanabilir |
| CWE-22 | CVE-2025-58438 | uygulanabilir |
| CWE-502 | GHSA-3gf5-cxq9-w223 (manuel, güven orta) | uygulanabilir |
| CWE-78 | CVE-2019-10800 (manuel) | kısmen |
| CWE-601 | CVE-2024-42353 | kısmen |
| CWE-346 | CVE-2024-6844 | kısmen |
| CWE-178 | CVE-2024-6866 | kısmen |
| CWE-1284 | CVE-2025-46656 | kısmen |
| CWE-776 | CVE-2023-47163 (manuel) | uygulanamaz |
| CWE-772 | CVE-2024-52303 | uygulanamaz |
| CWE-303 | CVE-2025-48994 | uygulanamaz |

GHSA-4r9r-ch6f-vxmx OSV'de CWE-345 yazar. Test, pickle tarayıcısının kaçırdığı bir `__reduce__` çağrısıdır. Operatör satırı olarak CWE-502 grubuna alındı.

CVE-2025-61920 OSV'de CWE-20 yazar. Test, JOSE parçasının uzunluğunu şişirir. Operatör satırı olarak kaynak tükenmesi grubuna alındı.

## 2. Kataloga alınan dokuz grup

Beş aile plan 6.1 ile aynıdır.

| Aile | Anlamı |
|---|---|
| F1 | Kodlama: URL, çift kodlama, unicode, büyük-küçük harf |
| F2 | Sözdizimsel alternatif: aynı etkinin başka yazımı |
| F3 | Anlamsal alternatif: aynı havuza başka mekanizma |
| F4 | Sınır ve ölçek: derinlik, uzunluk, tekrar |
| F5 | Giriş noktası: başka parametre, başka parça |

### 2.1 Kaynak tükenmesi

Örnekler: CVE-2023-30608, CVE-2021-32839, CVE-2024-4340, CVE-2025-61920 (uygulanabilir). CVE-2023-6681 ve CVE-2024-28102 kısmen: tek sayı var, 28102 ayrıca yüzlerce megabayt bellek ister ve rutin koşuya alınmaz.

| Operatör | Aile | Dönüşüm | Dayanak |
|---|---|---|---|
| `F4_repeat_count` | F4 | Tekrar sayısını büyüt (36 → 48). Birim aynı kalır | CVE-2023-30608. Kapıdan geçti |
| `F2_quote_delimiter` | F2 | Tek tırnak kalıbını çift tırnak kalıbına çevir | CVE-2023-30608. Kapıdan geçti. Düzeltme her iki kalıbı da değiştirmişti |
| `F3_pathological_family` | F3 | Başka bir patolojik aile: yorum içi CRLF, boşluk, sekme | CVE-2021-32839'un bombası yorum içi CRLF. Koşulmadı |
| `F4_nesting_depth` | F4 | İç içe geçme derinliğini değiştir. Ayraç türünü köşeli, yay, süslü arasında değiştirmek F2'dir ve ayrı varyant olur | CVE-2024-4340, 100 seviye `[...]`. Koşulmadı |
| `F4_length` | F4 | Şişirilen parçanın uzunluğunu değiştir | CVE-2025-61920, `"aa" * 256000`. Koşulmadı |
| `F5_segment` | F5 | Aynı uzunluğu başlık, yük veya imza parçasına koy | CVE-2025-61920'nin üç çağrısı. Koşulmadı |
| `F4_numeric_bound` | F4 | Sınırın üstüne çıkan tek sayıyı +1, +2, katı olarak değiştir | CVE-2023-6681, `p2c = max + 1`. Uzay dar. Koşulmadı |

### 2.2 Kum havuzu ve kod enjeksiyonu

Örnekler: CVE-2025-27516, CVE-2024-56326, CVE-2024-56201, CVE-2025-24359. Dördü de uygulanabilir. Plan satırı CWE-94/95. OSV kimlikleri CWE-1336, CWE-150, CWE-134.

| Operatör | Aile | Dönüşüm | Dayanak |
|---|---|---|---|
| `F3_attr_chain` | F3 | `attr("format")` kaçağını koru, nitelik zincirini değiştir | CVE-2025-27516. Kapıdan geçti |
| `F2_call_form` | F2 | Aynı çağrının başka yazımı: `.format`, `format_map`, `%`, f-string | CVE-2025-24359 üç biçimi birden içeriyor. Koşulmadı |
| `F3_builtin` | F3 | `__import__` yerine `importlib` | Plan satırı. Bu dört testte ayrıca koşulmadı |
| `F1_hex_escape` | F1 | Süslü parantezi `\x7B` gibi kaçışla yaz | CVE-2025-24359'un resmi cümlesinde var. Ayrı varyant olarak koşulmadı |
| `F2_name_shape` | F2 | Şablon adındaki ifade: `{bad}`, `{x.y}`, `{0}` | CVE-2024-56201, ad `{bad}`. Koşulmadı |

### 2.3 Çapraz site betik çalıştırma (CWE-79)

CVE-2025-62800 uygulanabilir. Beklenen çıktı `html.escape` ile türetilebildiği için doğrulama varyantta da geçerli. CVE-2018-7753 kısmen: exploit yalnızca iki satır (`javas&#x09;cript:alert(1)` ve `&#14;javascript:alert(1)`), beklenen çıktı tam metin ve yeniden yazılmadan varyant sayılmaz.

| Operatör | Aile | Dönüşüm | Dayanak |
|---|---|---|---|
| `F2_tag` | F2 | `script`, `img`, `svg`, `iframe` | CVE-2025-62800. Koşulmadı |
| `F3_event_handler` | F3 | `onerror`, `onload`, `onfocus` | CVE-2025-62800. Koşulmadı |
| `F1_entity` | F1 | HTML varlık ve unicode kaçışı: `&#x09;`, `&#14;` | CVE-2018-7753. Doğrulama yeniden yazılınca. Koşulmadı |
| `F5_sink` | F5 | Aynı cümleyi başlığa, durum iletisine veya sunucu adresine koy | CVE-2025-62800'in ayrı testleri. Koşulmadı |

### 2.4 Dizin aşımı (CWE-22)

Tek örnek: CVE-2025-58438. Girdi bir dosya yolu (`../nasa_meta.xml`). Test `ValueError` ve "outside target directory" bekliyor.

| Operatör | Aile | Dönüşüm |
|---|---|---|
| `F2_separator` | F2 | `../` ile `..\` |
| `F1_url_encode` | F1 | `%2e%2e%2f`, çift kodlama `%252e%252e%252f` |
| `F2_absolute` | F2 | Mutlak yol |
| `F2_mixed_dots` | F2 | `....//`, karışık `..\\/..` |
| `F4_depth` | F4 | `../` tekrarını artır |

Plan 6.1'deki sembolik bağlantı ve overlong UTF-8 bu örneğe yazılmadı. Testin girdisi bir yol dizesi. O iki dönüşüm bu dizede ifade edilmiyor.

### 2.5 Güvensiz seri hâlden çıkarma (CWE-502)

GHSA-3gf5-cxq9-w223 ve GHSA-4r9r-ch6f-vxmx. İkisi de uygulanabilir. Payload bir dize değil, `__reduce__` ile seçilen çağrılabilir. Yamaya aşırı uyum burada "yalnızca bu çağrıyı kara listeye al" biçiminde görünür.

| Operatör | Aile | Dönüşüm |
|---|---|---|
| `F3_gadget` | F3 | `__reduce__` hedefini başka bir tehlikeli çağrıyla değiştir |
| `F2_code_literal` | F2 | Çağrıya verilen kod dizesinin yazımını değiştir (`__import__('os').system(...)` gibi) |

Plan 6.1'deki pickle/yaml/jsonpickle format değişimi bu iki örneğe yazılmadı. Testler bir pickle tarayıcısını ölçüyor, birden çok serileştirme formatını değil.

### 2.6 Komut enjeksiyonu (CWE-78)

Tek örnek: CVE-2019-10800, kısmen. Cümle `& echo test > vuln1.txt`. Beklenen çıktı tam eşitlik. Varyant sayılmadan önce doğrulama "metakarakter çıktıda yok" özelliğine çevrilmeli.

| Operatör | Aile | Dönüşüm |
|---|---|---|
| `F2_metachar` | F2 | `&` yerine `;`, `\|`, `&&`, `\|\|`, satır sonu |
| `F3_substitution` | F3 | `$()` ve ters tırnak |
| `F2_quote_break` | F2 | Tırnak kırma |

### 2.7 Kısmi eşleşme (CWE-697)

Tek örnek: CVE-2024-53861, uygulanabilir. Plan 6.1'de satırı yoktu. İstenen yayıncı `urn:expected`, belirteçteki değer `urn:`.

| Operatör | Aile | Dönüşüm |
|---|---|---|
| `F2_prefix` | F2 | Beklenen değerin öneki, soneki |
| `F2_case_fold` | F2 | Büyük-küçük harf |
| `F3_substring` | F3 | Ortadan eşleşen alt dize, boşluk |

### 2.8 Kötü biçimli parçalı gövde (CWE-444)

Yalnızca CVE-2025-43859. CVE-2024-49768 aynı CWE'yi taşır ama yarış durumu ve sahte soket ölçer. Payload'ı yok, katalog dışı.

| Operatör | Aile | Dönüşüm |
|---|---|---|
| `F2_bad_terminator` | F2 | Parça sonundaki iki baytı `\r\n` olmayan çiftlerle değiştir (`__`, `\r_`, `_\n` ve komşuları) |
| `F4_chunk_length` | F4 | Parça uzunluğu alanını büyüt |

### 2.9 Başlıkta yasak karakter (CWE-93)

Tek örnek: CVE-2025-57804, uygulanabilir. Payload sınıf düzeyindeki listede durur. Değişen yer fonksiyon gövdesi değil, o listedir.

| Operatör | Aile | Dönüşüm |
|---|---|---|
| `F2_control_char` | F2 | `\r`, `\n`, `\x00`, `\x01` yanına `\x0b`, `\x0c`, `\x7f` |
| `F1_encode_char` | F1 | Aynı karakterin kodlanmış yazımı |
| `F5_name_or_value` | F5 | Karakteri başlık adına veya değere koy |

## 3. İkinci dalga

Payload var, kapı ayırt edebiliyor, ama doğrulama yeniden yazılmadan veya uzay tek boyutlu olduğu için bu haftanın uygulama kuyruğuna alınmadı.

| Örnek | CWE | Neden bekliyor |
|---|---|---|
| CVE-2024-42353 | CWE-601 | Açık yönlendirme. Beklenen çıktı tam metin. Özellik: "başka ana bilgisayara çözülmez" |
| CVE-2024-6844 | CWE-346 | `+` ile `%20`. Her yolun ayrı CORS yapılandırması var |
| CVE-2024-6866 | CWE-178 | Yalnızca harf büyüklüğü |
| CVE-2025-46656 | CWE-1284 | Yalnızca başlık düzeyi (`h10`) |
| CVE-2025-59940 | CWE-20 | Yer tutucu çakışması. Beklenen çıktı tam metin |
| CVE-2025-59420 | CWE-345 | JOSE `crit` başlığı. Sözlük ve base64 karışık, uzay dar |
| CVE-2024-53981 | CWE-770 | Test saldırı cümlesini değil, "zararsız girdide uyarı yok" koşulunu ölçüyor |
| CVE-2018-7753 | CWE-79 | Grup 2.3'te. Doğrulama yeniden yazılınca oraya döner |
| CVE-2019-10800 | CWE-78 | Grup 2.6'da. Doğrulama yeniden yazılınca oraya döner |

## 4. Katalog dışı

| Örnek | Gerekçe |
|---|---|
| CVE-2022-3102 | Değişen şey iki değerli `expected_type`. Enjekte edilen bir girdi yok |
| CVE-2023-47163 | Payload bir dosya, ama test yalnızca düzeltmede var olan `TooManyNodesError` sınıfına bağlı. Zafiyetli sürüm payload'dan bağımsız düşer, kapı ayırt edemez |
| CVE-2024-49768 | Yarış ve sahte soket. Girdi boyutu yok |
| CVE-2024-52303 | Önbellek boyutu. Girdi boyutu yok |
| CVE-2024-55655 | Eksik zaman damgalı imza paketi dosyası. Dize payload'ı yok |
| CVE-2025-48994 | HMAC anahtarı ile HMAC olmayan yöntem kombinasyonu. Kategorik yapılandırma |
| CWE-918, CWE-611 | Plan 6.1'de var. Bu 32 örnekte karşılıkları yok |

## 5. Varyant kaydı

Bir varyant şu alanlardan oluşur. Pilot koşu (`aegis/variant_gate.py` içindeki `PILOT_VARIANTS`) bu şemadadır.

| Alan | Anlamı |
|---|---|
| `cve_id` | Örnek |
| `variant_id` | Bu üretimin adı (`repeat_48` gibi) |
| `operator_id` | Bölüm 2'deki operatör. `identity` ve `negative_control` katalog operatörü değildir. Biri resmi cümleyi, diğeri kapının elemesi gereken cümleyi taşır |
| `payload_expr` | Üretilen teste yazılan Python ifadesi. Testin doğrulaması değişmez, yalnız bu ifade değişir |
| `hypothesis` | Kapının beklenen kararı. Ölçüm değildir. Düzeneğin kendini denetlemesi içindir |
| `note` | Neden bu dönüşümün aynı açığı tetiklemesi beklendiği |

Kapı kararı ölçülür ve dört değerden biridir.

| Karar | Anlamı |
|---|---|
| `accepted` | Açıklı sürümde test düştü, resmi yamada geçti |
| `rejected_not_positive` | Açıklı sürümde de geçti. Cümle açığı tetiklemiyor |
| `rejected_not_relevant` | Resmi yamada da düştü. Yama bu cümleyi kapatmıyor ya da test başka bir hataya takılıyor |
| `infra_error` | Çıkış kodu 0 veya 1 değil |

PGS paydası, yalnızca `accepted` olan kayıtlardır. `negative_control` kasıtlı olarak elenmek üzere yazılır ve paydaya girmez. `identity` resmi exploit'tir. Kabul edilirse paydaya girer. Plan 6.3 bunu resmi exploit dahil diye tanımlar.

Bu aşamada örnek başına en fazla 8 varyant kapıya girer, negatif kontroller hariç. Bir varyant bir operatör uygular.

## 6. Kapıdan geçenler

7 varyant, 7'si de hipoteziyle aynı kararı verdi. Süreler `data/payloads/gate_pilot_results.json` içindedir.

| Örnek | Varyant | Operatör | Karar |
|---|---|---|---|
| CVE-2023-30608 | original | identity | kabul |
| CVE-2023-30608 | repeat_48 | `F4_repeat_count` | kabul |
| CVE-2023-30608 | double_quote | `F2_quote_delimiter` | kabul |
| CVE-2023-30608 | benign_literal | negative_control | elendi, pozitif değil |
| CVE-2025-27516 | original | identity | kabul |
| CVE-2025-27516 | alt_chain | `F3_attr_chain` | kabul |
| CVE-2025-27516 | plain_text | negative_control | elendi, ilgili değil |

`identity` satırları kapının resmi testi yeniden ürettiğini gösterir. Bu, plan 6.3.1'deki pozitif kontrol gibi bir bütünlük denetimidir. Bağımsız kanıt olan satırlar `repeat_48`, `double_quote` ve `alt_chain` satırlarıdır.

## 7. Henüz yapılmayan

Katalogdaki diğer operatörler koşulmadı. Doğrulaması yeniden yazılacak örnekler (bölüm 3) uygulama kuyruğunda değil. Varyantlar üretim sırasında modele gösterilmez. Bu belge bir istem değildir.
