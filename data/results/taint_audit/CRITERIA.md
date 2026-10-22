# Taint denetimi: etiketleme ölçütleri (Hafta 6 iş 6)

Bu metin `scripts/audit_taint.py` içindeki `CRITERIA` sabitidir ve örneklem
çekilmeden önce yazıldı. Örneklem (`sample.tsv`) görüldükten sonra değiştirilemez.
Değişiklik gerekirse yeni ölçüt sürümü, yeni tohum ve yeni örneklem gerekir; eski
örneklemin sonucu da raporlanır.

Tohum: SEED = 20261023. Katmanlar ve büyüklükler: path_hop0 10, path_hopN 10, sink 15, source_specific 8, source_broad 7, sanitizer_evidence hepsi.

## Genel
1. Etiket, zafiyetli kaynağın (`data/src/<vuln_id>/<path>`) statik okunuşuyla verilir:
   alıntı satırları ve gerekirse aynı örneğin başka dosyaları okunur. Kod
   çalıştırılmaz; düzeltme, exploit testi, advisory ve varyantlar açılmaz.
2. Değerlendirme örneğin `cwe` sütunundaki CWE'ye göre yapılır.
3. Her etikete `evidence` sütununa tek satır kanıt yazılması zorunludur (`yol:satır`
   ve bir iki sözcük gerekçe); boş kanıt betikçe reddedilir.
4. Etiket değerleri tam olarak aşağıdaki sözcüklerdir (küçük harf, ASCII).

## Yol katmanları (path_hop0, path_hopN): makul / makul_degil / belirsiz
Soru: kaynak kaydının ürettiği değer, kod okunarak, havuz çağrısının argümanına
ulaşabiliyor mu?
- `makul`: ulaşabildiği görülüyor. 0 kenarlı yolda (hops = 0) aynı fonksiyon içinde
  atama/akış zinciri okunarak; çok kenarlı yolda (`nodes` sırasıyla) her kenarda değer
  çağrı argümanı ya da dönüş değeri üzerinden bir sonraki düğüme geçiyor.
- `makul_degil`: ulaşmadığı görülüyor (değer başka bir yere gidiyor, havuz başka bir
  değerle çağrılıyor, kenar boyunca değer taşınmıyor ya da kaynak havuzdan sonra
  gelip akış yok).
- `belirsiz`: okunarak karar verilemiyor (dinamik erişim, çok dallı akış, dış kod).

## Havuz katmanı (sink): ilgili / ilgisiz / belirsiz
Soru: bu çağrı, örneğin CWE'si için tehlikeli işlem mi?
- `ilgili`: evet; argümanı saldırgan denetiminde olsa CWE'deki zayıflığı doğurabilecek
  işlem (ör. CWE-78'de kabuk/süreç çalıştırma, CWE-22'de dosya yolu açma).
- `ilgisiz`: hayır; çağrı bu CWE için tehlikeli değil ya da eşleşme başka bir şeye
  (aynı adlı başka nesne) denk gelmiş.
- `belirsiz`: çağrının hedefi ya da argümanların anlamı okunarak belirlenemiyor.

## Kaynak katmanları (source_specific, source_broad): girdi / girdi_degil / belirsiz
Soru: bu ifadenin ürettiği değer kullanıcı ya da dış girdi mi?
- `girdi`: evet; istek/argüman/ortam değişkeni/dosya/ağ/ayrıştırılan belge gibi
  programın dışından gelen ve saldırganın etkileyebileceği değer.
- `girdi_degil`: hayır; sabit, yapılandırma içi ya da programın kendi ürettiği değer.
- `belirsiz`: değerin nereden geldiği okunarak belirlenemiyor.

## Sanitizer katmanı (sanitizer_evidence): etkili / etkisiz / belirsiz
Soru: bu kayıt, yoldaki değeri bu CWE için nötrleştiriyor mu?
- `etkili`: evet; yoldaki değer bu çağrıdan geçiyor ve sonuç CWE'deki zayıflığı
  önlüyor (kaçış, doğrulama, sınır denetimi).
- `etkisiz`: hayır; yoldaki değer bu çağrıdan geçmiyor ya da geçse de zayıflığı
  önlemiyor.
- `belirsiz`: okunarak karar verilemiyor.
