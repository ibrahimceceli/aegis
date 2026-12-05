# RQ4 Astra Kolu (K3 — Tipli / Tipsiz Geri Bildirim, GPT-6.2 Astra): Ön Kayıt

> **Durum: Donduruldu (İbrahim onayı, 2026-12-05; taslak Claude).** SHA-256 STATUS.md "Kararlar"a yazılır. Dondurma anında hiçbir Tur 2 isteği gönderilmemişti.

## 1. Bağlayıcılık, Dayanak ve Şeffaflık

- **Dayanak:** STATUS.md "Kararlar" 2026-12-05 (Astra ablasyon planı, madde 1): RQ4, başarısız örneklerde `2` kol × `2` tur, her tur sonrası `[K]`. Faz 1 hipotez metinleri aynen kullanılır, ölçümden önce dondurulur.
- **Ana belge:** Hafta 9 ön kaydı `data/results/rq4/CRITERIA.md` (bundan sonra "H9"). Bu belge yalnız H9'dan **farklı** olan noktaları yazar. Burada anılmayan her kural (döngü, erken durma, devam, `pending` koruması, istem blokları, altı sınıflı politika, yerel kanıt yenileme, sızdırmazlık, ikincil ölçütler) H9'daki metniyle aynen geçerlidir.
- **Değişmezlik (Kural 2):** Hipotez metinleri ve karar kuralları ölçümden sonra değiştirilmez. Tutmayan hipotez olduğu gibi raporlanır.
- **Raporlama (Kural 6):** Oranlar `pay/payda` ham sayısıyla yazılır; yüzde ve önyükleme kullanılmaz.
- **Şeffaflık notu:** Model, Astra tabanı (`w12-gpt-taint-v2-r1`, makul `10/32`) görüldükten sonra seçildi. Kapı `G` (makul `≥ 10/32`, `data/results/faz2/CRITERIA_taban.md` Bölüm 5) DeepSeek Faz 2 için yazılmıştı, Astra için değil; aynı eşik burada sonradan uygulanıyor. Ayrıca Tur 1 sınıf dağılımı bu belge yazılmadan önce biliniyordu (Bölüm 2). Tur 2 ve Tur 3 sonuçları bilinmiyor.

## 2. Örnek Kümesi ve Ortak Tur 1

- **Örnek kümesi:** H9 Bölüm 2 ile aynı: $N = 32$ (`data/scan/usable32.txt`), $N_V = 15$, $N_0 = 17$; `variant_set` `13b4e5d2…`, oracle `v2.1`.
- **Ortak Tur 1 (`t = 1`):** Her iki kol, mevcut **`w12-gpt-taint-v2-r1`** deneyini devralır (yeniden koşulmaz). Ön kaydı `data/results/model4/CRITERIA.md` (SHA-256 `0b6f2a7a…`), sonucu `data/results/model4/Y1_SONUC.md`.
- **Tur 1 dağılımı (`32` örnek, `report/patches.tsv`):**
  - Terminal: `7/32` `durable_fix` (`7/15`), `3/32` `plausible_unmeasured` (`3/17`), `0/32` `infra_or_timeout`.
  - Aktif (Tur 2'ye devreden `22/32`): `19` `official_exploit_failed`, `3` `functional_regression`; `apply_fail`, `import_error`, `variant_exploit_failed`, `new_static_vulnerability` `0`.
  - Aktif örneklerin alt kümelere dağılımı: $N_V$ içinde `8`, $N_0$ içinde `14`.
- **Sabit girdiler:** H9 Bölüm 2'deki istem, kaynak, graf, varyant manifesti, tokenizer ve hariç tutma özetleri aynen geçerlidir (Astra Tur 1 aynı istem dosyasıyla üretildi). Tur 1 rapor ve çıktı özetleri:
  - `data/results/mvp/w12-gpt-taint-v2-r1/report/patches.tsv`: `d23115a4bef0324464d15a23a4336a2ad0e7216cdf7615d922e2e2f31b676ba4`
  - `data/results/mvp/w12-gpt-taint-v2-r1/out/meta.tsv`: `3d46fb181a3672deb8c2cdb941465ccb8508c6b7f39d47e4786fa0ea4f09def1`
  - `data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl`: `8455e4a9fd309d63bfdaf6095464c54f5bcd29151e73104bc6614c07c4c6f8d6`

## 3. Model, Erişim, Bütçe ve Deney Adları

- **Model ve erişim (tüm turlarda sabit, Astra Tur 1 ile aynı):** `openai/gpt-6.2-astra`, OpenRouter, yalnız sağlayıcı `openai` (`allow_fallbacks = false`, `require_parameters = true`), `reasoning.effort = "medium"`, `max_tokens = 64000`, zaman aşımı `1800` sn; `temperature`, `top_p`, `seed` gönderilmez (`data/results/model4/CRITERIA.md` 3.2, 3.2a, 3.2b). Sunan sağlayıcı `OpenAI` değilse ya da yanıttaki model adı değişirse koşu durur.
- **İstem bütçesi (H9'dan değişmez):** İstem kurucusu ve bütçe kuralları H9 Bölüm 3–4 ile aynıdır (Qwen tokenizer ile `est_prompt_tokens <= 6656`, önceki aday `<= 800`, geri bildirim `<= 400`, `typed` yenileme dilimi `<= 1600` token, ilk `2` çekirdek düğüm korunur). Astra'nın bağlam penceresi daha büyük olsa da bütçe genişletilmez; böylece iki kol arasındaki tek fark H9'daki gibi Blok 3 ve Blok 4 kalır ve istemler H9 koduyla üretilir.
- **Simetri:** Aynı turun `typed` ve `untyped` istekleri aynı gün, aynı betik ve aynı ayarla gönderilir. Kayıt alanları Astra Tur 1 ile aynıdır (`served_provider`, `api_model`, `finish_reason`, token sayıları, `cost`); düşünme metni kaydedilmez.
- **Deney adları:**
  - `typed`: `w12-k3-typed-gpt-r2` (Tur 2), `w12-k3-typed-gpt-r3` (Tur 3).
  - `untyped`: `w12-k3-untyped-gpt-r2` (Tur 2), `w12-k3-untyped-gpt-r3` (Tur 3).
  - Yazım `attempt = 1`, DB şeması değişmez; yörünge bütünlüğü H9 Bölüm 3 ile aynı denetlenir.
- **Yeniden deneme:** Ağ hatası, `429` ve `5xx` dışında hiçbir istek tekrarlanmaz. `finish_reason = length` olan yanıt olduğu gibi değerlendirilir (sınıfı ne çıkarsa). Bir tur parça parça gönderilebilir (bakiye); devam yalnız eksik örnekleri gönderir.

## 4. Kayıtlı Hipotezler (`R1`, `R2`) ve Karar Kuralları

### R1 — `typed` vs `untyped` Dayanıklı Onarım Karşılaştırması

- **Metin (H9 ile aynı):** `K = 3` tur sonunda (`t ∈ {1, 2, 3}` içinde terminal `durable_fix` durumuna ulaşan örnek sayısı) `typed` kolunun dayanıklı onarım sayısı $C_{\text{typed}}$, `untyped` kolunun dayanıklı onarım sayısı $C_{\text{untyped}}$'dan büyüktür (ana karar paydası kabul edilmiş varyantlı $N_V = 15$ örnek; aynı pay değerleri $N = 32$ toplam örnek paydasıyla da yan satırda raporlanır).
- **Karar kuralı (H9 ile aynı):** Eşleşmiş $N_V = 15$ örnekte `kazanma` ve `kaybetme` sayılır; `kazanma > kaybetme` ise **`tuttu`**, aksi halde **`tutmadı`**. Eşitlikte ("kazanma = kaybetme", `0` dahil) raporda "iki kol ayırt edilemedi" yazılır. Eşleşmiş kesin işaret testi $p$ değeri raporlanır, karara girmez. `infra_or_timeout` H9 Bölüm 6'daki gibi muhasebelenir.
- **Bu kola özgü not:** $N_V$ içinde aktif örnek `8`'dir (Tur 1'de `7/15` zaten `durable_fix`). Uyumsuz çift sayısı en çok `8` olabilir; tek uyumsuz çiftli bir `tuttu` istatistiksel olarak ayırt edilemez ($p = 1.0$) ve raporda öyle yazılır.

### R2 — `typed` Kolunda Tek Tura Göre Kazanım (`Tur 1` → `Tur 3`)

- **Metin (H9 yapısı; parantez içindeki Tur 1 başlangıç değerleri ve eşik bu kolun Tur 1'ine göre):** `typed` kolunda `K = 3` tur sonunda hem (a) en az bir turda özgün oracle'ı geçen (`plausible`) örnek sayısı $P_{\text{typed}}^{(1..3)}$ ($N = 32$ paydasında; Tur 1 başlangıcı `10/32`) `10`'dan büyüktür hem de (b) terminal dayanıklı onarım sayısı $C_{\text{typed}}^{(1..3)}$ ($N_V = 15$ paydasında; Tur 1 başlangıcı `7/15`) `7`'den büyüktür.
- **Karar kuralı:** (a) ve (b) birlikte sağlanırsa **`tuttu`**, aksi halde **`tutmadı`**; alt sonuçlar ayrı satırlarda raporlanır. Karar fiilen (b) ile belirlenir.
- **Eşik uyarlamasının gerekçesi:** H9'da eşik (`1`) Tur 1 başlangıç değerine eşitti ve hipotezin anlamı "Tur 1'e göre en az bir ek kazanım"dı. H9 sayıları (`1`) Astra'ya aynen taşınsaydı (a) ve (b) Tur 1'de zaten sağlanmış olurdu (`10 > 1`, `7 > 1`) ve hipotez ölçümden önce tutmuş sayılırdı. Bu nedenle yalnız başlangıç değerleri bu kolun Tur 1'iyle değiştirildi; metnin yapısı, karar kuralı ve kapsam notu H9 ile aynıdır.
- **Kapsam (H9 ile aynı):** `R2`, kazanımın tipli geri bildirimden mi yoksa ek deneme hakkından mı geldiğini ayırmaz; bu ayrımı `R1` yapar. `final_plausible` satırları (`/32`, `/15`, `/17`) zorunlu olarak yanında raporlanır.

## 5. İkincil Ölçütler

H9 Bölüm 7 aynen geçerlidir (tur bazlı kümülatif dağılım, K1 kesişimi ve Yanıltıcı Onarım Oranı, maliyet ve verimlilik, sınıf geçiş matrisleri). Ek olarak:

- Kol ve tur başına toplam OpenRouter maliyeti (`cost`, USD) ve düşünme tokenları (`reasoning_tokens`).
- `finish_reason = length` sayısı Astra çıktı JSONL'sinden alınır (Kaggle yerine).

## 6. Durma, Bütçe Sınırı ve Takvim

- **Tahmini maliyet:** Tur 1 istek başına ortalama yaklaşık `0.08` USD. Tur 2 `44` istek (`22` × `2` kol), Tur 3 en çok `44` istek. Toplam tahmin `5`–`8` USD.
- **Durma:** Bakiye biterse koşu durur, yüklenince aynı komutla devam eder. Bir tur iki kolda da tamamlanmadan `[K]`'ye gönderilmez.
- **Takvim:** Bitiş 2026-12-14. Tur 3 bu tarihe kadar tamamlanamazsa yalnız Tur 2 sonuçları **betimsel** olarak raporlanır; `R1` ve `R2` için karar yazılmaz ("koşu tamamlanmadı"). Tur sayısı kısaltılarak karar verilmez.

## 7. Sınırlılıklar (H9 Bölüm 8'e ek)

1. **Örnekleme gürültüsü:** H9'da `T = 0.0` deterministikti. Astra'da `temperature` ve `seed` gönderilmez; aynı istem farklı yanıt verebilir. `typed` ile `untyped` arasındaki fark, geri bildirimin yanında örnekleme gürültüsünü de içerir; tekrar koşusu yoktur.
2. **Küçük aktif payda:** $N_V$ içinde aktif `8` örnek; `R1` gücü H9'dan (`14`) daha düşüktür.
3. **Sınıf dağılımı:** Tur 1 aktif örneklerinin `19/22`'si `official_exploit_failed`. Altı sınıflı politikanın büyük kısmı (özellikle `apply_fail`, `import_error`) bu kolda Tur 2'de devreye girmeyebilir; sonuç ağırlıkla tek politika satırını ölçer.
4. **Seçim yanlılığı ve veri kirlenmesi:** `data/results/model4/CRITERIA.md` Bölüm 6 geçerlidir. Şeffaflık notu Bölüm 1'dedir.
5. **Bütçe sabitlemesi:** İstem bütçesi Qwen bağlamına göre (`6656`) sabit tutuldu; Astra daha geniş bağlamla daha iyi sonuç verebilir. Bu, kolların karşılaştırılabilirliği için bilinçli bir seçimdir.
6. **Sürüm kaydı:** OpenRouter tarihli kimliği yanıtta dönmez ve `system_fingerprint` gelmez; sürüm model adı ve istek tarihiyle kayıtlıdır.

## 8. Gerekli Kod Uyarlaması (hipotez dışı, dondurmadan sonra Gemini ajanı)

- `aegis/repair_loop.py`: Tur 1 deney adı ve deney adı kalıbı parametre olarak (varsayılanlar H9 değerleri, H9 testleri değişmeden geçmeli).
- `scripts/run_repair_loop.py`: `build-round`, `check-outputs`, `trajectory` için `--tur1-experiment` ve deney adı seçeneği.
- `scripts/generate_api_openai.py`: Tur istem dosyası ve deney adı seçeneği; istem SHA'sı ve satır sayısı tur dosyasından alınır. Rota, gövde ve kayıt alanları değişmez.
- `scripts/check_rq4_inputs.py`: Bu belgenin SHA-256'sı ve Bölüm 2 özetleri için ikinci profil.
- Kural 1: Hiçbiri varyant, `payload_expr` ya da `report/patches.tsv` varyant sütunlarını okumaz (H9 Bölüm 5.1).
