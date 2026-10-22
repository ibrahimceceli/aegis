# Graf denetimi: etiketleme ölçütleri (Hafta 5 iş 5)

Bu metin `scripts/audit_codegraph.py` içindeki `CRITERIA` sabitidir ve örneklem
çekilmeden önce yazıldı. Örneklem (`sample.tsv`) görüldükten sonra değiştirilemez.
Değişiklik gerekirse yeni ölçüt sürümü, yeni tohum ve yeni örneklem gerekir; eski
örneklemin sonucu da raporlanır.

Tohum: SEED = 20261022. Katmanlar ve büyüklükler: calls_a 15, calls_b 15, calls_c 15, calls_d 15, imports 15, unres_attr_unknown 15, unres_name_unknown 10, defuse 10.

## Genel
1. Etiket, zafiyetli kaynağın (`data/src/<vuln_id>/<path>`) statik okunuşuyla verilir:
   `site` ve `target` satırları açılır, gerekirse aynı örneğin başka dosyalarına
   bakılır. Kod çalıştırılmaz; düzeltme, exploit testi ve varyantlar açılmaz.
2. "Sıradan koşullar": kod paketin olağan kullanımındaki gibi yüklenir; monkeypatch,
   `sys.modules` oyunu, çalışma zamanında `setattr` ile değiştirme yoktur. Bunlardan
   birine bağlı olan sonuç `belirsiz`tir (defuse dışında).
3. Satırda birden çok çağrı ya da ad varsa kayıt, hedefi (`dst`) ya da adı (`name`)
   uyan çağrı/ad için değerlendirilir. Satırda böyle biri hiç yoksa: kenar ve defuse
   katmanlarında `yanlış`; çözümsüz katmanlarda `belirsiz` ve `evidence`'a
   "satırda yok".
4. `evidence` kısa gerekçedir (`yol:satır` ve bir iki sözcük). `yanlış` ve `belirsiz`
   (bütün katmanlar) ile `bağlanabilir` için boş bırakılamaz (betik denetler);
   `bağlanabilir`de hedef düğümün kimliği yazılır. `doğru` ve `bağlanamaz` için
   isteğe bağlıdır (betik denetlemez).
5. Etiket değerleri tam olarak aşağıdaki sözcüklerdir (küçük harf, Türkçe karakterli).

## Kenar katmanları (calls_a, calls_b, calls_c, calls_d, imports)
- `doğru`: Python çalışma zamanında, sıradan koşullarda, bu satırdaki çağrı ya da içe
  aktarma gerçekten `dst` düğümüne gider. Çağrıda `dst`'nin gövdesi çalışır; `dst`
  sınıfsa o sınıf örneklenir. Dekoratörle sarılmış tanımda sarmalayıcı `dst`'nin
  gövdesini çağırıyorsa (ör. `functools.wraps` kalıbı) doğrudur. İçe aktarmada
  `import M` / `from M import ...` deyiminin modül kısmı `dst` dosyasını yükler ya da
  `from M import x` ile bağlanan `x` `dst` düğümüdür (yeniden dışa aktarma zinciri
  sonunda `dst`'ye varıyorsa da doğru).
- `yanlış`: başka bir yere gider: başka bir tanım (gölgeleme, aynı adlı başka modül ya
  da sınıf, MRO'da önce gelen başka bir tanım), dış paket, standart kütüphane ya da
  yerleşik.
- `belirsiz`: hedef bir koşula ya da dinamik davranışa bağlı: `try/except ImportError`
  ya da `if`/platform dalında farklı tanımlar, `if TYPE_CHECKING`, `self.m`/`cls.m`
  için depoda bu metodu ezen bir alt sınıf bulunması, sarmalayıcının gövdeyi çağırıp
  çağırmadığının okunamaması. Neden `evidence`'a yazılır.

## Çözümsüz katmanlar (unres_attr_unknown, unres_name_unknown)
- `bağlanabilir`: çağrının, bu örneğin grafındaki tek bir düğüme (modül, sınıf,
  fonksiyon, metot) gittiği kaynak okunarak gösterilebilir; ör. `x = Foo()` sonra
  `x.bar()` -> `Foo.bar`, parametre anotasyonu, aynı fonksiyondaki açık atama.
  `evidence`'a hedef düğümün kimliği (`<path>::<qualname>`) yazılır.
- `bağlanamaz`: hedef dış paket, standart kütüphane, yerleşik ya da depo dışıdır; ya
  da depo kodudur ama düğümü yoktur (test dosyası, ayrıştırılamayan dosya). İkinci
  durumda `evidence`'a "düğümsüz" yazılması istenir (zorunlu değil, madde 4).
- `belirsiz`: birden çok aday düğüm var ya da nesnenin türü okunarak belirlenemiyor.

## defuse
- `doğru`: `var`, `src` düğümünün kapsamında `def_line`'da gerçekten bağlanıyor
  (atama, artırımlı atama, `for`/`with ... as`/`except ... as` hedefi, parametre,
  içe aktarma, iç `def`/`class` adı, `:=`) ve `use_line`'da aynı kapsamın bu
  değişkeni olarak okunuyor. Kayıt akışa duyarsızdır: tanımın kullanıma ulaşması
  (arada yeniden tanım olmaması) aranmaz; ulaşmıyorsa `evidence`'a not düşülebilir.
- `yanlış`: değil: `def_line`'da bu ad bağlanmıyor, `use_line`'da okunmuyor, ya da
  okunan başka bir kapsamın (comprehension değişkeni, iç fonksiyon, global) adıdır.
