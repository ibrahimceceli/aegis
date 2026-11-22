# Vul4Py oracle mudahaleleri (yama dosyasi)

`data/vul4py/` upstream deposunun (https://github.com/tabudz/vul4py) klonudur ve
bu depoya **kopyalanmaz** (Vul4Py'de LICENSE yoktur). Oracle mudahalelerimiz
(M3 `fork --clean-tests`, M4 `functional_exclusions`, M5 `backport_test_fixtures`,
`evaluate.py` verdict alanlari) yalnizca fark olarak burada saklanir.

- Upstream: `https://github.com/tabudz/vul4py.git`
- Taban commit: `2649d7b` ("Update README")
- Yama: `vul4py_oracle_v2.patch` (guncel oracle surumu `v2.1`; onceki `v2` surumu icin asagidaki surum tablosuna bakiniz)
- Icerik: `scripts/vul4py.py`, `scripts/evaluate.py`, `dataset/functional_exclusions/*.txt`

## Oracle surum tablosu

| Oracle surumu | Commit | Yama dosyasi ve SHA-256 | Fark / kapsam |
|---|---|---|---|
| `v2` | `46d4efb` | `vul4py_oracle_v2.patch` (Ekim taban surumu) | `scripts/vul4py.py`, `scripts/evaluate.py`, `4` dosyalik (`CVE-2022-3102.txt`, `CVE-2023-30608.txt`, `CVE-2024-6866.txt`, `CVE-2025-48994.txt`) `dataset/functional_exclusions/*.txt` |
| `v2.1` | `ac932d7` | `vul4py_oracle_v2.patch` (`0ed80a5ae90cf9a01b8abf75cd7de55f79c416a9d69f945def73199c487208dc`) | `v2` uzerine `vul4py_oracle_v2.patch` diff artisi olarak `+12` satir (`dataset/functional_exclusions/CVE-2025-58438.txt`, dosya icerigi `6` satir; `CVE-2025-58438` 3 ag bagimli fonksiyonel test haric tutma; LF SHA-256 `da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134`). Plan 6.3.1 `15` ornek kumesinde diger `14` ornekte (`32` orneklik Hafta 8 kumesinde ise diger `31` ornekte) `v2.1` ve `v2` aynidir. |

**Dosya adi neden degismedi (`vul4py_oracle_v2.patch`):** Mevcut `[K]` konteyner komutlari ve `STATUS.md` kayitlari dogrudan `patches/vul4py_oracle_v2.patch` dosya adini ve `0ed80a5a...` SHA-256 ozetini kullandigi icin dosya adi yeniden adlandirilmamistir. Yukaridaki surum tablosu dosya adi ile icerik surumu (`v2` vs `v2.1`) arasindaki karisikligi cozer; `data/vul4py/` altina yine hicbir zaman dosya yazilmaz.

## Yeniden uretim

```
git clone https://github.com/tabudz/vul4py.git data/vul4py
git -C data/vul4py checkout 2649d7b
git -C data/vul4py apply ../../patches/vul4py_oracle_v2.patch
```

Yama, upstream 2649d7b uzerine temiz uygulanir ve calisma dosyalariyla birebir
ayni sonucu verir (dogrulandi).

## Yamayi guncelleme

Vul4Py dosyalarini degistirirsen yamayi yeniden uret (ic deponun index'ine
dokunmadan):

```powershell
$inner = "data\vul4py"; $tmp = "$env:TEMP\v4p_idx"
$out = Join-Path (Get-Location) "patches\vul4py_oracle_v2.patch"
$env:GIT_INDEX_FILE = $tmp
git -C $inner read-tree HEAD
git -C $inner add -A -- scripts dataset
git -C $inner diff --cached --binary --no-color HEAD --output=$out
Remove-Item Env:GIT_INDEX_FILE; Remove-Item $tmp
```

`git diff` komutuna `-c core.autocrlf=false` **verme**: yama tum dosyayi
degismis gosterir.
