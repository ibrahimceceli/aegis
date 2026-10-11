# Vul4Py oracle mudahaleleri (yama dosyasi)

`data/vul4py/` upstream deposunun (https://github.com/tabudz/vul4py) klonudur ve
bu depoya **kopyalanmaz** (Vul4Py'de LICENSE yoktur). Oracle mudahalelerimiz
(M3 `fork --clean-tests`, M4 `functional_exclusions`, M5 `backport_test_fixtures`,
`evaluate.py` verdict alanlari) yalnizca fark olarak burada saklanir.

- Upstream: `https://github.com/tabudz/vul4py.git`
- Taban commit: `2649d7b` ("Update README")
- Yama: `vul4py_oracle_v2.patch` (oracle surumu `v2`)
- Icerik: `scripts/vul4py.py`, `scripts/evaluate.py`, `dataset/functional_exclusions/*.txt`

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
