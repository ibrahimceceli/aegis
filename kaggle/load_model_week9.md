# AEGIS — Kaggle Hafta 9 (K3) Model Yükleme ve Ortam Kurulumu

Bu belge, Kaggle `2 × NVIDIA T4` (16 GB × 2) notebook ortamında [`kaggle/generate_week9.py`](generate_week9.py) çalıştırılmadan önce gereken kurulum, model yükleme ve tur ayarlama hücrelerini belgeler. Üretim betiği yalnızca tur istem paketlerini (`w9-k3-<kol>-t0-r<ROUND>.prompts.jsonl` ve boş tur varsa `.skipped_empty_round.json`) okur; deney bütünlüğü Kural 1 gereği varyant, `payload_expr`, oracle çıktısı veya test verisi okunmaz.

## 1. Hücre Sırası ve Oturum Kuralı

`data/results/rq4/CRITERIA.md` Bölüm 3 gereği her turun iki kolu (`typed` ve `untyped`) **aynı Kaggle oturumunda** üretilir; `Tur 2` ve `Tur 3` ise ayrı oturumlarda koşulur.

1. **Hücre 1 (Kurulum):** Sabit `vllm==0.34.0` paketinin kurulması ve CUDA sürüm çakışması çıkaran `torchaudio` paketinin kaldırılması.
2. **Hücre 2 (Model yükleme):** `llm` nesnesinin `MAX_MODEL_LEN = 8192` ile `2 × T4` üzerinde hazırlanması; `VLLM_VERSION`, `TORCH_VERSION` ve `MODEL_REVISION` değerlerinin `generate_week9.py` beklentisine göre doğrulanması.
3. **Hücre 3 (`AEGIS_K3_ROUND` + Üretim):** `AEGIS_K3_ROUND` ortam değişkeninin (`"2"` veya `"3"`) ayarlanması ve [`kaggle/generate_week9.py`](generate_week9.py) içeriğinin tek hücre olarak yapıştırılıp çalıştırılması.

---

## 2. Hücre 1 — Sabit Sürümle Paket Kurulumu

```python
!pip install -q "vllm==0.34.0"
!pip uninstall -y torchaudio
```

**Notlar:**
- `generate_week9.py` başlangıçta `EXPECTED_VLLM = "0.34.0"` sabitini kullanarak `VLLM_VERSION != EXPECTED_VLLM` denetimi yapar; sürüm `0.34.0` dışında ise `RuntimeError` ile durur.
- `pip uninstall -y torchaudio`, `vllm` kurulumunun `torch` paketini CUDA 13.0 yapısına yükseltmesi nedeniyle ön-kurulu `torchaudio` (CUDA 12.8) ile oluşan ikili çakışmayı önler.

---

## 3. Hücre 2 — Model Yükleme (`llm` Nesnesi) ve Sürüm/Revizyon Doğrulaması

Çoklu GPU (`tensor_parallel_size=2`) çalışan vLLM için `VLLM_WORKER_MULTIPROC_METHOD="spawn"` ayarı `vllm` içe aktarılmadan **önce** verilmelidir:

```python
import os
os.environ["VLLM_WORKER_MULTIPROC_METHOD"] = "spawn"

import torch
import vllm
from vllm import LLM

MODEL_NAME = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
MAX_MODEL_LEN = 8192

llm = LLM(
    model=MODEL_NAME,
    quantization="awq",
    dtype="half",
    tensor_parallel_size=2,
    max_model_len=MAX_MODEL_LEN,
    gpu_memory_utilization=0.90,
    enforce_eager=True,
)

def _read_hf_main_revision(model_name: str) -> str:
    roots = [
        os.environ.get("HF_HUB_CACHE"),
        os.environ.get("HUGGINGFACE_HUB_CACHE"),
        os.path.join(os.environ["HF_HOME"], "hub") if os.environ.get("HF_HOME") else None,
        os.path.join(os.path.expanduser("~"), ".cache", "huggingface", "hub"),
    ]
    folder = "models--" + model_name.replace("/", "--")
    for root in [r for r in roots if r]:
        ref = os.path.join(root, folder, "refs", "main")
        if os.path.isfile(ref):
            with open(ref, encoding="utf-8") as fh:
                rev = fh.read().strip()
            if rev:
                return rev
    raise RuntimeError(f"model_revision okunamadi: {folder}/refs/main bulunamadi")

VLLM_VERSION = vllm.__version__
TORCH_VERSION = torch.__version__
MODEL_REVISION = _read_hf_main_revision(MODEL_NAME)

print(
    f"VLLM_VERSION={VLLM_VERSION} | TORCH_VERSION={TORCH_VERSION} | "
    f"MODEL_REVISION={MODEL_REVISION} | gpus={torch.cuda.device_count()}"
)
```

### `VLLM_VERSION`, `TORCH_VERSION` ve `MODEL_REVISION` Değişkenlerinin `generate_week9.py` İçindeki Kullanımı

`kaggle/generate_week9.py` bu üç değişkeni Hücre 2'den devralmaz; doğrudan kendisi yeniden çözümler ve doğrular:

1. **Çözümleme ve ön-kontrol (`_resolve_version`, `resolve_model_revision`, `EXPECTED_VLLM`):**
   - `VLLM_VERSION = _resolve_version("vllm")` ve `TORCH_VERSION = _resolve_version("torch")` (`_resolve_version` içinde `sys.modules`, `importlib.metadata.version`, `importlib.import_module` sırasıyla okunur; biri `None` ise `RuntimeError`, `VLLM_VERSION != EXPECTED_VLLM` ise `RuntimeError` verir).
   - `MODEL_REVISION = resolve_model_revision(MODEL_NAME)` (HuggingFace önbelleğinde `HF_HUB_CACHE`, `HUGGINGFACE_HUB_CACHE`, `HF_HOME/hub` veya `~/.cache/huggingface/hub` altında `models--Qwen--Qwen2.5-Coder-32B-Instruct-AWQ/refs/main` dosyasını okur; yoksa `RuntimeError` verir). Bu nedenle Hücre 2'deki `LLM(model=MODEL_NAME, ...)` çağrısı `refs/main` dosyasını önbelleğe indirmiş olmalı ve farklı bir `revision=` verilerek `refs/main` ile ayrışmamalıdır.
2. **Kesintiden devam doğrulaması (`load_done`):**
   - `load_done`, var olan çıktı JSONL satırlarındaki `model_revision`, `vllm_version` ve `torch_version` değerlerinin o anki `MODEL_REVISION`, `VLLM_VERSION` ve `TORCH_VERSION` değerleriyle birebir aynı olduğunu denetler; fark varsa `ValueError` ile durur.
3. **Çıktı JSONL kaydı (`rec` sözlüğü):**
   - Üretilen her aday satırındaki `rec` sözlüğüne `"model_revision": MODEL_REVISION`, `"vllm_version": VLLM_VERSION` ve `"torch_version": TORCH_VERSION` alanları yazılır. Yereldeki `check-outputs` komutu `typed` ve `untyped` çıktılarının bu üç alanda birebir aynı olduğunu denetler.

---

## 4. Hücre 3 — `AEGIS_K3_ROUND` Ayarı ve `generate_week9.py`

Hücre 3 çalıştırılmadan önce hangi turda olunduğu `AEGIS_K3_ROUND` ile belirtilir (`ROUND` sabiti: Varsayılan `"2"`, kabul edilen değerler `2` veya `3`; başka değerde `ROUND` doğrulaması `ValueError` verir):

- **Tur 2 için** (Hücre 3 başına eklenir veya ayrı küçük bir hücrede çalıştırılır):
  ```python
  import os
  os.environ["AEGIS_K3_ROUND"] = "2"
  ```
- **Tur 3 için** (yeni oturumda, Hücre 3 başında):
  ```python
  import os
  os.environ["AEGIS_K3_ROUND"] = "3"
  ```

İsteğe bağlı yol değişkenleri (`DATA_DIR` ve `OUT_DIR` sabitleri):
- `AEGIS_KAGGLE_DATA_DIR` (`DATA_DIR`): Varsayılan `/kaggle/input/datasets/ibrahimceceli/aegis-prompts` (dosya bulunamazsa `find_file` `/kaggle/input/**/` altında arar; birden çok eşleşmede `RuntimeError` verir).
- `AEGIS_KAGGLE_OUT_DIR` (`OUT_DIR`): Varsayılan `/kaggle/working`.

Ardından aynı hücreye [`kaggle/generate_week9.py`](generate_week9.py) içeriğinin tamamı yapıştırılıp çalıştırılır. Hücre sonunda `outputs_w9-k3-typed-t0-r<ROUND>.jsonl` ve `outputs_w9-k3-untyped-t0-r<ROUND>.jsonl` dosyalarının yolları ile kol başına `finish_reason=length` ve boş yanıt oranları yazdırılır (boş tur olan kolda çıktı üretilmez ve `Bos tur (uretim yok): ...` satırı basılır).

### Kesintiden Kurtarma

- Üretim sırasında hücre kesilirse veya `EngineDeadError` alınırsa, `/kaggle/working/` içindeki yarım çıktı dosyalarını silmeden **Hücre 2** ile `llm` yeniden yüklenir, `AEGIS_K3_ROUND` ayarı korunur ve **Hücre 3** tekrar çalıştırılır.
- Kaggle oturumu tamamen sıfırlandıysa ve yeni kurulumda `VLLM_VERSION`, `TORCH_VERSION` veya `MODEL_REVISION` değerleri önceki oturumdan farklı çıktıysa iki kolu aynı yeni oturumda baştan üretin.
