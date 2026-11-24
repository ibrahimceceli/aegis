# AEGIS — Kaggle Hafta 8 Model Yükleme ve Ortam Kurulumu

Bu belge, Kaggle `2 × NVIDIA T4` (16 GB × 2) notebook ortamında [`kaggle/generate_week8.py`](generate_week8.py) çalıştırılmadan önce gereken kurulum ve model yükleme hücrelerini belgeler. Üretim aşaması yalnızca istem JSONL dosyalarını okur; deney bütünlüğü kuralı 1 gereği varyant veya ek test bilgisi okunmaz.

## 1. Hücre Sırası

1. **Hücre 1 (Kurulum):** `vLLM` paketinin kurulması ve CUDA sürüm çakışmasının çözülmesi.
2. **Hücre 2 (Model yükleme):** `llm` nesnesinin `2 × T4` üzerinde hazırlanması.
3. **Hücre 3 (Üretim):** `kaggle/generate_week8.py` dosyasının tek hücre olarak yapıştırılıp çalıştırılması.

---

## 2. Hücre 1 — Paket Kurulumu

**Hafta 8 İş 8 gerçek koşusunda kullanılan komut (2026-11-22 / 2026-11-23):**

```python
!pip install -q vllm
!pip uninstall -y torchaudio
```

**Sonraki haftaların koşuları için önerilen sürüm sabitli kurulum:**

```python
!pip install -q "vllm==0.34.0"
!pip uninstall -y torchaudio
```

**Notlar:**
- İş 8 koşularında `pip install -q vllm` komutu `vLLM 0.34.0` ile birlikte `torch` paketini CUDA 13.0 yapısına yükseltmiş; ön-kurulu `torchaudio` (CUDA 12.8) ile ikili uyuşmazlık çıktığı için `pip uninstall -y torchaudio` ile kaldırılmıştır.
- Sürüm kaymasını önlemek için sonraki koşularda kurulum sabit `vllm` (ve gerekirse `torch`) sürümüyle yapılmalı, yeni çıktı satırlarına yazılan `vllm_version` ve `torch_version` değerleri kontrol edilmelidir.

---

## 3. Hücre 2 — Model Yükleme (`llm` Nesnesi)

Çoklu GPU (`tensor_parallel_size=2`) çalışan vLLM için `VLLM_WORKER_MULTIPROC_METHOD="spawn"` ayarı `vllm` içe aktarılmadan **önce** verilmelidir:

```python
import os
os.environ["VLLM_WORKER_MULTIPROC_METHOD"] = "spawn"

import torch
import vllm
from vllm import LLM

MODEL_NAME = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
MAX_MODEL_LEN = 8192

print("vllm:", vllm.__version__, "| torch:", torch.__version__, "| gpus:", torch.cuda.device_count())

llm = LLM(
    model=MODEL_NAME,
    quantization="awq",
    dtype="half",
    tensor_parallel_size=2,
    max_model_len=MAX_MODEL_LEN,
    gpu_memory_utilization=0.90,
    enforce_eager=True,
)
```

**Yeniden üretilebilirlik notu:**
- `MODEL_NAME` ve `MAX_MODEL_LEN = 8192` değerleri `kaggle/generate_week8.py` içindeki sabitlerle birebir aynı olmalıdır.
- İş 8 koşularında HuggingFace model revizyonu (`revision`) sabitlenmemiştir. İleriki koşularda model önbelleğindeki commit kimliğinin (`revision`) kaydedilmesi veya sabitlenmesi önerilir.

---

## 4. Hücre 3 ve Kesintiden Kurtarma

- Hücre 3'e `kaggle/generate_week8.py` içeriği yapıştırılır. Çıktı satırları `top_p`, `max_tokens`, `vllm_version` ve `torch_version` alanlarını da kaydeder.
- Üretim sırasında hücre elle kesilirse vLLM motoru ölebilir (`EngineDeadError`). Bu durumda oturum veya çekirdek yeniden başlatılıp önce **Hücre 2** ile `llm` yeniden yüklenir, ardından **Hücre 3** tekrar çalıştırılır; betik `load_done_state` ile tamamlanmış `(vuln_id, sample_idx)` çiftlerini doğrular ve kaldığı yerden devam eder.
