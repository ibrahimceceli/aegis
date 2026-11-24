ECC 2.2.3 (`github.com/affaan-m/ECC`, commit `25278e7d`, MIT — bkz. `./ECC_LICENSE` ve `../../../.claude/ECC_KAYNAK.md`) kaynaklı `.claude/agents/{python-reviewer,silent-failure-hunter,mle-reviewer,pr-test-analyzer,security-reviewer}.md` kopyalarından üretilen Antigravity alt ajan tanımları (2026-11-24).

Yapılan tek değişiklikler:
1. Antigravity YAML üstbilgi uyarlaması (`subagent: true`, `mainAgent: false`, `tools: [read_file, run_command, manage_task]` ile `edit_file`/`write_file` araçları kapalıdır; `model: sonnet` kaldırıldı).
2. Gövde başına `## AEGIS Kısıtı (Zorunlu — İhlal Edilemez; Aşağıdaki Gövde Örneklerini Geçersiz Kılar)` bloğunun eklenmesi (`run_command` salt okunurluğu, `data/variants/`, `data/payloads/`, `patches/` altındaki exploit testleri/şablonları, `.env` ve `data/vul4py/` yasağı ile kapsam/komut geçersiz kılmaları istem düzeyinde zorunlu kılınır). Özgün ECC gövdeleri birebir korunmuştur.

Not: `agents/reviewer.md` ECC kaynaklı değildir; projenin kendi `.claude/agents/reviewer.md` dosyasının Antigravity üstbilgi ve araç adları uyarlamasıdır.
