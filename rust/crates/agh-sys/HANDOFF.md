# Handoff agh-sys (branch `s-sys`)

Aturan: `rust/AGENTS.md`. Scope 11: `internal/ossvc`, `internal/updater`, `internal/permcheck` (Linux).

Peta Go-ke-Rust: [`rust/oracle/sys/GO-TEST-MAP.md`](../../oracle/sys/GO-TEST-MAP.md).
Status pada peta membedakan test yang ada dari bukti run lama, partial, batas
platform, dan syarat environment.

## Isi
- `ossvc`: pengelola layanan, termasuk bagian `kardianos/service` v1.2.4 yang dipakai (systemd, upstart, OpenRC, rcS, procd, System V). Skrip di `src/ossvc/templates/` adalah salinan templat Go.
- `permcheck`: `check`, `needs_migration`, `migrate`.
- `updater`: nonaktif (ADR-007). Hanya teks balasan API dan pesan untuk `--update`.

## Tes
- `tests/go.rs`: port tes `ossvc`.
- `tests/oracle.rs`: `permcheck`, keluaran `systemctl show`, berkas PID, balasan `version.json`.
- `tests/service.rs`: pengelola layanan lawan Go. Oracle jalan di `rootlesskit unshare -nm`; tes gagal kalau tidak bisa, kecuali `AGH_SKIP_NAMESPACE_TESTS=1`.
- `tests/reload.rs`: `reload` dengan penerima sinyal palsu, dan perintah yang meninggalkan proses latar.
- `tests/oracle.rs::same_as_go` menjalankan oracle `perm`, `show`, `pidfile`,
  dan `version`. Run 600 detik historis di `rust/REPORT.md` hanya mencakup
  target ini: 4 tetap, 602.262 acak, 0 beda, 600,46 detik (seed
  `2026122601`).
- `tests/service.rs::services_same_as_go` adalah target terpisah dan
  memerlukan namespace. Durasi default-nya 4 detik; angka `20` adalah ukuran
  batch. Tidak ada kampanye 600 detik atau satu jam untuk target service yang
  tercatat. Jangan menggabungkan bukti oracle ini dengan bukti fuzz service.

## Untuk scope 12
- `Manager::new(logger, Host::system()).await`, lalu `perform`, `status`, `reload`.
- `service run` (start, tunggu `SIGTERM`/`SIGINT`, stop) dikerjakan pemanggil.
- `/control/version.json`: kirim `updater::VERSION_RESPONSE`. `/control/update`: 400 `updater::UPDATE_NOT_ALLOWED`. `--update`: `updater::UPDATE_REFUSED`.

- Scope 12 harus membandingkan `/control/version.json` dan `/control/update` dengan `handleVersionJSON` Go lewat HTTP. Di sini yang dibandingkan hanya bentuk JSON-nya, karena handler itu method tak diekspor pada `webAPI`.

## Tidak di-port
- Tes `updater` dan kode unduh, ekstrak, ganti binary, serta cek versi: tidak terjangkau saat update nonaktif (ADR-007).
- `TestConfigureServiceOptions` dan opsi `SvcInfo`: tidak dibaca templat mana pun.
- `TestManager_Status` `invalid_status`: tidak bisa dinyatakan dengan enum.
- Templat bawaan kardianos untuk systemd, System V, dan procd: AdGuard selalu menggantinya.
- `ChRoot`, `UserName`, `EnvVars`, layanan pengguna: tidak pernah diisi AdGuard.
- Berkas darwin, freebsd, openbsd, windows.

## Belum diuji
- Init system sungguhan (tidak ada layanan yang dipasang di mesin).
- Pengiriman `SIGHUP` sungguhan (penerima palsu di tes); pembacaan berkas PID diuji lawan Go.
- `EPERM` pada `chmod` hanya lewat `/proc/self/status`.
- Di skenario OpenWrt, teks acak tidak berisi spasi, kutip, atau karakter shell, karena skrip hasil generate benar-benar dijalankan sekali (`enable`).
- `cargo fmt --check`, clippy `-D warnings`, dan pemeriksaan target aarch64
  belum memiliki bukti `agh-sys` yang tercatat. Lihat peta untuk status bukti
  workspace, namespace, dan fuzz yang terpisah.
