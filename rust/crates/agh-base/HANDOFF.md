# agh-base: serah terima

Branch `s1-base`, worktree `.worktrees/s1-base`. Aturan kerja: `rust/AGENTS.md`.

## Selesai (tes unit dan oracle lolos)
- `bytestring`, `error`, `quote`, `strconv`, `duration`, `lower`, `netip`, `idna` (commit 90149321).
- `netutil` dengan `mac`, `reversed`, `subnet` (commit 2a7adb1a). Oracle 50 detik: 4.746.000 kasus acak, 0 perbedaan.
- `tables.rs` dibuat oleh `rust/oracle/base/gentables`, jangan diedit dengan tangan.

## Sedang dikerjakan: `url`
`src/url.rs` ditulis lengkap (Url, Userinfo, Values, escape, resolve_reference, validate_http_url) dan terkompilasi, tetapi BELUM DIUJI sama sekali: belum ada tes unit, operasi oracle, atau kasus tetap.

## Belum hijau atau belum diuji
- Fuzz 10 menit belum pernah lolos. Run pertama berhenti di 184 detik (21.855.600 kasus) dengan 3 perbedaan, semuanya zona IPv6 panjang yang dipotong oleh `LONG_ZONES_LIMIT`. Generator di `tests/ops/netip.rs` kini membatasi zona panjang, tetapi run 10 menit belum diulang.
- `validate`, `container`, `stringutil`, `mathutil`, `hostsfile` belum ditulis.

## Langkah berikutnya, berurutan
1. `url`: operasi oracle (`oracle/base/url.go`, `tests/ops/url.rs`), port tes dari `/usr/lib/go-1.27/src/net/url/url_test.go` dan `urlutil`. Uji juga `to_bytes` untuk Url yang dirakit sendiri, bukan hasil parse. `validate_http_url` perlu `lower::equal_fold`, karena Go memakai `strings.EqualFold` (`httpſ` sama dengan `https`).
2. `validate`, `container`, `stringutil`, `mathutil`: hanya fungsi yang dipakai.
3. `hostsfile`: parser, `DefaultStorage`, `Record`; ikuti batas `bufio.Scanner` 64 KiB.
4. `KNOWN_BUGS.md`, siklus penuh, fuzz 10 menit, laporan akhir.

## Perintah (dari folder `rust/`)
    export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=3
    cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
    AGH_FUZZ_SECS=600 cargo test -p agh-base --test oracle same_as_go -- --nocapture
Jangan sambung ke `tail`: kode keluarnya menutupi kegagalan. `AGH_FUZZ_SEED` mengulang satu run.

## Temuan
- `go.mod` memakai Go 1.27.5, jadi `urlstrictcolons` aktif (hanya http/https) dan query dibatasi 10.000 parameter.
- `Addr::as_4` juga berisi nilai untuk IPv4-mapped, seperti Go; periksa `is_4` dulu.
- `IsValidIPString` di Go menerima tujuh grup ditambah IPv4; ditiru dan dicatat.
- `stringutil.ContainsFold` di Go melewatkan awalan `K` dan `S` karena `SimpleFold`; tiru.
- Penyimpangan sengaja: zona panjang dibatasi 1 MiB lalu dipotong ke 15 byte; `prefer_ipv4/6` menganggap dua alamat tidak sah sama; error jangkauan `strconv` tidak membawa nilai batas.
- Tidak di-port karena tak dipakai: nama SRV, gRPC dan file URL, `CloneIPs`, `IPNetToPrefix`, JSON untuk `urlutil.URL`.
