# agh-urlfilter

Port DNS `github.com/AdguardTeam/urlfilter` v0.23.4. Mesin DNS membaca daftar
sebagai byte dan mengembalikan referensi ke aturan dari satu snapshot.

## API untuk pemanggil

- `DnsEngine::new(impl IntoIterator<Item = RuleList>)` membangun indeks.
- `RuleList::new(id: u64, text: impl Into<Box<[u8]>>)` menyimpan teks daftar.
- `DnsRequest::new(hostname: &[u8])` mengisi metadata awal. Pemanggil mengisi
  `rr_type`, data klien dan GeoIP bila diperlukan.
- `DnsEngine::match_request` atau `match_request_into` menemukan aturan.
  `DnsResult::matched()` mengikuti Go dan tidak menghitung rewrite saja.
- `DnsResult::dns_rewrites` menerapkan pengecualian, `dns_rewrites_all` menyertakan
  semuanya dalam urutan pencocokan.
- `NetworkRule::parse(text: &[u8], list_id: u64)` dan `matches` untuk layanan
  terblokir yang menyimpan aturan sendiri.

## Bukti

- Oracle Go JSONL di `rust/oracle/urlfilter`. Lolos build dan menunjukkan urutan
  dua rewrite `ads.com` berubah setelah penambahan `||ads.cxx^`.
- `go test github.com/AdguardTeam/urlfilter github.com/AdguardTeam/urlfilter/rules
  github.com/AdguardTeam/urlfilter/filterlist` lolos.
- `cargo test -p agh-urlfilter --test matches`: awalnya E0432, lalu 3 lulus.

## Belum selesai

Diperbarui saat pengguna meminta stop (2026-12-27 WIB). Perubahan di `src/regexp.rs`, `src/rule.rs`, dan `tests/oracle.rs` mencakup perbaikan sintaks regex/Unicode, hosts/$badfilter, dan penambahan kasus tetap menjadi 5.747 input.
Verifikasi terakhir pada snapshot WIP ini:
- `AGH_FUZZ_SECS=2 cargo test -p agh-urlfilter --all-targets`: `tests/matches.rs` lolos 3 tes; `tests/oracle.rs` (`differential_urlfilter`) lolos dengan `5747 fixed inputs, 0 differences` dan `13056 generated inputs, 0 differences, seed 1` (2.92s) — sebelumnya `22848 generated inputs, 0 differences` dalam 4.00s pada `AGH_FUZZ_SECS=4`.

Langkah berikutnya sebelum merge:
1. Selesaikan audit padanan tes `github.com/AdguardTeam/urlfilter@v0.23.4` (`rules/match_test.go`, `dnsengine_test.go`, dsb.) dan pastikan tidak ada kasus yang terlewat.
2. Jalankan fuzz penuh `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-urlfilter --test oracle -- --nocapture`.
3. Saat tidak ada build/fuzz lain yang berjalan, ukur waktu dan memori per aturan membandingkan `rust/oracle/urlfilter/bench.go` vs `examples/measure.rs`.
4. Jalankan `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, dan `cargo check --workspace --target aarch64-unknown-linux-gnu`.
5. Kirim ke agen `rust-reviewer` independen (bukan penulis).
Catatan: API kosmetik, engine iklan web, dan cara penyimpanan indeks web berada di luar port DNS.

## Perilaku Go yang perlu dicatat

- Indeks shortcut melewati jendela lima byte terakhir, baik saat membangun
  indeks maupun ketika mencari. Jendela yang berulang ikut diproses berulang.
- `FillRequestForHostname` tidak mengubah huruf hostname pada URL shortcut.
  Aturan yang regex-nya tidak peka huruf bisa gagal sebelum mencapai regex.
- `badfilter` mengevaluasi tiap pengecualian terhadap daftar utuh. Dua
  pengecualian berbeda dapat menghidupkan lagi aturan. Pembanding Go
  `negatesBadfilter` mengabaikan `dnstype`, `denyallow`, dan `dnsrewrite`.
- Pengecualian rewrite MX, SRV, SVCB, dan HTTPS membandingkan identitas pointer.
  Nilai dua aturan terpisah bisa sama sementara pengecualian tidak berlaku.
