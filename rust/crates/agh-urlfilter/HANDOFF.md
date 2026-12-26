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

Penulis melaporkan 1.555 kasus tetap cocok. Input acak singkat masih menemukan
perbedaan sintaks regex Go/Rust. Saat stop, tes `oracle` belum menghasilkan
laporan akhir. Jalankan `cargo test -p agh-urlfilter --test oracle -- --nocapture`,
selesaikan perbedaan, lalu ulang dengan `AGH_FUZZ_SECS=600`.
Bandingkan memori per aturan dan waktu dengan pembanding
`rust/oracle/urlfilter/bench.go` serta `examples/measure.rs` ketika build dan
fuzz lain berhenti. fmt, clippy, workspace, aarch64 dan review masih diperlukan.
API kosmetik, engine iklan web dan cara penyimpanan indeks web berada di luar
port DNS. Audit padanan setiap tes Go masih diperlukan.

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
