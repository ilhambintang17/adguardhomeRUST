# agh-dnsmsg: serah terima

Branch `s-dnsmsg`, worktree `.worktrees/s-dnsmsg`. Aturan kerja: `rust/AGENTS.md`.
Codec `github.com/miekg/dns` v1.1.74, tanpa dependensi.

## API
- `Msg`: `unpack`, `unpack_from`, `pack`, `pack_into` (buffer dipakai ulang), `truncate`, `wire_len`, `to_bytes`, `set_question`, `set_reply`, `set_rcode`, `set_edns0`, `edns0`.
- `Record`, `Question`, `RData`, `Value`, `Edns0`, `SvcbParam`, `Name` (bytes dengan escape presentasi), konstanta `TYPE_*`/`CLASS_*`/`RCODE_*`.
- `pack` tidak mengubah pesan (Go mengisi `Rdlength` dan extended rcode pada OPT). Pemanggil tidak boleh bergantung pada efek samping itu.

## Tes
- `tests/ports.rs`: 15 tes port miekg. `tests/oracle.rs`: oracle `rust/oracle/dnsmsg`, pesan acak per tipe.
- Tes port ditulis sesudah implementasi, jadi tahap "gagal dulu" tidak terbukti.

## Sengaja tidak di-port (tidak dipanggil `internal/`, dnsproxy, urlfilter, dnscrypt)
- Parser zone (`NewRR`, `NewZoneParser`, `ReadRR`), sehingga `TestSVCBAlpn` dan `TestSVCB` tidak di-port.
- Penandatanganan TSIG, `IsDomainName`, `ReverseAddr`, helper label, `SetUpdate`, `SetNotify`, `SetRcodeFormatError`, setter OPT `SetCo`/`SetZ`/`SetVersion` (bagian `TestOPTTtl`), `areSVCBPairArraysEqual`.

## Belum diuji
- Alokasi dan kecepatan belum diukur (benchmark dilarang selama agen lain berjalan).
