# agh-dnsmsg: serah terima

Branch `s-dnsmsg`, worktree `.worktrees/s-dnsmsg`. Aturan kerja: `rust/AGENTS.md`.
Codec `github.com/miekg/dns` v1.1.74, tanpa dependensi.

## API
- `Msg`: `unpack`, `unpack_from`, `pack`, `pack_into` (buffer dipakai ulang), `truncate`, `wire_len`, `to_bytes`, `set_question`, `set_reply`, `set_rcode`, `set_edns0`, `edns0`.
- `Record`, `Question`, `RData`, `Value`, `Edns0`, `SvcbParam`, `Name` (bytes dengan escape presentasi), konstanta `TYPE_*`/`CLASS_*`/`RCODE_*`.
- `pack` tidak mengubah pesan (Go mengisi `Rdlength` dan extended rcode pada OPT). Pemanggil tidak boleh bergantung pada efek samping itu.

## Catatan untuk scope 3
- dnsproxy membandingkan ID balasan dan mengembalikan `dns.ErrId` (`upstream/dot.go`, `upstream/dnscrypt.go`), teksnya `dns: id mismatch`. Crate ini tidak menyediakan error itu; scope 3 harus memakai teks yang sama.
- `new_id` membaca `/dev/urandom` per blok 512 byte per thread. Tanpa `/dev/urandom` jatuh ke SipHash `RandomState` (bukan CSPRNG).

## Tes
- `tests/ports.rs`: 15 tes port miekg. `tests/oracle.rs`: oracle `rust/oracle/dnsmsg`, pesan acak per tipe.
- Tes port ditulis sesudah implementasi, jadi tahap "gagal dulu" tidak terbukti.

## Sengaja tidak di-port (tidak dipanggil `internal/`, dnsproxy, urlfilter, dnscrypt)
- Parser zone (`NewRR`, `NewZoneParser`, `ReadRR`), sehingga `TestSVCBAlpn` dan `TestSVCB` tidak di-port.
- Penandatanganan TSIG, `IsDomainName`, `ReverseAddr`, helper label, `SetUpdate`, `SetNotify`, `SetRcodeFormatError`, setter OPT `SetCo`/`SetZ`/`SetVersion` (bagian `TestOPTTtl`), `areSVCBPairArraysEqual`.

## Belum diuji
- Alokasi dan kecepatan belum diukur (benchmark dilarang selama agen lain berjalan).
