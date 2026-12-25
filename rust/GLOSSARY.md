# Istilah

| Istilah Go | Arti | Nama di Rust |
|---|---|---|
| `DNSFilter` | pemeriksa nama terhadap daftar, rewrite, dan layanan | `agh_filtering::DnsFilter` |
| `Result`, `Reason` | hasil pemeriksaan dan alasannya | `FilterResult`, `Reason` |
| `NetworkRule`, `HostRule` | aturan gaya adblock dan gaya hosts | `NetworkRule`, `HostRule` |
| `RuleStorage`, `DNSEngine` | isi daftar dan indeks pencarian | `RuleStorage`, `DnsEngine` |
| `Shortcut` | potongan teks wajib ada supaya aturan dicek | `shortcut` |
| `Upstream` | server DNS tujuan | trait `Upstream` |
| `UpstreamConfig` | upstream umum dan khusus domain | `UpstreamConfig` |
| `DNSContext` | satu query beserta balasannya | `DnsContext` |
| `Persistent`, `Runtime` | klien tersimpan dan klien yang terlihat | `PersistentClient`, `RuntimeClient` |
| `ClientID` | nama klien dari SNI atau path DoH | `ClientId` |
| `Weekly` | jadwal mingguan | `Weekly` |
| `confModifier` | penulis config ke disk | `ConfigModifier` |
