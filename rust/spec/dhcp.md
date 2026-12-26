# Scope 6 · DHCP

Startup aplikasi Go memasang `dhcpd.Create` dan memuat `data/leases.json` sebelum server mulai melayani paket. Lease statis tetap dipakai ketika DHCP dinonaktifkan. Implementasi `dhcpsvc.DHCPServer` menyediakan index lease dan pemrosesan frame melalui `NetworkDeviceManager` yang dapat diganti. Port harus menguji kontrak kedua paket dan perilaku aplikasi dengan fixture yang sama.

| Bagian | Sumber Go | Kasus |
|---|---|---|
| Konfigurasi dan start | `internal/dhcpd/config.go`, `internal/dhcpsvc/config.go`, `internal/configmgr/dhcp.go` | Gateway/range/subnet salah, range tumpang tindih, kedua keluarga aktif, DHCP nonaktif dengan lease statis, rollback ketika salah satu listener gagal. |
| Alokasi dan index lease | `internal/dhcpd/v{4,6}_unix.go`, `internal/dhcpsvc/leaseindex.go`, `server.go` | Lease statis dan dinamis, IP/hostname/MAC ganda, lease kedaluwarsa, range penuh, reset, pembaruan IP dan hostname. |
| Data di disk | `internal/dhcpd/db.go`, `internal/dhcpsvc/jsondatabase.go` | Berkas kosong/rusak, versi lama, baris invalid, expiry dan urutan stabil. Buka berkas Go dengan Rust dan buka kembali hasil tulisan Rust dengan Go. |
| DHCPv4 | `internal/dhcpsvc/handler4.go`, `internal/dhcpd/v4_unix.go` | DISCOVER/OFFER, REQUEST/ACK, NAK, release, decline, renew, opsi custom, relay, broadcast/unicast, dan pemeriksaan benturan alamat. |
| DHCPv6 | `internal/dhcpsvc/handler6.go`, `internal/dhcpd/v6_unix.go` | SOLICIT/ADVERTISE, REQUEST/REPLY, rapid commit, renew/rebind, release, decline, DUID/IAID dan opsi, jalur multicast IPv6. |
| Integrasi | `internal/dhcpd/http*.go`, `internal/dnsforward` | Route CRUD lease, status/config, pencarian DNS host dan PTR, serta sinyal perubahan lease untuk klien runtime. |

## Oracle tanpa socket

`go run ./rust/oracle/dhcp` membaca JSONL. `file` berisi byte `leases.json` dalam base64. Operasi `legacy_db` memakai `dhcpd.Create` dengan server nonaktif. Operasi `service_db` memakai pembaca JSON `dhcpsvc`. Keduanya mengurutkan hasil berdasarkan IP karena aplikasi tidak menjamin urutan lease.

`script` memakai jam tetap 2025-01-01 01:01:01 UTC, subnet IPv4 `192.0.2.0/24` dan IPv6 `2001:db8::/64`, serta penyimpanan JSON sementara. Langkahnya `add`, `update`, `remove`, `list`, `ip`, `host`, `mac`, dan `reset`. Respons berisi hasil tiap langkah dan isi berkas terakhir. `validate_lease` memeriksa lease dan mengembalikan status blokir. Objek lease mengikuti field Go `IP`, `Expiry`, `Hostname`, `HWAddr` (base64), dan `IsStatic`.

`go test ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` menguji harness dan tes Go. Oracle ini belum meliputi frame, alokasi paket, atau route HTTP. Saat mem-port handler, ambil frame dari `testdata` dan tes handler Go, lalu gunakan `NetworkDevice` palsu untuk membandingkan paket jawaban per byte dan baca ulang lease.

## Rencana uji veth

1. Pra-uji `rootlesskit unshare -nm true`. Cari dukungan `ip link add … type veth` di dalam namespace baru. Jika ada penolakan kernel, catat pesan dan exit code. Gunakan container sekali pakai hanya bila daemon yang sudah tersedia dapat menjalankannya.
2. Jalankan satu pasangan veth saja di namespace terisolasi. Pastikan ID namespace jaringan berbeda dari host. Set alamat sisi server `192.0.2.2/24` dan `2001:db8::2/64`. Ujung klien memakai MAC sintetis dan hanya terhubung ke veth.
3. Uji handler v4 dan v6 dari frame yang dikirim melalui perangkat paket lokal. Port 67/68 dan 546/547 dalam header mengikuti protokol. Pengujian dengan bind socket pada port di bawah 1024 perlu izin terpisah. API kontrol memakai loopback dan port tinggi.
4. Jalankan Go dan Rust bergiliran pada pasangan veth baru memakai fixture yang sama. Bandingkan transaksi dan byte opsi jawaban, lease setelah commit/release/decline, pencarian host/PTR, dan isi berkas setelah restart silang.
5. Tutup proses kemudian namespace. Catat jumlah kasus, perbedaan, dan bukti kedua keluarga untuk `REPORT.md`.
