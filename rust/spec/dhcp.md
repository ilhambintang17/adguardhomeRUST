# Scope 6 · DHCP

Startup aplikasi Go memasang `dhcpd.Create` dan memuat `data/leases.json` sebelum server mulai melayani paket. Lease statis tetap dipakai ketika DHCP dinonaktifkan. Paket yang melayani DHCP di aplikasi adalah `internal/dhcpd` lama. `dhcpsvc.DHCPServer` belum dipakai aplikasi: `dhcpsvc.New` hanya dipanggil oleh tes. Port harus menyamai perilaku `dhcpd`; operasi `dhcpsvc` hanya acuan layanan yang akan datang.

| Bagian | Sumber Go | Kasus |
|---|---|---|
| Konfigurasi dan start | `internal/dhcpd/config.go`, `internal/dhcpsvc/config.go`, `internal/configmgr/dhcp.go` | Gateway/range/subnet salah, range tumpang tindih, kedua keluarga aktif, DHCP nonaktif dengan lease statis, rollback ketika salah satu listener gagal. |
| Alokasi dan index lease | `internal/dhcpd/v{4,6}_unix.go`, `internal/dhcpsvc/leaseindex.go`, `server.go` | Lease statis dan dinamis, IP/hostname/MAC ganda, lease kedaluwarsa, range penuh, reset, pembaruan IP dan hostname. |
| Data di disk | `internal/dhcpd/db.go`, `internal/dhcpsvc/jsondatabase.go` | Berkas kosong/rusak, versi lama, baris invalid, expiry dan urutan stabil. Buka berkas Go dengan Rust dan buka kembali hasil tulisan Rust dengan Go. |
| DHCPv4 | `internal/dhcpsvc/handler4.go`, `internal/dhcpd/v4_unix.go` | DISCOVER/OFFER, REQUEST/ACK, NAK, release, decline, renew, opsi custom, relay, broadcast/unicast, dan pemeriksaan benturan alamat. |
| DHCPv6 | `internal/dhcpsvc/handler6.go`, `internal/dhcpd/v6_unix.go` | SOLICIT/ADVERTISE, REQUEST/REPLY, rapid commit, renew/rebind, release, decline, DUID/IAID dan opsi, jalur multicast IPv6. |
| Integrasi | `internal/dhcpd/http*.go`, `internal/dnsforward` | Route CRUD lease, status/config, pencarian DNS host dan PTR, serta sinyal perubahan lease untuk klien runtime. |

## Oracle tanpa socket

Operasi `legacy` menjalankan handler v4/v6 `internal/dhcpd` lewat `go test -overlay` (harness `rust/oracle/dhcp/legacy/harness.go.overlay`) dengan koneksi perekam dan jam virtual `testing/synctest` mulai 2000-01-01T00:00:00Z. Keluarannya per langkah: `outcome`, setiap tulisan (tujuan dan byte; frame Ethernet untuk unicast MAC), error yang di-log, notifikasi lease, dan isi `leases.json`. Format langkah ada di [HANDOFF.md](../oracle/dhcp/HANDOFF.md). Probe konflik ICMP lama tidak diuji karena mengirim paket nyata.

Operasi `icmp_check` menjalankan `dhcpsvc.ICMPAddressChecker` dengan koneksi palsu. File lease hasil `dhcpsvc` dinormalisasi: baris dengan hostname sama diurutkan menurut IP lalu MAC.

`go run ./rust/oracle/dhcp` membaca JSONL. `file` berisi byte `leases.json` dalam base64. Operasi `legacy_db` memakai `dhcpd.Create` dengan server nonaktif. Operasi `service_db` memakai pembaca JSON `dhcpsvc`. Keduanya mengurutkan hasil berdasarkan IP karena aplikasi tidak menjamin urutan lease.

`script` memakai jam tetap 2025-01-01 01:01:01 UTC, subnet IPv4 `192.0.2.0/24` dan IPv6 `2001:db8::/64`, serta penyimpanan JSON sementara. Langkahnya `add`, `update`, `remove`, `list`, `ip`, `host`, `mac`, dan `reset`. Respons berisi hasil tiap langkah dan isi berkas terakhir. `validate_lease` memeriksa lease dan mengembalikan status blokir. Objek lease mengikuti field Go `IP`, `Expiry`, `Hostname`, `HWAddr` (base64), dan `IsStatic`.

`go test ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` menguji harness dan tes Go. Oracle ini menangani alokasi paket di perangkat palsu untuk kasus frame yang disebutkan di bawah; kerangka frame untuk semua matriks handler Go dan seluruh jalur route belum lengkap. Saat mem-port handler, tambah fixture dari tes Go lalu bandingkan paket jawaban per byte dan baca ulang lease.

### Frame Ethernet dan HTTP control

- Operasi `v4_frame` dan `v6_frame` menerima `frame` (satu frame) atau `frames` (urutan frame), masing-masing byte array JSON/base64. Server memakai interface perangkat palsu, alamat dan jam tetap, database lease JSON sementara, lalu mengembalikan `responses` per frame, `leases` terurut IP, dan byte `file` setelah transaksi.
- `initial_leases` mengisi database sebelum server mulai, `no_response` menandai frame yang memang harus tidak menghasilkan jawaban, `address_unavailable` memakai checker lokal deterministik untuk menandai alamat yang sibuk dan output `address_checks` merekam urutan probe, serta `v4_options`/`v6_options` memasang opsi eksplisit ke config server. Setiap opsi dapat memberi `length` eksplisit untuk menguji validasi. Checker ini tidak membuka socket.
- Kasus tetap mencakup DHCPv4 DISCOVER/OFFER (MAC nol, alamat hardware malformed, dan lease kedaluwarsa), REQUEST/ACK termasuk INIT-REBOOT, NAK, renew, release, decline, relay-agent forward, dan custom option; DHCPv6 SOLICIT/ADVERTISE dan rapid-commit/REPLY, pool penuh, Solicit→Request, REQUEST/REPLY termasuk NotOnLink, CONFIRM, INFORMATION-REQUEST, renew, rebind, release, decline, serta custom option. Tes memeriksa jenis pesan, status IA, IP, lease aktif, dan file lease yang dipersistenkan.
- `validate_v4`, `validate_v6`, `validate_service`, dan `validate_legacy_v4` menerima objek `validation` berbasis JSON, lalu mengembalikan teks error Go persis. `validate_icmp_checker` dan `validate_icmp_dialer` menerima `icmp_validation` untuk memvalidasi config tanpa membuka socket; checker memakai jam tetap, logger lokal, dan dialer palsu yang tidak boleh dipanggil. Fixture mencakup tabel IPv4/IPv6, layanan multi-interface/overlap, tiga error `dhcpd.V4ServerConf`, serta config ICMP yang menjadi bagian tes Go.
- Operasi `http_routes` mencatat semua method/path yang didaftarkan oleh `dhcpd.Create`. Operasi `http` menjalankan daftar panggilan pada registrar/mux Go yang sama, menangkap status dan body per permintaan. Tes tetap saat ini mencakup status, add/update/remove static lease, reset leases, `set_config` nonaktif, reset, JSON invalid dan method salah. Tambahkan seluruh error validasi dari tes Go. Jangan mengaktifkan DHCP pada interface host atau menjalankan jalur `set_static_ip`.
- ICMP frame probing tetap parsial: packet handler memakai `EmptyAddressChecker` kecuali `address_unavailable` memilih checker palsu deterministik untuk tes alokasi. Tes Go `ICMPAddressChecker` memakai `fakenet.PacketConn` dan dialer palsu, sehingga bisa diuji tanpa host socket, tetapi operasi JSON belum menerima scripted peer/reply/dial/write/close hasil. Jangan mengganti ini dengan raw ICMP atau live-interface test.
- Tes HTTP juga memeriksa error parse lease, MAC tidak dikenal, IP/hostname duplikat, empty hostname, v4/v6 static update, konfigurasi v4 invalid, dan konfigurasi yang menonaktifkan kedua keluarga. Route `find_active_dhcp` hanya diuji untuk JSON invalid dan nama interface kosong; input bernama menjalankan pemeriksaan live DHCP di jaringan host. `interfaces` tidak dijalankan karena hasilnya bergantung pada interface host dan command runner.
- Oracle frame dan route ini menguji pembanding Go saja. Tes parity Rust wajib mengirim input JSON yang sama ke oracle dan implementasi Rust, membandingkan respons frame byte per byte, data lease, status dan body HTTP.
- [GO-TEST-MAP.md](../oracle/dhcp/GO-TEST-MAP.md) memetakan setiap fungsi `Test*` di `internal/dhcpd` dan `internal/dhcpsvc` ke bukti oracle, celah parsial, atau pengecualian dengan alasan. Jangan menganggap baris `Partial`/`Exception` sudah dipenuhi oleh Rust.

## Rencana uji veth

1. Pra-uji `rootlesskit unshare -nm true`. Cari dukungan `ip link add … type veth` di dalam namespace baru. Jika ada penolakan kernel, catat pesan dan exit code. Gunakan container sekali pakai hanya bila daemon yang sudah tersedia dapat menjalankannya.
2. Jalankan satu pasangan veth saja di namespace terisolasi. Pastikan ID namespace jaringan berbeda dari host. Set alamat sisi server `192.0.2.2/24` dan `2001:db8::2/64`. Ujung klien memakai MAC sintetis dan hanya terhubung ke veth.
3. Uji handler v4 dan v6 dari frame yang dikirim melalui perangkat paket lokal. Port 67/68 dan 546/547 dalam header mengikuti protokol. Pengujian dengan bind socket pada port di bawah 1024 perlu izin terpisah. API kontrol memakai loopback dan port tinggi.
4. Jalankan Go dan Rust bergiliran pada pasangan veth baru memakai fixture yang sama. Bandingkan transaksi dan byte opsi jawaban, lease setelah commit/release/decline, pencarian host/PTR, dan isi berkas setelah restart silang.
5. Tutup proses kemudian namespace. Catat jumlah kasus, perbedaan, dan bukti kedua keluarga untuk `REPORT.md`.
