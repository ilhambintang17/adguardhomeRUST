# Baseline Go

Diukur 2026-12-25 pada commit `36a05268`, Ryzen 5 6600H, 12 thread, RAM 12 GB, Go 1.27.5.
Perintah: `DUR=2s bench/run.sh Adguardhome bin/agh-go`. Config: `bench/work/AdGuardHome.yaml`, 100.000 aturan `||domain^`, stub lokal, UDP.
Load average saat mulai 9,81 karena harness DNS baru berhenti. Angka resmi untuk laporan akhir diukur ulang bergantian dengan versi Rust pada sesi yang sama.

| Skenario | Klien | QPS | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|
| Cache hit | 1 | 13.576 | 67 µs | 102 µs | 204 µs |
| Cache miss | 1 | 6.440 | 145 µs | 193 µs | 245 µs |
| Diblokir | 1 | 10.081 | 87 µs | 144 µs | 191 µs |
| Cache hit | 32 | 91.116 | 251 µs | 839 µs | 1,88 ms |
| Cache miss | 32 | 39.063 | 693 µs | 1,76 ms | 2,85 ms |
| Diblokir | 32 | 57.833 | 359 µs | 1,60 ms | 3,17 ms |

RSS: 51 MB idle, 775 MB sesudah beban. Run 4 detik sebelumnya mencapai 1.000 MB, karena lebih banyak aturan yang kena.

Belum diukur: DoT, DoH, dan daftar filter nyata. Ketiganya ditambahkan bersama M1, saat ada versi Rust untuk dibandingkan.
