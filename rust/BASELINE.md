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

## Benchmark lengkap

Alat resmi untuk M1 dan laporan akhir adalah `rust/bench/bench.py`. Alat ini menambah TCP, DoT, DoH, beban campuran, CPU per query, dan daftar filter nyata dari testdata urlfilter (SDN filter, hosts, EasyList). Binary dijalankan bergantian di setiap putaran.

```bash
python3 rust/bench/bench.py go=bin/agh-go rust=<binary> --lists both
```

Hasil Go, satu putaran, 1,5 detik per skenario, tiga agen lain sedang bekerja di mesin yang sama:

| Daftar | Skenario | QPS | p50 | p99 | CPU per query |
|---|---|---:|---:|---:|---:|
| sintetis | UDP hit, 32 klien | 100.418 | 233 µs | 1,80 ms | 58 µs |
| sintetis | UDP miss, 32 klien | 44.235 | 590 µs | 2,62 ms | 150 µs |
| sintetis | UDP blokir, 32 klien | 64.775 | 322 µs | 3,02 ms | 101 µs |
| nyata | UDP hit, 32 klien | 92.448 | 253 µs | 1,94 ms | 63 µs |
| nyata | UDP blokir, 32 klien | 75.882 | 273 µs | 2,76 ms | 71 µs |
| nyata | DoT hit, 32 klien | 77.298 | 285 µs | 2,28 ms | 86 µs |
| nyata | DoH hit, 32 klien | 42.095 | 607 µs | 3,44 ms | 161 µs |

| Daftar | RSS idle | RSS sesudah 100.000 domain diblokir sekali |
|---|---:|---:|
| sintetis (100.000 aturan) | 52 MB | 798 MB |
| nyata | 55 MB | 160 MB |

Syarat RSS di bagian 9 memakai daftar sintetis, sesudah tepat 100.000 domain berbeda diblokir.
