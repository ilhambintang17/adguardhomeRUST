 09:31:06 up 11:26,  1 user,  load average: 1.55, 1.34, 1.93
load average: ['7.22', '6.02', '4.26'], rounds: 5, duration: 1500ms

| Lists | Scenario | Binary | QPS | p50 µs | p99 µs | p99.9 µs | CPU µs/query | bad |
|---|---|---|---:|---:|---:|---:|---:|---:|
| synthetic | udp hit c=1 | go | 19,648 | 46 | 116 | 1045 | 66.5 | 0 |
| synthetic | udp hit c=1 | goslice | 29,174 | 32 | 68 | 153 | 42.3 | 0 |
| synthetic | udp hit c=1 | rust | 56,563 | 17 | 28 | 53 | 11.4 | 0 |
| synthetic | udp miss c=1 | go | 7,881 | 121 | 205 | 1200 | 151.6 | 0 |
| synthetic | udp miss c=1 | goslice | 10,691 | 89 | 146 | 273 | 104.2 | 0 |
| synthetic | udp miss c=1 | rust | 18,253 | 52 | 94 | 181 | 40.9 | 0 |
| synthetic | udp block c=1 | go | 11,157 | 82 | 177 | 1754 | 116.7 | 0 |
| synthetic | udp block c=1 | goslice | 17,217 | 55 | 113 | 398 | 76.7 | 0 |
| synthetic | udp block c=1 | rust | 57,533 | 17 | 26 | 35 | 11.1 | 0 |
| synthetic | udp hit c=32 | go | 100,754 | 226 | 1765 | 4179 | 52.7 | 0 |
| synthetic | udp hit c=32 | goslice | 148,073 | 197 | 607 | 1135 | 32.7 | 0 |
| synthetic | udp hit c=32 | rust | 491,115 | 60 | 168 | 599 | 10.5 | 0 |
| synthetic | udp miss c=32 | go | 38,783 | 723 | 2711 | 4927 | 129.0 | 0 |
| synthetic | udp miss c=32 | goslice | 57,097 | 547 | 1538 | 2246 | 85.6 | 0 |
| synthetic | udp miss c=32 | rust | 133,020 | 222 | 629 | 1140 | 42.1 | 0 |
| synthetic | udp block c=32 | go | 57,186 | 367 | 2903 | 6354 | 90.1 | 0 |
| synthetic | udp block c=32 | goslice | 110,677 | 231 | 1121 | 2329 | 52.0 | 0 |
| synthetic | udp block c=32 | rust | 563,065 | 52 | 139 | 617 | 9.2 | 0 |
| synthetic | udp mixed c=32 | go | 72,605 | 294 | 2673 | 5404 | 76.1 | 0 |
| synthetic | udp mixed c=32 | goslice | 117,487 | 167 | 1781 | 2805 | 48.4 | 0 |
| synthetic | udp mixed c=32 | rust | 355,012 | 69 | 322 | 567 | 15.9 | 0 |
| synthetic | tcp hit c=32 | go | 89,167 | 237 | 2024 | 4756 | 60.1 | 0 |
| synthetic | tcp hit c=32 | goslice | 172,095 | 147 | 665 | 2112 | 34.8 | 0 |
| synthetic | tcp hit c=32 | rust | 398,316 | 73 | 202 | 595 | 13.6 | 0 |
| synthetic | dot hit c=32 | go | 78,575 | 276 | 2188 | 4619 | 69.8 | 0 |
| synthetic | dot hit c=32 | goslice | 143,157 | 179 | 753 | 2129 | 41.2 | 0 |
| synthetic | dot hit c=32 | rust | 349,478 | 84 | 230 | 678 | 15.9 | 0 |
| synthetic | dot block c=32 | go | 70,914 | 256 | 2660 | 5743 | 73.1 | 0 |
| synthetic | dot block c=32 | goslice | 133,177 | 197 | 791 | 2045 | 44.4 | 0 |
| synthetic | dot block c=32 | rust | 371,196 | 79 | 233 | 586 | 14.9 | 0 |
| synthetic | doh hit c=32 | go | 42,378 | 606 | 3404 | 5730 | 134.1 | 0 |
| synthetic | doh hit c=32 | goslice | 58,462 | 479 | 1897 | 4260 | 100.4 | 0 |
| synthetic | doh hit c=32 | rust | 110,435 | 244 | 1074 | 2302 | 40.2 | 0 |
| synthetic | doh block c=32 | go | 41,261 | 564 | 3778 | 7261 | 135.5 | 0 |
| synthetic | doh block c=32 | goslice | 58,752 | 472 | 1910 | 4432 | 100.1 | 0 |
| synthetic | doh block c=32 | rust | 109,570 | 246 | 1075 | 2352 | 39.2 | 0 |
| real | udp hit c=1 | go | 18,727 | 48 | 124 | 1083 | 69.4 | 0 |
| real | udp hit c=1 | goslice | 27,628 | 34 | 73 | 162 | 45.1 | 0 |
| real | udp hit c=1 | rust | 47,024 | 20 | 32 | 58 | 14.9 | 0 |
| real | udp miss c=1 | go | 7,756 | 124 | 208 | 1221 | 156.1 | 0 |
| real | udp miss c=1 | goslice | 10,485 | 91 | 148 | 315 | 107.7 | 0 |
| real | udp miss c=1 | rust | 16,640 | 57 | 105 | 171 | 46.9 | 0 |
| real | udp block c=1 | go | 15,400 | 56 | 135 | 1635 | 84.4 | 0 |
| real | udp block c=1 | goslice | 11,784 | 94 | 148 | 326 | 98.6 | 0 |
| real | udp block c=1 | rust | 22,402 | 55 | 87 | 141 | 34.0 | 0 |
| real | udp hit c=32 | go | 93,802 | 241 | 1832 | 4253 | 56.9 | 0 |
| real | udp hit c=32 | goslice | 145,556 | 200 | 610 | 1003 | 34.5 | 0 |
| real | udp hit c=32 | rust | 360,888 | 77 | 205 | 598 | 15.5 | 0 |
| real | udp miss c=32 | go | 37,669 | 723 | 2947 | 5120 | 134.7 | 0 |
| real | udp miss c=32 | goslice | 55,860 | 565 | 1579 | 2266 | 87.0 | 0 |
| real | udp miss c=32 | rust | 112,707 | 273 | 548 | 1014 | 50.7 | 0 |
| real | udp block c=32 | go | 80,334 | 243 | 2499 | 5485 | 62.2 | 0 |
| real | udp block c=32 | goslice | 92,276 | 203 | 1785 | 2663 | 61.0 | 0 |
| real | udp block c=32 | rust | 247,188 | 102 | 531 | 973 | 23.7 | 0 |
| real | udp mixed c=32 | go | 71,833 | 293 | 2847 | 5106 | 77.3 | 0 |
| real | udp mixed c=32 | goslice | 100,208 | 143 | 1984 | 3022 | 54.7 | 0 |
| real | udp mixed c=32 | rust | 230,582 | 110 | 419 | 585 | 25.5 | 0 |
| real | tcp hit c=32 | go | 83,458 | 257 | 2072 | 4391 | 65.2 | 0 |
| real | tcp hit c=32 | goslice | 163,147 | 155 | 790 | 1324 | 36.5 | 0 |
| real | tcp hit c=32 | rust | 304,937 | 101 | 208 | 443 | 18.6 | 0 |
| real | dot hit c=32 | go | 74,008 | 295 | 2312 | 4842 | 74.3 | 0 |
| real | dot hit c=32 | goslice | 133,360 | 191 | 890 | 1557 | 44.9 | 0 |
| real | dot hit c=32 | rust | 271,999 | 115 | 223 | 446 | 21.2 | 0 |
| real | dot block c=32 | go | 70,984 | 253 | 2800 | 5759 | 72.1 | 0 |
| real | dot block c=32 | goslice | 83,525 | 137 | 2232 | 3233 | 65.9 | 0 |
| real | dot block c=32 | rust | 191,341 | 149 | 426 | 638 | 29.6 | 0 |
| real | doh hit c=32 | go | 40,195 | 637 | 3333 | 6194 | 142.4 | 0 |
| real | doh hit c=32 | goslice | 52,495 | 520 | 2050 | 3844 | 110.6 | 0 |
| real | doh hit c=32 | rust | 108,497 | 251 | 1082 | 2384 | 45.6 | 0 |
| real | doh block c=32 | go | 39,387 | 590 | 3857 | 7205 | 140.8 | 0 |
| real | doh block c=32 | goslice | 50,040 | 549 | 2041 | 3612 | 117.3 | 0 |
| real | doh block c=32 | rust | 100,128 | 245 | 1834 | 3094 | 51.7 | 0 |

| Lists | Metric | go | goslice | rust |
|---|---|---:|---:|---:|
| synthetic | start s | 0.13 | 0.08 | 0.03 |
| synthetic | RSS idle MB | 50.82 | 38.98 | 14.76 |
| synthetic | RSS after 100k blocked MB | 843.36 | 845.49 | 14.87 |
| synthetic | RSS after load MB | 1028.31 | 1265.49 | 30.64 |
| real | start s | 0.13 | 0.09 | 0.05 |
| real | RSS idle MB | 53.57 | 41.26 | 26.88 |
| real | RSS after 100k blocked MB | 168.80 | 143.94 | 39.96 |
| real | RSS after load MB | 244.37 | 205.66 | 47.61 |
