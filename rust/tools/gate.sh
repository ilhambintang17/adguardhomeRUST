#!/bin/sh
# Tes seluruh workspace dari checkout utama. Memakai adapter namespace native,
# karena rootlesskit di host ini gagal menulis uid_map. Tanpa skip.
#   sh rust/tools/slot.sh sh rust/tools/gate.sh
ROOT=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs
C=$ROOT/rust/target/coord
mkdir -p "$C/bin" "$C/tmp"
printf '#!/bin/sh\n[ "$1" = unshare ] && [ "$2" = -nm ] || exit 125\nshift 2\nexec unshare -Urnm "$@"\n' > "$C/bin/rootlesskit"
chmod +x "$C/bin/rootlesskit"
# Folder build khusus gate: folder slot dipakai semua worktree dan bisa memberi artefak basi.
cd "$ROOT/rust" && CARGO_TARGET_DIR="$ROOT/rust/target/gate" RUSTUP_TOOLCHAIN=1.97 TMPDIR="$C/tmp" PATH="$C/bin:$PATH" cargo test --workspace > "$C/test.log" 2>&1
e=$?
echo "exit=$e"
grep -aE '^test result' "$C/test.log" | awk '{p+=$4; f+=$6; i+=$8} END {print "passed="p, "failed="f, "ignored="i, "suites="NR}'
grep -aE 'FAILED|panicked' "$C/test.log" | head
rm -rf "$C/tmp" "$C/bin"
exit $e
