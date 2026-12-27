#!/bin/sh
# Antrean build untuk banyak agen: paling banyak 3 cargo sekaligus (RAM 12 GB),
# berbagi 3 folder build (hemat disk).
#   sh rust/tools/slot.sh cargo test -p agh-x     jalankan di slot kosong
#   sh rust/tools/slot.sh --solo <perintah>       pegang semua slot (benchmark)
ROOT=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs
DIR=$ROOT/rust/target/slots
mkdir -p "$DIR"
export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=4
# Tanpa debuginfo dan incremental: folder build jauh lebih kecil.
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
if [ "$1" = --solo ]; then
    shift
    exec 7>"$DIR/1.lock" 8>"$DIR/2.lock" 9>"$DIR/3.lock"
    flock 7 && flock 8 && flock 9 || exit 1
    exec "$@"
fi
while :; do
    for i in 1 2 3; do
        exec 9>"$DIR/$i.lock"
        if flock -n 9; then
            export CARGO_TARGET_DIR="$DIR/target$i"
            # Slot ini milik kita: buang cache-nya bila disk hampir penuh.
            if [ "$(df -Pk "$DIR" | awk 'NR==2 {print $4}')" -lt 6291456 ]; then
                rm -rf -- "$CARGO_TARGET_DIR"
            fi
            exec "$@"
        fi
    done
    sleep 5
done
