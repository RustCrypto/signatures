#!/usr/bin/env bash
# Arm Cortex-M3 has operand-dependent timings for long multiplies and division.
set -euo pipefail
cd "$(dirname "$0")/../.."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CARGO_TARGET_DIR="$work/target"
export CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
export RUSTFLAGS="${RUSTFLAGS:-} --cfg ml_dsa_checkct --cfg ml_dsa_cortex_m3 -Ctarget-cpu=cortex-m3 -Csymbol-mangling-version=v0 -Clink-arg=--entry=_start"
target=thumbv7m-none-eabi
cargo build --locked --release -p ml-dsa-checkct --bin driver --target "$target"

host=$(rustc -vV | sed -n 's/^host: //p')
objdump="$(rustc --print sysroot)/lib/rustlib/$host/bin/llvm-objdump"
"$objdump" -d --demangle --no-show-raw-insn "$CARGO_TARGET_DIR/$target/release/driver" > "$work/driver.asm"
for set in 44 65 87; do
    if ! grep -Fq "<cortex_m3_$set>:" "$work/driver.asm"; then
        echo "Missing ML-DSA-$set arithmetic in Cortex-M3 disassembly" >&2
        exit 1
    fi
done

# Scan the whole arithmetic-only executable, including out-of-line helpers.
# Thumb instructions can have a condition code and/or width suffix.
awk '
    /^[[:xdigit:]]+ <.*>:$/ { symbol = $0 }
    /^[[:space:]]*[[:xdigit:]]+:/ && tolower($2) ~ /^(umull|smull|umlal|smlal|udiv|sdiv)(eq|ne|hs|cs|lo|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(\.[nw])?$/ {
        if (++count <= 8) print symbol "\n" $0
    }
    END {
        print count+0, "operand-dependent multiply/divide instruction(s) in Cortex-M3 ML-DSA arithmetic"
        exit (count != 0)
    }
' "$work/driver.asm"
