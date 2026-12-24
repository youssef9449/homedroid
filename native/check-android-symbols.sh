#!/usr/bin/env bash
# Audits every bundled binary in app/src/main/jniLibs/ against Android 5 (API 21), the
# app's minSdk. Three failure modes are checked, all of which crash-loop on Lollipop:
#   1. no SysV DT_HASH       -> "CANNOT LINK EXECUTABLE: empty/missing DT_HASH"
#                               (Android 5's linker has no GNU hash support)
#   2. an unresolvable DT_NEEDED -> "CANNOT LINK EXECUTABLE: library "x.so" not found"
#                               (neither bundled nor shipped by the API 21 NDK)
#   3. an undefined dynamic symbol that no dependency exports at API 21
#                               -> "CANNOT LINK EXECUTABLE: cannot locate symbol "x"".
# Bionic added several symbols after API 21 (e.g. __register_atfork and the stderr data
# symbol arrived in API 23, getifaddrs in API 24); when a later API exports a missing
# symbol, the report names the API so the culprit is obvious.
#
#   native/check-android-symbols.sh [abi...]   # default: every bundled ABI
#
# build-all.sh runs this after building so a bad symbol stops the build instead of
# shipping to phones. Needs only the NDK (llvm-readelf); no device or emulator.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
out="$(dirname "$here")/app/src/main/jniLibs"

ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [[ -z "$ndk" ]]; then
  sdk="${ANDROID_HOME:-$HOME/Android/Sdk}"
  ndk="$(ls -d "$sdk"/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
fi
[[ -d "$ndk" ]] || { echo "Android NDK not found; set ANDROID_NDK_HOME" >&2; exit 1; }
tc="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
sys="$ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot"
readelf="$tc/llvm-readelf"

if (($#)); then abis=("$@"); else mapfile -t abis < <(ls "$out" 2>/dev/null); fi
((${#abis[@]})) || { echo "no binaries under $out; build first (native/build-all.sh)" >&2; exit 1; }

triple_of() { # ELF machine -> NDK triple
  case "$1" in
    ARM) echo arm-linux-androideabi ;;
    AArch64) echo aarch64-linux-android ;;
    "Advanced Micro Devices X86-64") echo x86_64-linux-android ;;
    *) echo "" ;;
  esac
}

# exports <lib>: global defined dynamic symbols, @version suffixes stripped
exports() {
  "$readelf" --dyn-syms "$1" 2>/dev/null | awk '$7!="UND"{print $8}' | sed 's/@.*//' | sort -u
}

# first_api_with <triple> <lib> <sym>: lowest API above 21 whose stub exports the symbol
first_api_with() {
  local t=$1 lib=$2 sym=$3 api
  for api in $(ls "$sys/usr/lib/$t" 2>/dev/null | grep -E '^[0-9]+$' | sort -n); do
    [[ "$api" -le 21 ]] && continue
    if exports "$sys/usr/lib/$t/$api/$lib" | grep -Fxq "$sym"; then echo "$api"; return; fi
  done
  echo ""
}

declare -i checked=0 failed=0
for abi in "${abis[@]}"; do
  dir="$out/$abi"
  [[ -d "$dir" ]] || { echo "skip $abi: no such ABI dir" >&2; continue; }
  for bin in "$dir"/*.so; do
    [[ -e "$bin" ]] || continue
    checked+=1
    machine="$("$readelf" -h "$bin" | awk -F': +' '/^ *Machine:/{print $2}')"
    t="$(triple_of "$machine")"
    if [[ -z "$t" ]]; then
      echo "FAIL $(basename "$bin") ($abi): unknown ELF machine '$machine'"
      failed+=1
      continue
    fi

    # Static blobs (proot's loader is built -static -nostdlib) have no dynamic
    # section (llvm-readelf prints nothing): no linker ever resolves them, so
    # there is nothing to check.
    if [[ -z "$("$readelf" -d "$bin" 2>/dev/null)" ]]; then
      continue
    fi

    # 1. Lollipop's linker refuses binaries without a SysV hash table.
    if ! "$readelf" -d "$bin" | grep -q '(HASH)'; then
      echo "FAIL $(basename "$bin") ($abi): no SysV DT_HASH; Android 5's linker cannot resolve symbols"
      failed+=1
    fi

    # 2. Every needed library must be bundled or in the API 21 sysroot,
    # 3. and every undefined symbol must be exported by one of them.
    needed="$(mktemp)"; all_exports="$(mktemp)"
    : > "$all_exports"
    while read -r lib; do
      [[ -n "$lib" ]] || continue
      dep=""
      if [[ -e "$dir/$lib" ]]; then
        dep="$dir/$lib"
      elif [[ -e "$sys/usr/lib/$t/21/$lib" ]]; then
        dep="$sys/usr/lib/$t/21/$lib"
      elif [[ -e "$sys/usr/lib/$t/$lib" ]]; then
        dep="$sys/usr/lib/$t/$lib"
      else
        echo "FAIL $(basename "$bin") ($abi): needs '$lib', which is neither bundled nor in the API 21 sysroot"
        failed+=1
        continue
      fi
      echo "$lib $dep" >> "$needed"
      exports "$dep" >> "$all_exports"
    done < <("$readelf" -d "$bin" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p')
    while read -r sym; do
      [[ -n "$sym" ]] || continue
      if ! grep -Fxq -- "$sym" "$all_exports"; then
        msg="FAIL $(basename "$bin") ($abi): symbol '$sym' is undefined and no dependency exports it at API 21"
        while read -r lib dep; do
          api="$(first_api_with "$t" "$lib" "$sym")"
          if [[ -n "$api" ]]; then msg+=" ($lib first ships it in API $api)"; break; fi
        done < "$needed"
        echo "$msg"
        failed+=1
      fi
    done < <("$readelf" --dyn-syms "$bin" | awk '$7=="UND" && $5!="WEAK"{print $8}' | sed 's/@.*//' | sort -u)
    rm -f "$needed" "$all_exports"
  done
done

echo "checked $checked binaries across ${#abis[@]} ABI(s): $failed failure(s)"
((failed == 0)) || exit 1
