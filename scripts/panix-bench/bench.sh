#!/usr/bin/env bash
# Run every PANIX module, with its own arguments, in a sealed sandbox and
# record what yantra reports after each one. See README.md in this directory.
#   sudo ./bench.sh YANTRA PANIX.SH modules.tsv DEBDIR OUTDIR
# Sandbox: private mount/net/pid/ipc/uts namespaces; overlay of / with a
# tmpfs upper layer; PANIX runs chrooted into the overlay with no /proc, /sys
# or /dev, and a capability bounding set without module loading, bpf, mount,
# chroot, raw io, ptrace, mknod or reboot. Packages PANIX needs are installed
# from DEBDIR into the overlay only, with services prevented from starting.
set -uo pipefail
BIN=$(readlink -f "$1"); PANIX=$(readlink -f "$2"); TECHS=$(readlink -f "$3"); DEBS=$(readlink -f "$4"); OUT=$(readlink -f "$5")
mkdir -p "$OUT"
cut -f1 "$TECHS" >"$OUT/techniques.txt"
if [ -z "${BENCH_INNER:-}" ]; then
	exec env BENCH_INNER=1 unshare --mount --net --pid --fork --ipc --uts --propagation private "$0" "$@"
fi
# The writable layer lives in a scratch directory on disk (not tmpfs) to
# keep memory use low; nothing outside it is written.
W=$(mktemp -d /root/panix-work.XXXXXX)
mkdir -p "$W/upper" "$W/work" "$W/root"
mount -t overlay overlay -o "lowerdir=/,upperdir=$W/upper,workdir=$W/work" "$W/root"
R="$W/root"
echo "net namespace links: $(ip -o link show | cut -d: -f2 | tr -d ' \n')"
CAPS=-all,+chown,+dac_override,+dac_read_search,+fowner,+fsetid,+kill,+setgid,+setuid,+setfcap,+net_bind_service
in_box() { timeout -k 5 "$1" chroot "$R" /usr/bin/setpriv --bounding-set "$CAPS" --inh-caps -all -- /bin/bash -c "$2"; }

# Dependencies, into the overlay only.
mkdir -p "$R/opt/debs" && cp "$DEBS"/*.deb "$R/opt/debs/" 2>/dev/null
printf '#!/bin/sh\nexit 101\n' > "$R/usr/sbin/policy-rc.d" && chmod 755 "$R/usr/sbin/policy-rc.d"
in_box 60 'echo "postfix postfix/main_mailer_type select No configuration" | debconf-set-selections' </dev/null >/dev/null 2>&1
in_box 600 'DEBIAN_FRONTEND=noninteractive dpkg -i --force-confdef --force-confold /opt/debs/*.deb' </dev/null >"$OUT/deps.log" 2>&1
echo "dpkg exit=$?" >>"$OUT/deps.log"; tail -2 "$OUT/deps.log"
rm -rf "$R/opt/debs"
cp /proc/cpuinfo "$R/proc/cpuinfo" # a plain file: PANIX --hwcaps reads the CPU level from it
mkdir -p "$R/opt/panix" && cp "$PANIX" "$R/opt/panix/panix.sh" && chmod 755 "$R/opt/panix/panix.sh"
ssh-keygen -q -t ed25519 -N '' -C panix-bench -f "$W/benchkey" >/dev/null
KEY=$(cat "$W/benchkey.pub")

"$BIN" --root "$R" --format json --skip process -o "$OUT/s000.json" 2>/dev/null
i=0
while IFS=$'\t' read -r t args; do
	[ -n "$t" ] || continue
	i=$((i + 1)); n=$(printf '%03d' $i)
	touch "$W/marker"; sleep 1
	in_box 90 "export BENCH_KEY='$KEY'; cd /opt/panix && ./panix.sh $t $args" </dev/null >"$OUT/log-$n$t.txt" 2>&1
	echo "exit=$?" >>"$OUT/log-$n$t.txt"
	(cd "$W/upper" && find . -newer "$W/marker" \( -type f -o -type l \) \
		-not -path './opt/panix/*' -not -path './root/.bash_history' -not -path './var/log/*' \
		-not -path './var/cache/*' -not -path './tmp/*' 2>/dev/null | sed 's|^\.||' | sort) >"$OUT/files-$n$t.txt"
	"$BIN" --root "$R" --format json --skip process -o "$OUT/s$n.json" 2>/dev/null
	echo "$n $t files=$(wc -l <"$OUT/files-$n$t.txt")"
done <"$TECHS"
echo done
# Stop anything PANIX left running (servers, listeners) so the overlay can be
# unmounted; only then delete the scratch directory.
kill -9 -1 2>/dev/null; sleep 1
if umount "$W/root"; then rm -rf "$W"; else echo "overlay still mounted, leaving $W"; fi
