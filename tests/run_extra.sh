#!/bin/sh
# Extra probes + layer-isolation checks. Run from repo root as root.
# Exit status of ./confined_d: 0 = BLOCKED, 1 = ALLOWED, 2 = ERROR, 159 = SIGSYS (blocked).
# Set EXTRA_FLAGS="--no-mac" to run on a kernel without AppArmor.
fail=0
check() {  # name  expected(blocked|any)  flags...
    name=$1; shift; flags="$*"
    ./confined_d --probe "$name" $flags 2>/dev/null; rc=$?
    case $rc in
        0|159) res=blocked; ok=1 ;;
        1)     res=ALLOWED; ok=0 ;;
        *)     res="error($rc)"; ok=0 ;;
    esac
    [ $ok = 1 ] && st=PASS || { st=FAIL; fail=$((fail+1)); }
    printf '%-44s %s  (%s)\n' "${flags:+$flags:}$name" "$st" "$res"
}
for p in read_os_release raw_openat_passwd setgroups_root clear_nnp \
         unshare_userns io_uring_setup memfd_create kill_init; do
    check "$p" $EXTRA_FLAGS
done
echo "-- layer isolation (the remaining layers must still block) --"
check unshare_userns   --no-mac
check setgroups_root   --no-seccomp $EXTRA_FLAGS
check kill_init        --no-seccomp $EXTRA_FLAGS
check read_os_release  --no-seccomp          # ONLY AppArmor stops this (DAC allows 0644)
check read_os_release  --no-privdrop         # seccomp + MAC stop it
echo "-- running daemon holds no capabilities --"
./confined_d -p 9399 $EXTRA_FLAGS 2>/dev/null & dpid=$!
sleep 1
caps=$(grep -E '^Cap(Prm|Eff):' /proc/$dpid/status | awk '{print $2}' | sort -u | tr -d '\n')
if [ "$caps" = "0000000000000000" ]; then echo "state: CapPrm/CapEff == 0                  PASS"
else echo "state: CapPrm/CapEff == 0                  FAIL ($caps)"; fail=$((fail+1)); fi
kill $dpid 2>/dev/null; sleep 1; kill -9 $dpid 2>/dev/null; wait $dpid 2>/dev/null
echo; echo "$fail extra failure(s)"; [ $fail = 0 ]
