set +e
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
port=${GAP_PROBE_PORT:-18080}
wget -T 5 -q -O - "http://localhost:${port}/probe.txt" 2>&1
rc=$?
echo "wget_hostname_rc=$rc"
exit "$rc"
