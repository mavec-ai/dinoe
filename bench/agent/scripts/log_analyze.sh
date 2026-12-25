set -eu
errors=$(grep -c '^ERROR ' /work/input.log)
summary=$(awk '/^ERROR /{for(i=1;i<=NF;i++) if($i ~ /^num=/){split($i,a,"="); s+=a[2]; n++}} END{printf "%d:%d", n, s}' /work/input.log)
top=$(grep '^ERROR ' /work/input.log | sed 's/.*token=\([a-z0-9]*\).*/\1/' | sort | uniq -c | sort -rn | head -n 1 | tr -s ' ' | sed 's/^ //')
digest=$(sha256sum /work/input.log | cut -d' ' -f1)
echo "log_errors=$errors"
echo "log_summary=$summary"
echo "log_top=$top"
echo "log_digest=$digest"
