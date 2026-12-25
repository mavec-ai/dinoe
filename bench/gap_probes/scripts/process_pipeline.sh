set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
printf 'c\na\nb\n' | sort | tr '\n' ','
printf '\n'
( echo child-job ) &
job=$!
wait "$job"
printf 'wait=ok\n'
