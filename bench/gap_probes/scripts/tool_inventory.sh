set +e
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
for tool in apk python3 node gcc make curl wget git; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf '%s=1\n' "$tool"
  else
    printf '%s=0\n' "$tool"
  fi
done
