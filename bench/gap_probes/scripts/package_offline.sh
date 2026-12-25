set +e
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if ! command -v apk >/dev/null 2>&1; then
  echo no-apk
  exit 0
fi
echo "apk_version=$(apk --version 2>&1 | head -n 1)"
printf '' > /tmp/gap-empty-repos
apk add --no-cache --no-network --repositories-file /tmp/gap-empty-repos /nonexistent-gap.apk 2>&1 | head -n 3
echo package_probe=done
