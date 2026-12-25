set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
rm -rf /tmp/gap-probe
mkdir -p /tmp/gap-probe
printf 'alpha\nbeta\n' > /tmp/gap-probe/a.txt
printf 'gamma\n' >> /tmp/gap-probe/a.txt
sed 's/beta/BETA/' /tmp/gap-probe/a.txt > /tmp/gap-probe/b.txt
printf 'grep_count='
grep -c '^BETA$' /tmp/gap-probe/b.txt
printf 'sha256='
sha256sum /tmp/gap-probe/b.txt | cut -d' ' -f1
