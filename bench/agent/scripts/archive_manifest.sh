set -eu
rm -rf /tmp/ag-work
mkdir -p /tmp/ag-work/out
tar -xzf /work/input.tar.gz -C /tmp/ag-work/out
files=$(find /tmp/ag-work/out -type f | wc -l | tr -d ' ')
manifest=$(sha256sum /tmp/ag-work/out/data/dir*/*.txt | sha256sum | cut -d' ' -f1)
echo "archive_files=$files"
echo "archive_manifest=$manifest"
