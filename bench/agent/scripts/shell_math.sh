set -eu
n=1200
i=0
acc=1
while [ "$i" -lt "$n" ]; do
  acc=$(( (acc * 1103515245 + 12345 + i) % 2147483647 ))
  i=$((i + 1))
done
echo "shell_math=$acc"
