#!/bin/sh
# All tests, in containers: unit tests, the maker on a copy of the released MOS image, and the
# apply part inside the userland of that image.
#   HOST=user@buildhost MOS_IMG=/path/on/host/mos_amd64.img tests/run.sh
#   HOST=local MOS_IMG=mos_amd64.img tests/run.sh
# Needs docker on the host. MOS_IMG is the released image, unpacked.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
: "${HOST:?set HOST (user@buildhost or local)}" "${MOS_IMG:?set MOS_IMG (path on that host)}"
DIR=${DIR:-mos-answer-file-test}
LOCK=${LOCK:-$DIR/.lock}
if [ "$HOST" = local ]; then
	exec sh "$here/tests/host.sh" "$here" "$MOS_IMG"
fi
# the lock is taken before the copy on the host is replaced, and held until the run ends
tar -C "$here" --exclude=.git --exclude=.work --exclude=__pycache__ -cf - . |
	ssh "$HOST" "mkdir -p '$DIR' && flock -w 7200 '$LOCK' sh -c \"rm -rf '$DIR/repo' && mkdir '$DIR/repo' && tar -C '$DIR/repo' -xf - && timeout 900 sh '$DIR/repo/tests/host.sh' '$DIR/repo' '$MOS_IMG'\""
