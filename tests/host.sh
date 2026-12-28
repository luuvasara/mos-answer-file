#!/bin/sh
# On the docker host. host.sh REPO MOS_IMG
set -eu
repo=$(cd "$1" && pwd)
img=$(realpath "$2")
work=$repo/.work
# the image, network and container names and the subnet are fixed: one run at a time on a docker host
exec 9>>"${ANSWERFILE_TEST_LOCK:-/tmp/mos-answer-file-test.lock}"
flock -w 7200 9
mkdir "$work"
limit="--memory=1500m --memory-swap=1500m"
helper=answer-file-helper
mos=answer-file-mos-userland
net=answer-file-e2e
cleanup() {
	# only what this run made
	for c in $(docker ps -aq --filter name='^answer-file-run$'); do docker rm -f "$c"; done
	for n in $(docker network ls -q --filter name="^$net\$"); do docker network rm "$n"; done
	for i in $(docker images -q $mos) $(docker images -q $helper); do docker image rm "$i"; done
	rm -rf "$work"
}
trap cleanup EXIT

docker build -q $limit -t $helper "$repo/tests/helper" >/dev/null

echo "=== unit tests"
docker run --rm $limit -v "$repo:/repo:ro" -e PYTHONDONTWRITEBYTECODE=1 $helper python3 -W ignore::ResourceWarning -m unittest discover -s /repo/tests

echo "=== the maker on a copy of the released image"
cp --sparse=always "$img" "$work/stick.img"
docker run --rm $limit -v "$repo:/repo:ro" -v "$work:/work" -e PYTHONDONTWRITEBYTECODE=1 $helper sh /repo/tests/maker.sh

echo "=== MOS userland from the image"
docker run --rm $limit -v "$work:/work:ro" $helper sh -c '
	set -e
	mkdir /x /r
	mcopy -i /work/stick.img ::/rootfs /r/rootfs
	cd /x
	xz -T1 -dc /r/rootfs | cpio -idm --quiet
	mkdir -p boot
	mcopy -s -i /work/stick.img ::/config ::/optional boot/
	tar -cf - .' | docker import - $mos >/dev/null

echo "=== apply inside MOS"
docker network create --subnet 10.213.77.0/24 --gateway 10.213.77.1 $net >/dev/null
docker run --name answer-file-run --rm $limit --cap-add NET_ADMIN --cap-add SYS_ADMIN \
	--network $net --ip 10.213.77.10 --hostname MOS \
	-v "$repo:/repo:ro" -v "$work:/work:ro" $mos /bin/bash /repo/tests/mos.sh
