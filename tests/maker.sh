#!/bin/sh
# In the helper container: the documented commands make the hashes and the maker puts the file on
# the image. The answer files of the MOS tests are written here.
set -eu
export MTOOLS_SKIP_CHECK=1
cd /work
a=/repo/answerfile.py
ssh-keygen -q -t ed25519 -N '' -C test@answerfile -f key
PASS='Pa55 word;$x'
admin=$(mkpasswd -m bcrypt "$PASS")
admin2=$(htpasswd -nbBC 10 anna "$PASS" | sed -n 's/^anna://p')
root=$(openssl passwd -6 "rootpw-test")
printf '%s' "$PASS" >pass
printf '%s' "$root" >roothash
printf '%s' "$admin" >adminhash
printf '%s' "$admin2" >adminhash2
python3 - "$admin" "$root" "$(cat key.pub)" <<'PY'
import json, sys
admin, root, key = sys.argv[1:]
full = {"hostname": "answerbox", "timezone": "Europe/Helsinki", "keymap": "fi",
        "network": {"address": "10.213.77.50/24", "gateway": "10.213.77.1", "dns": ["1.1.1.1"]},
        "root": {"ssh_keys": [key], "password_hash": root},
        "admin": {"username": "anna", "password_hash": admin},
        "notifications": [{"name": "ntfy", "enabled": False, "url": "https://ntfy.sh/answerfile-secret-topic"}],
        "hub": {"repositories": ["https://github.com/luuvasara/mos-templates"]},
        "plugins": ["mos-userscripts"], "services": {"samba": False, "samba_discovery": False},
        "list_disks": True}
open("full.json", "w").write("// written by the test\n" + json.dumps(full, indent=1))
PY
python3 $a check full.json
python3 $a put full.json stick.img
python3 $a put full.json stick.img
mtype -i stick.img ::/optional/scripts/post-start.sh
[ "$(mtype -i stick.img ::/optional/scripts/post-start.sh | grep -c mos-answer-file)" = 1 ]
mtype -i stick.img ::/optional/answers/answerfile.py | cmp - $a
echo "PASS maker: released image gets the three files, twice without doubling"
# something that is not a MOS stick is refused and nothing is written
rc=0
python3 $a put full.json pass 2>err || rc=$?
cat err
[ $rc = 1 ]
grep -q "not a MOS image" err
echo "PASS maker: a file that is no MOS image is refused"
