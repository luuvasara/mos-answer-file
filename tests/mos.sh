#!/bin/bash
# Inside the userland of the released MOS image: its own API, init scripts and tools. The docker
# network's router (10.213.77.1) is the gateway. Differences from a real start: no MOS boot (the
# needed services are started here), eth0 starts with a fixed address instead of DHCP, and the
# port list is a stand-in because a container port has no device entry.
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
fails=0
ok() { echo "PASS $*"; }
ko() { echo "FAIL $*"; fails=$((fails + 1)); }
is() { if [ "$2" = "$3" ]; then ok "$1"; else ko "$1: got '$2', want '$3'"; fi; }
has() { if grep -q -- "$2" "$3"; then ok "$1"; else ko "$1: '$2' not in $3"; fi; }
# 0 found, 1 not found, anything else: the search itself failed, which proves nothing
hasnt() {
	grep -rqF -- "$2" "${@:3}"
	case $? in 0) ko "$1: found" ;; 1) ok "$1" ;; *) ko "$1: could not be searched" ;; esac
}
api() { curl -sS --unix-socket /run/mos-api.sock -H 'Content-Type: application/json' "$@"; }

mkdir -p /run/network /var/log /var/mos /tmp/sysnet/eth0/device
# a container has no screen console: record what MOS asks for instead of loading a keyboard layout
printf '#!/bin/sh\necho "$*" >>/tmp/loadkeys.log\n' >"$(command -v loadkeys)"
cp /sys/class/net/eth0/address /tmp/sysnet/eth0/address
echo 1 >/tmp/sysnet/eth0/type
echo 1 >/tmp/sysnet/eth0/carrier
export ANSWERFILE_SYSNET=/tmp/sysnet

cp -a /opt/boot-config-files/. /tmp/defaults
cp -an /tmp/defaults/. /boot/config/
rm -f /boot/config/answers.json
mac=$(cat /tmp/sysnet/eth0/address)
jq --arg mac "$mac" '.interfaces = [{name:"eth0",type:"ethernet",mac:$mac,label:null,mode:null,interfaces:[],
  ipv4:[{dhcp:false,address:"10.213.77.10/24",gateway:"10.213.77.1",dns:["1.1.1.1"]}],ipv6:[],vlans:[],
  mtu:null,hw_addr:null,status:"enabled"}]' /boot/config/network.json >/tmp/n && cp /tmp/n /boot/config/network.json
cp -a /boot /tmp/pristine
cp -a /etc/passwd /etc/shadow /tmp/
cp /etc/resolv.conf /tmp/resolv.conf

fresh() {
	/etc/init.d/api stop >/dev/null
	sleep 1
	rm -rf /boot/config /boot/optional /root/.ssh
	cp -a /tmp/pristine/config /tmp/pristine/optional /boot/
	cp /tmp/passwd /tmp/shadow /etc/
	ip addr flush dev eth0
	rm -f /run/network/ifstate* /tmp/loadkeys.log /var/log/answerfile.log
	/etc/init.d/networking start >/tmp/networking.log 2>&1
	cp /tmp/resolv.conf /etc/resolv.conf
	ip -4 addr show dev eth0 | grep -q 10.213.77.10/24 || { ko "test setup: the port has no address"; cat /tmp/networking.log; exit 1; }
	start_api
}
start_api() {
	/etc/init.d/api start >/dev/null
	for i in $(seq 60); do [ -S /run/mos-api.sock ] && [ -f /boot/config/api/token ] && return; sleep 1; done
	ko "API did not start"; cat /var/log/api; exit 1
}
# exactly what MOS's end_script does
post_start() { cp /boot/optional/scripts/post-start.sh /tmp/post-start.sh; chmod +x /tmp/post-start.sh; /tmp/post-start.sh; }
wait_done() {
	for i in $(seq 450); do
		[ ! -f /boot/config/answers.json ] && return 0
		sleep 2
	done
	ko "not finished after 15 minutes"; cat /var/log/answerfile.log; return 1
}
result() { echo "--- answers-result.txt"; tr -d '\r' </boot/config/answers-result.txt; echo "---"; }
tree() { find /boot/config /boot/optional -type f ! -path '*/hub/*' -exec sha256sum {} + | sort -k2; }
token() { api http://x/api/v1/auth/firstsetup | jq -r .firstsetup; }
login() { api -o /dev/null -w '%{http_code}' -d "$(jq -nc --arg u "$1" --arg p "$2" '{username:$u,password:$p}')" http://x/api/v1/auth/login; }
PASS=$(cat /work/pass)

echo "== control: no answer file"
fresh
post_start; sleep 3
[ -n "$(token)" ] && [ "$(token)" != null ] && ok "setup page open" || ko "setup page: token '$(token)'"
[ ! -e /boot/config/answers-result.txt ] && [ ! -e /var/log/answerfile.log ] && ok "nothing ran" || ko "something ran"

echo "== full file"
fresh
cp /work/full.json /boot/config/answers.json
post_start
wait_done
result
cat /var/log/answerfile.log
hasnt "no step failed" "FAILED" /boot/config/answers-result.txt
is "host name" "$(jq -r .hostname /boot/config/system.json)" answerbox
is "time zone" "$(jq -r .timezone /boot/config/system.json)" Europe/Berlin
is "keyboard" "$(jq -r .keymap /boot/config/system.json)" fi
has "MOS loads the keyboard layout" fi /tmp/loadkeys.log
is "fixed address in MOS's settings" "$(jq -r '.interfaces[0].ipv4[0].address' /boot/config/network.json)" 10.213.77.50/24
ip -4 addr show dev eth0 >/tmp/addr; has "fixed address on the port" 10.213.77.50/24 /tmp/addr
is "samba off" "$(jq -r .services.samba.enabled /boot/config/network.json)" false
[ -f /boot/config/notifications/providers/ntfy.json ] && f=/boot/config/notifications/providers/ntfy.json || f=$(grep -rl answerfile-secret-topic /boot/config --include='*.json' | grep -v answers | head -1)
has "notification provider" answerfile-secret-topic "$f"
grep -rq luuvasara/mos-templates /boot/config && ok "hub repository added" || ko "hub repository"
ls /boot/optional/plugins/*/*/*.deb 2>&1 | grep -q userscripts && ok "plugin package kept on the stick" || ko "plugin package"
dpkg -l | grep -q 'ii .*userscripts' && ok "plugin installed" || ko "plugin not installed"
is "root hash" "$(awk -F: '$1=="root"{print $2}' /etc/shadow)" "$(cat /work/roothash)"
is "root hash kept for the next start" "$(awk -F: '$1=="root"{print $2}' /boot/config/system/shadow)" "$(cat /work/roothash)"
is "admin hash in MOS" "$(jq -r '.[]|select(.username=="anna").password' /boot/config/api/users.json)" "$(cat /work/adminhash)"
is "login with the password (\$2b)" "$(login anna "$PASS")" 200
is "login with a wrong one" "$(login anna wrong-password)" 401
is "setup page closed" "$(token)" null
/etc/init.d/ssh start >/tmp/ssh.log 2>&1
sleep 2
if ssh -i /work/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/tmp/known -o BatchMode=yes root@127.0.0.1 true; then ok "SSH login with the key"; else ko "SSH login"; cat /tmp/ssh.log; fi
is "the file is kept without secrets" "$(jq -r .hostname /boot/config/answers.applied.json)" answerbox
for s in "$(cat /work/adminhash)" "$(cat /work/roothash)" answerfile-secret-topic; do
	hasnt "no secret left in our files" "$s" /boot/config/answers.applied.json /boot/config/answers-result.txt /var/log/answerfile.log
done
[ ! -e /boot/config/answers.json ] && [ ! -e /boot/config/answers.state.json ] && [ ! -e /boot/config/network.json.before-answers ] && ok "answer file and helpers gone" || ko "files left"

echo "== second start changes nothing"
/etc/init.d/api stop >/dev/null; sleep 1; start_api
tree >/tmp/before
post_start; sleep 5
tree >/tmp/after
diff /tmp/before /tmp/after && ok "no file changed" || ko "files changed"

echo "== a file on a system that is set up"
echo '{"hostname": "intruder"}' >/boot/config/answers.json
post_start; sleep 8
result
has "refused" "already set up" /boot/config/answers-result.txt
is "name unchanged" "$(jq -r .hostname /boot/config/system.json)" answerbox
echo '{"hostname": "asked", "apply_to_configured_system": true}' >/boot/config/answers.json
post_start; wait_done
result
is "applied when asked" "$(jq -r .hostname /boot/config/system.json)" asked
is "login still works" "$(login anna "$PASS")" 200

echo "== wrong field and clear-text password"
fresh
printf '{"hostname":"partly","hostnmae":1,"admin":{"username":"bob","password":"clear-Secret9"}}' >/boot/config/answers.json
post_start; wait_done
result
has "wrong field named" "unknown field hostnmae" /boot/config/answers-result.txt
has "clear text refused with the command" "mkpasswd -m bcrypt" /boot/config/answers-result.txt
is "the rest applied" "$(jq -r .hostname /boot/config/system.json)" partly
[ -n "$(token)" ] && [ "$(token)" != null ] && ok "setup page still open" || ko "setup page closed"
hasnt "clear-text password nowhere" clear-Secret9 /boot /var/log

echo "== a router that is not there: the old network setting comes back"
fresh
printf '{"network":{"address":"10.213.77.60/24","gateway":"10.213.77.200"}}' >/boot/config/answers.json
cp /boot/config/network.json /tmp/net.before
post_start; wait_done
result
has "says so" "previous network setting is back" /boot/config/answers-result.txt
is "address in the settings" "$(jq -r '.interfaces[0].ipv4[0].address' /boot/config/network.json)" 10.213.77.10/24
ip -4 addr show dev eth0 >/tmp/addr
has "old address on the port" 10.213.77.10/24 /tmp/addr
hasnt "new address gone" 10.213.77.60/24 /tmp/addr

interrupt() { # $1 = a condition; kill the running apply when it holds
	post_start
	for i in $(seq 3000); do
		if eval "$1"; then
			pid=$(pgrep -f 'answerfile.py apply')
			[ -n "$pid" ] && kill -9 $pid && return 0
		fi
		sleep 0.1
	done
	ko "never reached: $1"; return 1
}
echo "== power cut during the network change, and again while the admin is made"
fresh
jq -n --arg h "$(cat /work/adminhash2)" '{hostname:"twice",network:{address:"10.213.77.70/24",gateway:"10.213.77.1"},
  admin:{username:"anna",password_hash:$h}}' >/boot/config/answers.json
interrupt 'grep -q "\"network_changing\": true" /boot/config/answers.state.json 2>/dev/null' && ok "cut in the network step"
[ -f /boot/config/answers.json ] && ok "the file is still there" || ko "file gone"
interrupt 'grep -q anna /boot/config/api/users.json 2>/dev/null' && ok "cut after the admin was created"
is "admin hash not yet in" "$([ "$(jq -r '.[0].password' /boot/config/api/users.json)" = "$(cat /work/adminhash2)" ] && echo in || echo not)" not
/etc/init.d/api stop >/dev/null; sleep 1; start_api
post_start; wait_done
result
is "login after two cuts (\$2y)" "$(login anna "$PASS")" 200
is "one user" "$(jq length /boot/config/api/users.json)" 1
is "address" "$(jq -r '.interfaces[0].ipv4[0].address' /boot/config/network.json)" 10.213.77.70/24
is "name" "$(jq -r .hostname /boot/config/system.json)" twice

echo "== broken JSON"
fresh
printf '{\n"hostname": "x",,\n}' >/boot/config/answers.json
post_start; sleep 5
result
has "names the line" "line 2" /boot/config/answers-result.txt

echo "failures: $fails"
[ $fails = 0 ]
