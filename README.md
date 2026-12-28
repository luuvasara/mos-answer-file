# mos-answer-file

Settings for [MOS](https://github.com/mos-nas/mos-releases) written to the boot stick before its first start, so MOS
comes up configured without the setup page. Written for MOS 0.6.4; MOS itself is not changed.

## Get it

This is not a MOS plugin: nothing is installed from the hub. It is one file, `answerfile.py`, that you download from
the release and run on the computer that prepares the stick. `put` copies it onto the stick by itself.

## Use

On a Linux computer with Python 3, after writing the MOS image to a stick (or before, on the image file):

    python3 answerfile.py example > answers.json       # start from this and edit it
    mkpasswd -m bcrypt                                 # hash for admin.password_hash
    openssl passwd -6                                  # hash for root.password_hash
    python3 answerfile.py check answers.json
    python3 answerfile.py put answers.json /media/you/MOS

`put` takes one of

* the folder where the stick is mounted,
* the unpacked image file (`xz -dk mos_amd64.img.xz`), changed with mtools, nothing mounted,
* the stick's partition or disk, only with `--device`, so that no device is written by accident. Writing to a device
  has not been tried.

It writes three files: `config/answers.json`, `optional/answers/answerfile.py` and one line in
`optional/scripts/post-start.sh`. In a script of your own the line goes first, so that an `exit` in your script
cannot skip it, and your lines stay as they are. It has to be a shell script with Unix line ends, else `put` says so
and writes nothing. Start MOS. The settings are applied after MOS has
started; then read `config/answers-result.txt` on the stick (or over SSH in `/boot/config/`).

## What happens to the file

* It is applied once. Then it is deleted; `config/answers.applied.json` keeps the accepted settings, without hashes
  and tokens.
* Only the answer file's copy of the hashes goes. They stay on the stick where MOS itself keeps them:
  `config/system/shadow` (root) and `config/api/users.json` (web login). Notification tokens stay in MOS's settings.
* Deleting is not wiping: on a flash stick old content may be recoverable. Treat a stick that held hashes as such.
* On a MOS that is already set up nothing is changed, unless the file says `"apply_to_configured_system": true`.
* A power cut: the next start goes on where it stopped. An edited file counts as a new one and starts over.
* A wrong or unknown field is named in the result and the rest is applied. `put` and `check` refuse such a file
  before it reaches the stick.
* A clear-text password is refused.
* A fixed address is tested: when the router does not answer, the previous network setting comes back. MOS's own
  60 second rollback is behind that.
* No admin in the file: the setup page shows as usual.

## Limits

* The setup page may be open to the network while the file is being applied, as on a new MOS before setup.
* SMB access for the admin needs the password typed once on the Users page.
* A step that fails is named in the result and is not tried again.

## Fields

All are optional. JSON; lines that start with `//` are comments.

| Field | Example | What and why |
|---|---|---|
| `hostname` | `"nas"` | Name of the server on the network. Without it MOS is called MOS. |
| `timezone` | `"Europe/Berlin"` | Schedules and log times follow it. Without it: Europe/London. |
| `keymap` | `"de"` | Keyboard layout of the screen console, so the root password can be typed there. |
| `network.interface` | `"auto", "eth1" or "aa:bb:cc:dd:ee:ff"` | Which network port the address is for. auto (default) takes the wired port that has a link, because the names are not known before the first start. |
| `network.dhcp` | `true` | true: the router hands out the address (MOS's default). |
| `network.address` | `"192.168.1.10/24"` | Fixed address with the prefix length, so the server is always found at the same place. Without dhcp. |
| `network.gateway` | `"192.168.1.1"` | Router for traffic out of the network. It is also the test of a fixed address: if it does not answer, the old setting comes back. |
| `network.dns` | `["192.168.1.1"]` | Name servers. A fixed address gets none from anywhere else. |
| `network.check` | `"gateway" or "none"` | gateway (default) takes the change back when the router does not answer. "none" is for a network without a router that answers. |
| `root.ssh_keys` | `["ssh-ed25519 AAAA... me@laptop"]` | Public keys that may log in as root over SSH. A public key is not a secret. |
| `root.password_hash` | `"$6$salt$..."` | Root password for the screen console and SSH, as a hash (openssl passwd -6). Stock MOS has no root password until setup, so without this the admin hash is used for root too. |
| `admin.username` | `"anna"` | The web login. Small letters, numbers, - and _. |
| `admin.password_hash` | `"$2b$10$..."` | bcrypt hash, the only kind MOS's login reads (mkpasswd -m bcrypt, or htpasswd -nBC 10 anna and take what follows the colon). Without admin the setup page shows as usual. |
| `admin.language` | `"en"` | Language of the web pages for this user. |
| `notifications` | `[{"name": "ntfy", "enabled": true, "url": "https://ntfy.sh/my-topic"}]` | Notification providers, so that the first warnings reach you. Fields as in MOS: name, enabled, user, token, url, method, headers, body, alert_mapping, color_prio, levels. |
| `hub.repositories` | `["https://github.com/luuvasara/mos-templates"]` | MOS Hub repositories to add to the ones MOS already has. |
| `plugins` | `["mos-userscripts"]` | Plugins to install from the hub, by repository name. The newest release is taken. Needs the internet at the first start. |
| `services.<name>` | `true or false` | Turns a service on or off: ssh, samba, samba_discovery, nfs, rsync_daemon, remote_mounting. Not listed: stays as MOS ships it. |
| `list_disks` | `true` | Writes the disks and file systems found into the result file, to plan pools and arrays. Nothing is mounted, formatted or changed. |
| `apply_to_configured_system` | `true` | Needed when MOS has already been set up, so that a forgotten file on an old stick changes nothing. |

## Tests

    HOST=user@buildhost MOS_IMG=/path/on/that/host/mos_amd64.img tests/run.sh

Docker on the host; `HOST=local` for this computer. The apply part runs inside the userland of the released image,
with MOS's own API.
