# Installing Jiyu's servers

For whoever has root on the server, a person or an agent. Every step says how to know that it worked: stop at the first that did not, and say so.

The files: `jiyu-stealth`, `jiyu-vmess-ws`, `jiyu-vmess-grpc`, `jiyu-mhr`, each a whole program for Linux x64 that needs no library, and `worker.js`, which is not for the
server. `jiyu-mhr` is a service by itself and has a part of its own below, "MHR's server": it needs none of the steps in between. Of the others one service runs in the end, `jiyu-stealth`, and serves all of these:

| Way, and its name in Jiyu | Port |
|---|---|
| Jiyu Stealth by UDP, for games: **jiyu udp** | 3478 UDP, TURN's own |
| Jiyu Stealth by TCP: **jiyu tcp**; VMess over WebSocket, VMess over gRPC, all in TLS | 443 TCP |
| Jiyu Stealth behind a Cloudflare Worker, only if the owner wants it | 3478 TCP |

Whoever else comes to 443, a browser or a filter's prober, finds an ordinary web server there: the owner's site, by the owner's certificate. No nginx is needed, nor any room for it. Whoever comes to 3478 by UDP finds a TURN server that wants a password: it relays nothing for anybody.

Ask the owner first: a name for every device that is to have Stealth, a name for every user of VMess, a domain that points here, and a folder with a small site of
their own (an `index.html` at least; not a copy of some company's).

**An older version runs here already?** Do steps 1, 2, 4, 5, 6 and 7, not 3: keys and users stay as they are, and tunnels are back within a minute. Clients of either version
go with either server by TCP. **By UDP both must be of the same version:** it has the look of a call by a TURN server now, and an older Jiyu, or an older server, gets no answer.
Before step 5 move UDP to TURN's port, as some networks let TURN through nowhere else, and open that port (step 6):

```sh
cp -p /etc/jiyu-stealth.json /root/jiyu-stealth.json.before
sed -i 's/"port": 3074/"port": 3478/' /etc/jiyu-stealth.json      # 5349 is TURN's other one, where 3478 does not get through
```

The `way=udp` links change with it (and a Worker's port in `worker.js`): give the owner the new ones, or have them put the new port in the config. The others stay.
To go back: the settings from before, the program from before, and `install`.

## 1. Look at the server; nothing is changed

```sh
uname -m; id -u                          # x86_64 and 0
ls -l /dev/net/tun                       # there. A container without it cannot run jiyu-stealth
command -v nft ip systemctl              # three paths; else: apt install nftables iproute2
ss -Hlntup '( sport = :443 or sport = :3478 )'   # nothing
timedatectl show -p NTPSynchronized      # yes. VMess refuses a client whose clock is 2 minutes from the server's
```

If the fourth prints a program, that port is taken. Do not stop it: it is somebody's. Go on, and do "443 is taken" below between steps 3 and 5.

## 2. Bring the files

```sh
mkdir -p /root/jiyu && cd /root/jiyu     # the three programs and SHA256SUMS go here, by scp or sftp
sha256sum -c SHA256SUMS && chmod 755 jiyu-*
```

## 3. Make the users

```sh
./jiyu-stealth add ali-phone             # one for every device: a link on two devices at once breaks both
./jiyu-stealth add ali-pc
./jiyu-vmess-ws add ali                  # one link of VMess may be on many devices
./jiyu-vmess-grpc add ali
```

Each prints its links. If one says that the server's own address is not the internet's, give the public one once for each program: `./jiyu-stealth add ali-phone 203.0.113.5`.
Leave out a VMess program that the owner does not want: what was never set up is not served.

The settings are `/etc/jiyu-stealth.json`, `/etc/jiyu-vmess-ws.json` and `/etc/jiyu-vmess-grpc.json`. **They and the links are keys**: give the links to the owner alone,
and put neither in a log, a ticket or a public chat.

## 4. The certificate and the site

Without them all works in Jiyu, but whoever probes 443 finds a certificate that nobody signed and a 404 on every page, which few real sites have; and Xray since 26 and what
is built on it refuse the VMess links. With a domain that points here, get its certificate (Let's Encrypt's `certbot certonly --standalone -d vpn.example.com` needs 80/tcp
open while it runs, now and at each renewal), and put the same values in `/etc/jiyu-stealth.json` and in the settings of each VMess program that is there. In an older
version's file `jiyu-stealth.json` they are new: add them beside `"port"`.

```json
"domain": "vpn.example.com",
"certificate": "/etc/letsencrypt/live/vpn.example.com/fullchain.pem",
"key": "/etc/letsencrypt/live/vpn.example.com/privkey.pem",
"site": "/var/www/site"
```

`certificate` is the whole chain, PEM. `site` is a folder: its files are what everybody may see, `index.html` for the folder itself, `404.html`, if there is one, for a page that is not. Files
that begin with a dot and links are left out, and 64 MB are the most. All of it is kept in memory.

The certificate and the site are read again each hour, so a renewal needs nothing. At once: `systemctl reload jiyu-stealth`, which ends no connection. The rest of the settings
are read at a restart alone.

With `domain` in `/etc/jiyu-stealth.json`, `./jiyu-stealth links` has it in the `way=tcp` links (`host=`), so that a client asks for the name that the certificate has. Links from before
go on working, under a name of some well-known site: better give the owner the new ones, or have them put the domain in the config's Host.

## 5. Install

```sh
./jiyu-stealth install                   # "It runs." It alone: the two others are served by it, and refuse
```

It is a systemd service, up now and after each boot. As it starts it turns on `net.ipv4.ip_forward`, makes a TUN `jiyu0` (10.74.30.0/24), an nftables table of its own,
`inet jiyu_stealth`, and two rules in iptables' FORWARD where that exists. It takes the last two away when it stops.

## 6. Open the ports

In the cloud's own firewall, if it has one, and in the server's:

```sh
ufw status                               # if it is active:
ufw allow 443/tcp && ufw allow 3478/udp
```

3478/tcp only for the Worker, whose name is then in the settings' `worker`: without it nothing listens there. Open nothing else, but 80/tcp where certbot needs it.

## 7. Know that it works

```sh
systemctl is-active jiyu-stealth                                    # active
ss -Hlntup | grep jiyu-stealth                                      # 3478 udp, 443 tcp; 3478 tcp only with a Worker
curl -s -o /dev/null -w '%{http_code} %{http_version}\n' https://vpn.example.com/            # 200 2: the site, by a certificate that curl accepts (HTTP/1.1 where VMess is there by WebSocket alone)
curl -s --http1.1 -w '%{http_code}\n' https://vpn.example.com/nothing                        # a page that says 404
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://vpn.example.com/                    # 405
nft list table inet jiyu_stealth | grep -c masquerade               # 1
journalctl -u jiyu-stealth -n 20 --no-pager                         # how many users each has, and no error
```

UDP, from another computer (3478 as TURN's: a STUN question gets an answer that begins with 0101):

```sh
python3 -c 'import os, socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(bytes.fromhex("000100002112a442") + os.urandom(12), ("203.0.113.5", 3478)); print(s.recv(99).hex()[:4])'
```

Nothing: a firewall (step 6). The proof is a client: the owner puts a `way=udp` link in Jiyu (1.2.0 or newer, of the same day as the server), connects, and the journal says
`ali-phone: a handshake by UDP`. Then give the owner the links, by `./jiyu-stealth links` and the same of the other two.

## MHR's server

`jiyu-mhr`, by which Jiyu's MHR (Google's Apps Script) carries every app, not web pages alone. TCP 8000, no TLS: what goes through is encrypted by itself. Beside `jiyu-stealth` or without it;
nothing of that one is touched.

```sh
ss -Hlnt '( sport = :8000 )'             # nothing. Else take another port: after "add", "port" in /etc/jiyu-mhr.json, then ./jiyu-mhr links
timedatectl show -p NTPSynchronized      # yes: it refuses a client whose clock is 2 minutes from its own
cd /root/jiyu && sha256sum -c SHA256SUMS --ignore-missing && chmod 755 jiyu-mhr
./jiyu-mhr add ali                       # prints the line for Settings > MHR > Your server. It is a key: to the owner alone
./jiyu-mhr install                       # "It runs."
ufw allow 8000/tcp                       # where ufw is active, and the same in the cloud's own firewall. To everybody: Google's servers call it
```

Know that it works, from another computer, with the line that it printed as `http://ID@203.0.113.5:8000/PATH`:

```sh
curl -s -o /dev/null -w '%{http_code}\n' http://203.0.113.5:8000/                                                   # 404, or 200 with a "site" in the settings
(head -c 16 /dev/urandom; head -c 20 /dev/zero) | curl -s -m 9 --data-binary @- http://203.0.113.5:8000/PATH | od -An -tx1   # 00 eight times: a session began
```

A page with 405 in the second: the path is not the one in `/etc/jiyu-mhr.json`. Nothing at all: a firewall. Another user, the links again, a new version, away with it: as in "Later", with this name.

## 443 is taken

Another port for all that is TLS, the same in every settings file there is, before step 5; the links have to be printed again, and step 6 opens that port.

```sh
sed -i 's/"tls_port": 443/"tls_port": 8443/' /etc/jiyu-stealth.json
sed -i 's/"port": 443/"port": 8443/' /etc/jiyu-vmess-ws.json /etc/jiyu-vmess-grpc.json
```

For UDP it is `"port": 3478` in `/etc/jiyu-stealth.json`.

## Later

| What | How |
|---|---|
| Another user | `jiyu-stealth add NAME` (`/usr/local/bin` has it now), then `systemctl restart jiyu-stealth`. All tunnels are back by themselves within a minute |
| A user less | their entry out of `users` in the settings file, then the restart |
| The links again | `jiyu-stealth links` |
| A new version | the new file here, then `./jiyu-stealth install`. Settings and links stay |
| Another page, or a certificate at once | the files, then `systemctl reload jiyu-stealth` |
| Who was refused, and why | `systemctl edit jiyu-stealth`, in it `[Service]` and `Environment=JIYU_SERVER_TELL=1`, then the restart. Take it out again after |
| Away with it | `systemctl disable --now jiyu-stealth`, then delete `/etc/systemd/system/jiyu-stealth.service`, `/usr/local/bin/jiyu-stealth` and `/etc/jiyu-*.json`, the last with the owner's word: no link works without them |

## When it does not

| What is seen | Why |
|---|---|
| `it is installed, but does not stay up` | the journal has the reason; `port 443: Address in use` is "443 is taken" |
| `the site ...` or `the certificate ...` | the folder has no `index.html`, or a file is not where the settings say (step 4). While it runs, `the old ones stay` after it: nothing broke |
| `two certificates` | the settings of the programs name different ones: the same in all (step 4) |
| `a TUN: ...` | no `/dev/net/tun`: the provider has to turn TUN on, or it is a kind of container that cannot |
| `nft: ...` | no nftables, or a kernel without it |
| No handshake in the journal | by UDP alone: a Jiyu older than the server, or newer. Else a firewall before the server (step 6), or a network that drops this: try the `way=tcp` link |
| A handshake, but no site opens | something emptied nftables (`nft flush ruleset`, or a firewall that reloads): `systemctl restart jiyu-stealth` |
| VMess alone fails | the clocks (step 1), or a client that refuses the server's own certificate (step 4) |
| UDP works in Jiyu and not in another VMess client | those send it by Mux, which is refused: Stealth, or Jiyu |
