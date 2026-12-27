# correctip-client

`correctip`, a VPN client for **CONNECT-IP**
([RFC 9484](https://www.rfc-editor.org/rfc/rfc9484)) servers: IP tunneling
over HTTP/3, HTTP/2 and HTTP/1.1, for Linux, macOS and Windows. Its server
is [correctip-server](https://github.com/imgk/correctip-server); any
RFC 9484 server works.

`correctip` connects to the server, creates a TUN device with the assigned
addresses, and keeps the tunnel up until it is stopped. It changes nothing
else on the machine: no route, no DNS. It prints the routes and
nameservers the server offers, and you set the ones you want. It runs on
Linux and macOS as root, and on Windows (amd64, arm64) as Administrator.

The apps for macOS, Windows, Linux, iPhone, Android and OpenWrt, and a
`correctip` that sets up routes and DNS by itself, are on
[correctip.net](https://correctip.net/downloads.html).

> **Status: experimental.** Expect changes between versions.

## Build it

With the Go version in `go.mod`:

```sh
CGO_ENABLED=0 go build -trimpath -o correctip ./cmd/correctip
sudo ./correctip work.conf
```

`GOOS=windows` builds `correctip.exe`; `GOARCH=arm64` builds for ARM64.

## Run it

```
correctip FILE...   run the tunnels of these configuration files until interrupted
correctip version   print the version
```

Each file is one tunnel: `sudo ./correctip work.conf lab.conf` runs two
tunnels, to two servers, side by side. A file name without its extension
names the tunnel (`work` above) and, on Linux and Windows, its TUN device;
macOS numbers its `utunN` devices itself. Tunnel names are 1 to 15 of
`a-z A-Z 0-9 _ = + . -`.

When it connects, and whenever the server changes something, it prints
what the server assigned and offers:

```
work: device work is up (MTU 1280)
work: connected to https://vpn.example.com (203.0.113.5:443) over HTTP/3
work: addresses: 10.89.0.10/32, fd00:89::10/128
work: routes: 0.0.0.0/0, ::/0
work: nameservers: 10.89.0.1
```

The addresses go on the device as host addresses (`/32`, `/128`), so the
system adds no route for them. To send traffic through the tunnel, add
routes to the device yourself. On Linux, to reach the network's other
devices:

```sh
sudo ip route add 10.89.0.0/24 dev work
sudo ip -6 route add fd00:89::/64 dev work
```

A full tunnel (everything through it) as two halves, which take precedence
over the default route without replacing it:

```sh
sudo ip route add 0.0.0.0/1 dev work
sudo ip route add 128.0.0.0/1 dev work
```

On macOS, `sudo route -n add -net 10.89.0.0/24 -interface utun5`; on
Windows, `route add 10.89.0.0 mask 255.255.255.0 0.0.0.0 if <index>` (the
index from `route print`). The routes go away with the device when
`correctip` stops. The nameservers are yours to use too, for example with
`resolvectl dns work 10.89.0.1` where systemd-resolved runs.

## Configuration

The files are in the style of WireGuard's:

```ini
[Interface]
MTU = 1280                  # optional; default 1280
Queues = 4                  # optional, Linux; default the number of CPUs, at most 4
BindInterface = eth0        # optional; default the default route's interface
Mark = 0x1c0                # optional, Linux: a firewall mark on the tunnel's own sockets

[Server]
URL = https://vpn.example.com
Client = alice
Password = s3cret           # optional; else $CORRECTIP_PASSWORD, else a prompt
Transport = auto            # optional: auto, h3, h2 or h1
CA = /etc/correctip/ca.pem  # optional, repeatable: extra CAs to trust (PEM file)
CAData = MIIB...            # optional, repeatable: an extra CA, base64 DER
```

| Key | Description |
|---|---|
| `URL`, `Client` | The server and the client (required). `URL` is `https://host[:port]`, with the network's name as its path for a named network: `https://vpn.example.com/corp`. `URL` may be given more than once, with the same path: other names of the server. They are tried in order, each of their addresses in turn. |
| `Password` | Taken as written (it may contain `#` and `=`). Without it the password comes from `$CORRECTIP_PASSWORD` or a prompt. A file with a password should be readable by its owner only: the client warns otherwise, like `wg-quick`. |
| `Transport` | Default `auto`: every connection races QUIC against TCP (started 300 ms later, or at once if QUIC fails) and uses the first to connect: HTTP/3, or over TCP HTTP/2, falling back to HTTP/1.1. `h3`, `h2` or `h1` uses one. |
| `BindInterface` | The interface for the connection to the server. Default: the interface of the default route other than the tunnel's own device, looked up for every connection, so a route you set into the tunnel does not carry the tunnel's own connection. |
| `Mark` | Linux: the firewall mark (`SO_MARK`, `0x1c0` or decimal) on the tunnel's own sockets, so that firewall rules and policy routing can leave them out of the tunnels. Other systems refuse it. |
| `Queues` | Linux: TUN device queues, each read by its own goroutine. On Linux the device also uses segmentation offload. |
| `CA`, `CAData` | Extra CA certificates to trust, on top of the system's. There is no option to skip certificate checks. |

Sections and keys ignore case, `#` starts a comment (except in
`Password`), and unknown keys are errors. The settings of the
[correctip.net](https://correctip.net/downloads.html) client's own features
(`DNS`, `Subnets`, `Lockdown`, `Shaping`, `PortMapping`, `ShareServices`,
`ShareLAN`, `PortalCheck`, `PortalCheckURL`) are ignored with a warning,
so one file works with both.

How it behaves:

- **Reconnects:** when the session ends, the device and its routes stay,
  and traffic is dropped until the client has reconnected (backing off
  from 1 s to 30 s). A server given by name is looked up for every
  connection.
- **Refusals:** a server answers wrong credentials, an unknown client or
  a wrong URL like a website, so these cannot be told apart. Such an
  answer stops the tunnel before its first session; after it, the client
  keeps trying through them for 10 minutes (a restarting server gives
  them too).
- **Moved networks:** a network that moved to another server redirects
  its clients; the client follows for the rest of the run and says to
  put the new URL in the file.
- **Packets too big:** a packet that does not fit the session is answered
  with an ICMP "packet too big", so path MTU discovery settles on a size
  that fits.
- **Stopping** (Ctrl-C, `SIGTERM`) removes the devices and their routes.
- **Windows** uses [Wintun](https://www.wintun.net). The signed
  `wintun.dll` is embedded in `correctip.exe` and loaded from memory, so
  the client is a single file and writes no DLL to disk; Wintun installs
  its driver the first time an adapter is created. Some antivirus or
  endpoint tools flag programs that load DLLs from memory. The embedded
  DLL is under the Wintun prebuilt-binaries licence (`LICENSE.txt` beside
  it), not this project's.
- **Exit status:** 0 stopped, 1 an error (a bad file, no device, a
  refusal), 2 no arguments.
