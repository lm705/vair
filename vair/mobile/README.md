# Vair for phones

For Android so far: servers, subscriptions, the settings of the connection, and a
window of its own (`design/variants.html`, the seventh). Nothing here is released.

    libvair/            what the app calls, and nothing else: gomobile makes libvair.aar of it
    internal/
      client/           Vair on a phone: what the user asks for, done with the packages below
      lists/            the servers and the subscriptions, on the disk
      settings/         what the user has set about the connection
      rules/            the lists of the routing modes: the ones in the app, and newer ones
      server/           a VPN server: its link, and where it is
      form/             a server as the user edits it: its fields, and what is wrong with them
      keeper/           keeps one server connected: notices that it died, connects again
      check/            what a server is asked for: its delay, its speed, where it comes out, what opens there
      leaks/            looks for what gets out of the phone around the VPN
      transfer/         seals a file with a password, for another phone
      engine/           xray and sing-box in one process, for one server; the proxy for other devices, the connections
      fetch/            a page over a connection somebody else opens
      crash/            what the library said when it crashed, for the report, and which servers it was with
      phone/            the app and the phone's networks, as the packages above see them
      testworld/        an app, a VPN server and sites, for the tests
    android/app/src/main/java/io/github/lm705/vair/
      Library.kt        the library, one for the process, and what it asks of the app
      vpn/              the VPN service, the tunnel's descriptor, the networks, the notification, the tile
      ui/               the window: MainActivity asks things of Android, Model and Transfer hold what is shown
        home/           the main screen: the lists, the connection below or beside them, the path, the menus
        settings/       a file for each screen over the main one: the settings, the connections, a server
        scan/           QR codes: the camera, a picture, the reader
        parts/, theme/  buttons, rows, the sheet from below; colours and type
      data/             what the library says, for Kotlin and in the user's language
    build.sh            the library and the APK, of the working copies
    release.sh, sign.sh the source archive, the APK built from it, and its signature
    tools/licences      gathers the licences of all that is in the app, for its "About"
    TESTERS.md          for those who try it, in Russian

What a phone of either kind needs goes into `internal/`; what only Android has
goes into `android/`. `client` puts the packages together, and `libvair` only shows
it to the app. `engine` knows of `keeper`, `phone`, `check` and `leaks`, `server` of `phone`,
`form` of `server`, `leaks` of `fetch`, `lists` of `server` and `check`, and `settings`,
`keeper`, `phone` and `transfer` of nobody here. Links, subscriptions and
configurations are read and made by the desktop program's own `internal/link`,
`internal/subscription` and `internal/enginecfg`, and servers are left out by its
`internal/exclude`. The app is in Jetpack Compose, of
which it takes `foundation` and `activity-compose` alone: no Material, no icons.
QR codes are read by ZXing (`com.google.zxing:core`), on the phone.

It is a Go module of its own, because xray as a library needs a newer Go than
the desktop program is built with. The desktop builds and tests do not see it.

## How it works

sing-box has the tunnel, the routing and the DNS. When xray speaks the server's
protocol, sing-box hands it the connections inside the process
(`engine/xray_outbound.go`). Nothing listens on 127.0.0.1, where any app could
find it.

sing-box has its rules look at the first packet of a UDP port, and the rest of what the
port sends goes the same way. That is right for a port that began with the server. When
the first address opens directly, a printer or a site let past, each other address of
the port is put to the rules by itself (`engine/port.go`), or it would see the phone's
own address. The addresses that go one way still see one port, which games and calls
need.

The engines' own sockets are kept out of the tunnel one by one
(`VpnService.protect`). A socket Android does not let out is not used. sing-box
does not ask for a socket tied to an address, so no configuration here ties one.

The tunnel goes up before anything else and stays until the user presses
Disconnect: while the engine connects, after it fails and between its attempts.
The server's name is asked of a DNS over HTTPS server given by address, and of the
network's own only when the user has chosen that.

A server that dies says nothing, and the socket stays open. So the traffic itself
is watched: bytes that leave and are not answered for 5 seconds make Vair ask the
server for a page, twice, before it connects again. That takes up to half a
minute. An answer to an app is proof enough and costs nothing, and while the
phone is idle nothing is sent and no timer runs. When the screen comes on, a
server not heard from for a minute is asked at once. The attempts to connect are
5 seconds to a minute apart.

An engine can panic over a server's configuration where nobody catches it, and in one
process that is the end of the app, and of the tunnel until Android starts it again. The
configurations known to do that are refused (`enginecfg/xraystops.go`). For the others the
app keeps a journal of the servers the engines are running with (`crash/blame.go`), as
hashes. After a crash those in it that had not answered yet are suspects, and are tested one
at a time. A server that was there at two crashes within an hour is left alone, by Auto and
by a test of its list, until the user tests it by itself or Vair is updated.

## Servers and subscriptions

A subscription's address is the key to it, and whoever watches the network sees
the site it is on. So:

- once the user has pressed Connect, a subscription is loaded through the server
  and in no other way. Without a connection it is not loaded, and a download that
  had begun around the tunnel is cut;
- with the VPN off it is loaded only when the user asks for it, over HTTPS, with
  the site's name looked up over HTTPS too. The site sees the phone's own address;
- an `http://` address is loaded only through the server;
- loading by itself happens through the server too, while there is a connection: when
  the time has passed that the user has set or the subscription names (a day when it
  names none). The clock for it does not wake a phone that sleeps: what was missed is
  loaded when the user takes the phone.

A list may have several sources (`lists/sources.go`), each with its own time and its own
failures: one that does not load keeps the servers it gave the last time and takes nothing
from the others. A server that two of them have is there once. The servers may be tested
after a loading by the clock, never after one the user has asked for.

A server that a source gave and the user does not want is hidden, not removed, or the next
loading would bring it back (`lists/exclude.go`). What is hidden is not in the list for
anything: not shown, not tested, not picked. When Auto's own server is hidden, or its source
is off or removed, Vair goes over to another one, once that one has answered; when none
does, the connection stays.

A test starts an engine for each server, eight at a time, and has it fetch a page. One
that has kept silent for two seconds makes room for the next, until forty of them wait
(`client/pace.go`). That takes a connection to every one of them around the tunnel, so the provider
sees their addresses. The server the phone is connected to is asked over that
connection: to a WireGuard server two connections with one key are one phone.

The user may have more asked of the servers that answer (`check`), all of it through
the server itself: the address the sites see (ipwho.is), whether seven services open
(some 0.3 MB for a server), and a download of up to 5 MB from speed.cloudflare.com, one
server at a time. What was found out stays with the server when its subscription is
loaded again, and so do the last twenty delays and the star of a favourite.

"Auto" is a list with no server chosen in it. Connecting then begins with a test of its
likeliest servers, up to 40, and takes the best of those that answer within a second of the
first one that does: by the delay, or by the speed measured the last time. "Switch now" leaves its
server for the best of the others, once one has answered; the servers left like that
come last the next time. The lists the user has ticked are one list to it. When the
server dies, it begins again. A server that is only slow is left when the user has said
how slow is too slow: the delay is then measured once a minute while there is traffic,
and after two slow answers another server is looked for, no more than once in ten
minutes, and taken if it is faster by a quarter.

A server is edited in a form (`form`): the library says which fields it has, by its
protocol and by what is in them already, and what is wrong with them, and the app only
draws that. The link is written by the desktop program's own code, and what the form has
no field for is kept. A server of a subscription is not changed there, since the next
update would undo it: the changed copy is added to the user's own list. The choice goes
with the server. A connection to it is made anew, unless only its name is another one.

The servers are shown as the subscription has them, or by delay, speed, name or country
(`client/order.go`), the starred ones first. It is for the eyes alone: Auto picks by its own
order. While a test runs each row stays where it is, so that none goes away from under the
finger, and the list is sorted at the end.

A subscription is called by the name the user gave it, or it gives itself, or that stands
after the # of its address; a file on GitHub by the name of the file. Of any other address
only the site is shown, for the rest of it may be the key.

The lists are in the app's private folder, which goes into no backup. The window
gets no links and no addresses: they come one at a time, when the user copies one.

## A file for another phone

Since no backup has the servers, the user can put them into a file with the settings
(`client/transfer.go`), wherever Android's own window lets them. The file is the key to the
servers, so it is never without a password: the key is made of it with Argon2id (64 MiB,
3 passes), and the file sealed with XChaCha20-Poly1305 (`transfer`). Vair makes up a password
of 79 bits, and takes one of the user's of 8 characters or more. It is kept nowhere. What was
written is read back before the window says that it is saved.

Nothing is taken from a file before the user has seen what is in it. The lists are added to
those there are, and take nothing away. The settings are the user's to tick, and are ticked
already only in a Vair without servers: the file may be somebody else's, and let past the VPN what
goes through it here, so the window shows that first. Sharing over Wi-Fi is off after it. What
was measured, the theme and the language are not in the file.

## The settings

They are the desktop program's, under the same names, and `enginecfg` turns them
into the engines' configurations. `engine/config.go` then changes what a phone
needs otherwise. They take effect on the next connection, and the window says so
when the connection there is has others.

- **What is refused is refused first.** With IPv6 blocked, or the local network
  closed, no country, site or list opens it directly.
- **DNS through the VPN.** "Automatic" gives an app a placeholder for an address and
  sends the server the name. With a DNS server chosen there are no placeholders:
  every name is asked of that server, or its filter would do nothing. A browser keeps a
  placeholder for a minute, through a change of the server too, so the table of them is
  not the engine's but the connection's (`engine/names.go`). It is in memory alone, and
  is dropped five minutes after the user disconnects.
- **Apps and IPv6 past the VPN** are Android's to let by
  (`addDisallowedApplication`, `allowFamily`). The tunnel does not hold them while
  there is no connection either, and the window does not say it does.
- **Only some apps through the VPN** is Android's too (`addAllowedApplication`,
  `vpn/HeldTun.kt`). Android takes an empty list for "all", and so does Vair, and says so. Two
  are always on it: Vair itself, or a list whose apps have been removed would turn into "all"
  and the search for leaks would look outside, and Android's own downloader, or a file that
  a chosen app leaves to it would be asked for from the phone's own address. Google Play
  services work for all apps in their own name, so they are a row the user may switch on.
- **TLS fingerprint and Mux.** The fingerprint is for the links that name none. Mux is
  xray's, so it does nothing for a server sing-box speaks to.
- **The lists of the routing modes** come in the app and are loaded anew once a day,
  through the VPN alone.

## Sharing the VPN

Android does not let an app send a hotspot's traffic into its VPN, so other devices use
a proxy: HTTP and SOCKS5 at one port, for as long as the VPN is connected, off until the
user switches it on (`engine/share.go`). It listens at the phone's own addresses in Wi-Fi,
on its hotspot and on a cable, and not in a mobile operator's network, nor on 127.0.0.1.
It asks for a password, made up by Vair; the user may do without. A device gets where the
phone's apps get, but not to the phone or its networks: each name is looked up first, or
one could lead there. Up to the phone the traffic has no encryption of Vair's, and the
window says so.

## The connections

The window can show which app is connected where, why it goes that way, and how much there
was (`engine/connections.go`). That is a list of the sites visited, so it is in memory
alone: a connection that ends is forgotten at once, and while the user is looking the last
300 are kept until the screen is closed. Android 10 and later says whose a connection is.
What is refused is not in the list, nor are the apps let past the VPN. Neither the log nor
the report has any of it.

## The search for leaks

When the user asks for it, and at no other time, Vair looks for what gets out around the
VPN (`leaks`). Its own sockets go into the tunnel like any app's, so it does what an app
does and compares what is seen of it with what is seen through the server alone:

- the address a page sees (1.1.1.1, over IPv4 and IPv6), and the one a STUN server sees
  over UDP, from a port that has written to the local network first;
- who answers for the names of the sites: the tunnel's DNS knows a name made up for this
  connection, and nobody else does;
- whether an app that ties its socket to the network under the VPN gets out. That takes a
  few empty packets around it, which the first routers return (their TTL is 1 to 3). They
  are not sent when Android itself blocks connections without the VPN: it does not block
  Vair, so they would say nothing of the other apps.

What the user has let past the VPN is told from a leak by asking the tunnel whether it has
let that connection by. A leak is said only when the server shows one address and the app
another, or when the address is the phone's own. A server with several addresses, or one
that does not answer, leaves it open, and the window says that not everything could be
checked. The result is dropped with the connection, and is not shown on another network;
the report has what was found and no address.

## The report of a problem

Vair sends nothing by itself. "Report a problem" shows a text and gives it to the app
the user picks: the phone and its version of Android, the kind of the server and the
settings (`client/report.go`), how Vair ended the last times, the last crash, and the
log. It is there to be read by others, so it counts the servers, the sites and the apps
and names none, and a DNS server of the user's own is "another". The log is made the
same way: the engines' lines go into it without names and addresses
(`phone/nameless.go`). It is kept in memory alone; only a crash is written to a file.

## What comes from outside

A link of a server, a text shared with Vair, or what a QR code says is only shown:
it is added when the user says so. The camera is asked for when a code is to be
scanned, and is open for as long as the scanner is on the screen; its pictures are
looked at and dropped. A picture with a code is chosen in Android's own window, so
Vair needs no access to the photos. The tile and the
notification disconnect a locked phone only after it is unlocked.

## What Android does not let an app do

Without "Always-on VPN" and "Block connections without VPN" in Android's
settings:

- a program that ties its socket to Wi-Fi goes around the VPN;
- if Vair fails or is killed, traffic goes out directly until Android has started it
  again, which takes some two seconds (`VairVpn.hold` says why it would not do so by
  itself). Android 8 gives up when an engine fails twice within a minute;
- after a restart of the phone, traffic goes out directly until the phone has been
  unlocked and Android has told Vair of it. The VPN is turned on again then, and after
  an update of Vair, unless the user had turned it off (`Comeback`).

HyperOS and MIUI start Vair again, after a failure and after a restart, only when
"Autostart" is on for it, and the app says when it is off.

With both on, the connections of apps are blocked in all three cases. Some of the
system's own services, Google Play services among them, still get out while the
VPN is down. The app says which of the two states the phone is in.

## Build and test

    ANDROID_HOME=… ./build.sh        # a debug APK, in android/app/build/outputs/apk
    ANDROID_HOME=… ./release.sh && ./sign.sh

`release.sh` takes what is committed, here and in the desktop program's `internal/`,
packs it into `release/Vair_<version>_source.tar.gz`, and builds the APK from that archive. `release/Vair_<version>_mapping.txt` stays here:
with it `retrace` of Android's command-line tools gives the lines of a crash. sing-box is under the GPL-3.0, so whoever is given
the APK is to be given that archive with it.

`sign.sh` makes the key on its first run, in `~/.vair/android.p12`, and asks for
its password; the signed APK goes to `release/`. Android takes an update only with the same key, so keep a copy of
that file and the password somewhere else. A debug APK is an app of its own beside
the release, and not for use: over USB debugging it gives out the servers' links. `src/debug/…/Remote.kt` presses its buttons for a check over adb.

    go test -tags with_gvisor,with_quic,with_wireguard,with_utls,with_low_memory,badlinkname,tfogo_checklinkname0 \
        -ldflags -checklinkname=0 ./...

GitHub Actions runs these for every commit on `dev`, and `go vet` with the same tags. It
runs them with `-race` too, but for `client` and `engine`: there the detector stops at two
variables that each instance of xray writes when it starts (`internet.InitSystemDialer`).
They serve a configuration that has xray itself look up a name, or connect through another
outbound; none does here.

The tests `…FromOutside` capture what leaves the "phone" with tcpdump: a server
chosen by hand on either engine, a list of two sources with "Auto", WireGuard, the
settings that let something past the VPN or refuse it, a port that writes to two
places, a device that uses the phone's proxy, and the search for leaks, in a tunnel
that holds and in one with holes. They change the network of the
machine, so they run only on Linux, as root, with `VAIR_TEST_TUN=1`: in a virtual
machine, never on a computer in use. Each has a network of its own, so they may run at
once if the machine has the processors for it; the longest takes two minutes.

A virtual machine may stand still, for seconds or for minutes: its timers and its
network stop, while what computes goes on. The story says so ("the machine stood still
for 27.5 s"), and so does VirtualBox in its VBox.log ("Giving up catch-up attempt").
The stand waits such a time out, but a single question may still end with a timeout
that is not Vair's: repeat a story that failed then, by itself.
Something sent to the machine over the network all the time keeps it awake:

    (while sleep 0.25; do echo; done) | ssh … "cat > /dev/null"

`build.sh` needs the packages `platforms;android-37.1`, `build-tools;36.0.0` and an
NDK, and the lists of the routing modes in `../bin`.

## Not there yet

The DPI bypass, chains, and the rest of the desktop program.
