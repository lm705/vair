// Why a connection ended, in the interface language.
//
// The program writes these as fixed English phrases (core: noteSessionEndReason
// and connectionLost) and they reach two places: the connection log in the AUTO
// window and the error line of the main window. Anything not listed — an
// engine's own error text — is shown as it came.
export function endReasonText(r: string, tt: (s: string) => string): string {
  if (!r) return ''
  // The service refuses to run engines from a folder other accounts can change
  // (helper unsafeInstallText); the detail in brackets names the folder and who.
  const unsafe = /the Vair service's folder can be changed by other accounts \((.*)\), so it does not run programs from it as SYSTEM; reinstall Vair \(the setup puts the service in Program Files\)/.exec(r)
  if (unsafe)
    return (
      r.slice(0, unsafe.index) +
      tt("Vair's service folder can be changed by other accounts") +
      ' (' + unsafe[1] + '). ' +
      tt('The service does not run programs from it with system rights. Reinstall Vair: the setup puts the service in Program Files.') +
      r.slice(unsafe.index + unsafe[0].length)
    )
  // "auto: too slow 661ms" carries the figure that tripped it.
  const slow = /^auto: too slow (\d+)ms$/.exec(r)
  if (slow) return tt('AUTO: too slow') + ', ' + slow[1] + ' ms'
  // "proxy port 10819 (HTTP) is in use by app.exe — choose another port in
  // Settings → Local proxy" carries the port and the program (core:
  // claimProxyPorts).
  const port = /^proxy port (\d+) \((HTTP|SOCKS)\) is in use by (.+?)( — choose another port in Settings → Local proxy|, and no other port is free)$/.exec(r)
  if (port) {
    const owner = port[3] === 'another program' ? tt('another program') : port[3]
    const tail = port[4].startsWith(',') ? tt('and no other port is free') : tt('choose another port in Settings → Local proxy')
    return tt('The proxy port is in use') + ': ' + port[1] + ' (' + port[2] + '), ' + owner + ' — ' + tail
  }
  // The kill-switch's half, after any reason (core heldNote).
  for (const held of [
    'traffic stays blocked for 20 s (kill-switch), then the normal connection returns',
    'traffic stays blocked (kill-switch); disconnect to release it',
  ]) {
    if (r.endsWith(' — ' + held)) return endReasonText(r.slice(0, -held.length - 3), tt) + ' — ' + tt(held)
  }
  // What is wrong with the exit chosen in the settings (core addExit).
  const exit = 'the permanent exit: '
  if (r.startsWith(exit)) return tt('the permanent exit') + ': ' + endReasonText(r.slice(exit.length), tt)
  // "resolve server: <the resolver's own words>"
  if (r.startsWith('resolve server: ')) return tt('could not resolve the server name') + ': ' + r.slice('resolve server: '.length)
  const known: Record<string, string> = {
    'the configuration is no longer in the tab': tt('the configuration is no longer in the tab'),
    'the configuration is no longer among the candidates': tt('the configuration is no longer among the candidates'),
    'TUN mode requires administrator/root. Run the program as admin.': tt(
      'TUN mode requires administrator rights. Start Vair as administrator.',
    ),
    'switched by hand': tt('switched by hand'),
    'reconnected by hand': tt('reconnected by hand'),
    'disconnected by hand': tt('disconnected by hand'),
    'Vair was closed': tt('Vair was closed'),
    'settings were restored from a file': tt('settings were restored from a file'),
    disconnected: tt('disconnected'),
    'auto: probe failed': tt('AUTO: the server stopped responding'),
    'auto: the connection stopped answering': tt('AUTO: the server stopped responding'),
    'auto: no longer among the candidates': tt('AUTO: no longer among the candidates'),
    'auto: the candidate tabs changed': tt('AUTO: no longer among the candidates'),
    'the engine stopped': tt('the engine stopped'),
    'the tunnel interface is gone': tt('the tunnel interface is gone'),
    'the tunnel engine stopped unexpectedly': tt('the tunnel engine stopped unexpectedly'),
    'the connection to the Vair service was lost, and the tunnel stopped with it': tt(
      'the connection to the Vair service was lost, and the tunnel stopped with it',
    ),
    'came up but carried no traffic': tt('came up but carried no traffic'),
    // Came up and carried nothing (core noTrafficMessageWith), the last three
    // with what the check found out.
    'the proxy started but no traffic goes through it': tt('the proxy started but no traffic goes through it'),
    'the tunnel started but no traffic goes through it': tt('the tunnel started but no traffic goes through it'),
    'the chain started but no traffic goes through it — test its configs one by one to find the one that does not answer': tt(
      'the chain started but no traffic goes through it — test its configs one by one to find the one that does not answer',
    ),
    'the tunnel started, but Windows sends traffic past it — another VPN or a network program holds the routes': tt(
      'the tunnel started, but Windows sends traffic past it — another VPN or a network program holds the routes',
    ),
    "the server answers, but programs' traffic does not get through the tunnel — an antivirus, a firewall, a DNS filter or another VPN on this computer may be in the way": tt(
      "the server answers, but programs' traffic does not get through the tunnel — an antivirus, a firewall, a DNS filter or another VPN on this computer may be in the way",
    ),
    "the server's certificate is not the one in the link (SHA-256) — it was replaced on the server, or someone on the way intercepts the connection": tt(
      "the server's certificate is not the one in the link (SHA-256) — it was replaced on the server, or someone on the way intercepts the connection",
    ),
    'the server stopped responding': tt('the server stopped responding'),
    'the server does not answer': tt('the server does not answer'),
    'the server stopped responding — connection closed': tt('the server stopped responding — connection closed'),
    'the chain stopped responding': tt('the chain stopped responding'),
    'only a WireGuard, Hysteria, Hysteria2 or TUIC server can be the permanent exit': tt(
      'only a WireGuard, Hysteria, Hysteria2 or TUIC server can be the permanent exit',
    ),
    'chain: the permanent exit can only be the last server': tt('chain: the permanent exit can only be the last server'),
    'chain: a server before the last one does not carry UDP, and the last one is reached by it': tt(
      'chain: a server before the last one does not carry UDP, and the last one is reached by it',
    ),
    'the last server of the chain does not answer, the ones before it do': tt(
      'the last server of the chain does not answer, the ones before it do',
    ),
    'the server answers, but the exit does not answer over it': tt('the server answers, but the exit does not answer over it'),
    'the chain stopped responding — connection closed (auto-connect does not rebuild a chain)': tt(
      'the chain stopped responding — connection closed (auto-connect does not rebuild a chain)',
    ),
    'not restored: the configuration is no longer in any tab': tt(
      'not restored: the configuration is no longer in any tab',
    ),
    'not restored: a configuration of the chain is no longer in any tab': tt(
      'not restored: a configuration of the chain is no longer in any tab',
    ),
    'xray no longer allows turning off the certificate check (allowInsecure) — pin the certificate instead: pinnedPeerCertSha256 in the configuration': tt(
      'xray no longer allows turning off the certificate check (allowInsecure) — pin the certificate instead: pinnedPeerCertSha256 in the configuration',
    ),
    'xray no longer connects to a public address without TLS, and sing-box does not run this transport': tt(
      'xray no longer connects to a public address without TLS, and sing-box does not run this transport',
    ),
    'xray no longer has the HTTP/2 and QUIC transports, and sing-box cannot run this configuration': tt(
      'xray no longer has the HTTP/2 and QUIC transports, and sing-box cannot run this configuration',
    ),
    'legacy XTLS (security=xtls) is no longer supported by xray or sing-box': tt(
      'legacy XTLS (security=xtls) is no longer supported by xray or sing-box',
    ),
    'neither xray nor sing-box supports this Shadowsocks cipher': tt(
      'neither xray nor sing-box supports this Shadowsocks cipher',
    ),
    'sing-box runs Hysteria v1 over UDP only, not faketcp or wechat-video': tt(
      'sing-box runs Hysteria v1 over UDP only, not faketcp or wechat-video',
    ),
    'the HTTP disguise is too long for xray': tt('the HTTP disguise is too long for xray'),
    'sendThrough is not an IP address': tt('sendThrough is not an IP address'),
    'downloadSettings has no server address': tt('downloadSettings has no server address'),
    'downloadSettings has another network than xhttp': tt('downloadSettings has another network than xhttp'),
    'the configuration connects through another outbound': tt('the configuration connects through another outbound'),
    'finalmask has a negative number': tt('finalmask has a negative number'),
    'the xdrive transport goes to a folder or a storage service, not to the server': tt(
      'the xdrive transport goes to a folder or a storage service, not to the server',
    ),
    'masterKeyLog is not allowed: it writes the keys of the connection to a file': tt(
      'masterKeyLog is not allowed: it writes the keys of the connection to a file',
    ),
  }
  const foreign = /^(.+) is not allowed to name a file on another computer$/.exec(r)
  if (foreign) return foreign[1] + ': ' + tt('a file on another computer is not allowed')
  return known[r] || r
}

// Why a chain was not connected (core ConnectChain, splitChain), in the
// interface language. The engine's name for a protocol stays as it came.
export function chainErrText(r: string, tt: (s: string) => string): string {
  if (!r) return ''
  const cant = /^(.+) can't be chained — no engine here can dial it$/.exec(r)
  if (cant) return cant[1] + ': ' + tt('cannot be in a chain — no engine here can connect to it')
  const known: Record<string, string> = {
    'a chain needs at least 2 configs': tt('A chain needs at least 2 configs'),
    'chain: unparseable config in selection': tt('A config in the selection could not be read'),
    'unparseable config in selection': tt('A config in the selection could not be read'),
    'bad idx': tt('A config of the selection is no longer in the tab'),
    'chain: a selected config is no longer in the tab': tt('A config of the selection is no longer in the tab'),
    'this chain changes engine more than once — reorder it so all the WireGuard/Hysteria2/TUIC hops sit together': tt(
      'This chain changes engine more than once — reorder it so all the WireGuard/Hysteria2/TUIC configs sit together',
    ),
  }
  return known[r] || endReasonText(r, tt) // what is wrong with a config by itself
}

export function srcErrText(r: string, tt: (s: string) => string): string {
  if (!r) return ''
  if (r.startsWith('GitHub: ')) return 'GitHub: ' + srcErrText(r.slice('GitHub: '.length), tt)
  const named = /^(.+?): (file not found|no permission to read the file|no configs found)$/.exec(r)
  if (named) return named[1] + ': ' + tt(named[2])
  const unread = /^(?:(.+?): )?could not read the file: (.*)$/.exec(r)
  if (unread) return (unread[1] ? unread[1] + ': ' : '') + tt('could not read the file') + ' (' + unread[2] + ')'
  const gh = /^GitHub API: (\d+)/.exec(r)
  if (gh) {
    if (gh[1] === '401' || gh[1] === '403') return tt('the token was not accepted') + ' (HTTP ' + gh[1] + ')'
    if (gh[1] === '404') return tt('no such repository or file, or the token cannot read it') + ' (HTTP 404)'
    return tt('the server answered with an error') + ' (HTTP ' + gh[1] + ')'
  }
  const http = /^HTTP (\d+)$/.exec(r)
  if (http) return tt('the server answered with an error') + ' (HTTP ' + http[1] + ')'
  const known: Record<string, string> = {
    'not a link — a source address starts with https://': tt('not a link — a source address starts with https://'),
    'no configs found': tt('no configs found'),
    'file not found': tt('file not found'),
    'no permission to read the file': tt('no permission to read the file'),
    'incomplete GitHub config': tt('the GitHub fields are not all filled in'),
    'the server redirects to an address without encryption (http)': tt(
      'the server redirects to an address without encryption (http)',
    ),
  }
  if (known[r]) return known[r]
  if (/no such host/i.test(r)) return tt('the server name was not found') + ' (' + r + ')'
  if (/timeout|deadline exceeded/i.test(r)) return tt('the server did not answer in time')
  if (/connection refused/i.test(r)) return tt('the server refused the connection')
  if (/x509|certificate/i.test(r)) return tt("the server's certificate did not pass the check") + ' (' + r + ')'
  return r
}

// Why an update check or an update failed (core CheckForUpdate, RunUpdate,
// updateApplyBlocked), in the interface language. The text after a known
// prefix — an HTTP status, the system's own words — stays as it came.
export function updErrText(r: string, tt: (s: string) => string): string {
  if (!r) return ''
  // 404 is a missing list, not a network fault: say it in words.
  if (r === 'HTTP 404') return tt('the server has no version information (HTTP 404)')
  const known: Record<string, string> = {
    'could not reach the update server': tt('could not reach the update server'),
    'update information is not available yet — try again in a few minutes': tt(
      'update information is not available yet — try again in a few minutes',
    ),
    'update manifest is missing the download URL or checksum': tt(
      'the version information names no download or no checksum for this copy',
    ),
    'checksum mismatch — download rejected': tt('the download does not match its checksum and was rejected'),
    'installed by the setup program — download the new setup program and run it': tt(
      'installed by the setup program — download the new setup program and run it',
    ),
    'installed from a package — update it with your package manager (apt/dnf/pacman)': tt(
      'installed from a package — update it with your package manager (apt/dnf/pacman)',
    ),
    'running as an AppImage — download the new AppImage and replace this one': tt(
      'running as an AppImage — download the new AppImage and replace this one',
    ),
    'in-app updates are not available on this build — download the new release manually': tt(
      'in-app updates are not available on this build — download the new release manually',
    ),
  }
  if (known[r]) return known[r]
  for (const [head, label] of [
    ['download failed: ', 'the download failed'],
    ['download: ', 'the download failed'],
    ['write: ', 'could not save the download'],
    ['could not apply update: ', 'could not put the new version in place'],
  ]) {
    if (r.startsWith(head)) return tt(label) + ' (' + r.slice(head.length) + ')'
  }
  const http = /^download HTTP (\d+)$/.exec(r)
  if (http) return tt('the download failed') + ' (HTTP ' + http[1] + ')'
  return r
}

// What dropping files onto the window came to (core ImportFiles).
export function dropText(p: any, tt: (s: string) => string): string {
  if (p?.refused) return tt("Files can't be added to the SOURCES tab")
  const parts: string[] = []
  if (p?.files > 0) parts.push(tt('files') + ': ' + p.files)
  if (p?.seen > 0) parts.push(tt('sources') + ': ' + p.sources + ' / ' + p.seen)
  const got = parts.length > 0
  if (p?.skipped > 0) parts.push(tt('not read') + ': ' + p.skipped)
  return (got ? tt('Imported') : tt('Nothing to import')) + (parts.length ? ' — ' + parts.join(', ') : '')
}

// Why the service TUN mode needs could not be installed or repaired (core
// EnsurePrivilege), in the interface language. What a system tool said stays as
// it came.
export function privilegeErrText(r: string, tt: (s: string) => string): string {
  if (/^the Vair helper service is missing from .* — reinstall Vair$/.test(r))
    return tt('The Vair service is missing. Reinstall Vair.')
  if (/^the Vair helper service is not repaired from a folder other accounts can change/.test(r))
    return tt("Vair's service folder can be changed by other accounts") + '. ' + tt('Reinstall Vair.')
  if (r === 'TUN mode needs the Vair helper service, which the setup program installs. Reinstall Vair.')
    return tt('TUN mode needs the Vair service, which the setup program installs. Reinstall Vair.')
  const rep = /^the Vair helper service could not be repaired: (.*)$/s.exec(r)
  if (rep) return tt('The Vair service could not be repaired') + ' (' + rep[1] + ')'
  const el = /^could not start the elevation helper: (.*)$/s.exec(r)
  if (el) return tt('Vair could not be restarted as administrator') + ' (' + el[1] + ')'
  if (r.startsWith('TUN mode needs the Vair helper, which comes with the .deb/.rpm package'))
    return tt('TUN mode needs the Vair service. It comes with the .deb and .rpm packages; this copy was not installed from one.')
  const hand = /^no pkexec on this system — install the helper by hand: (.*)$/.exec(r)
  if (hand) return tt('This system has no pkexec. Install the Vair service by hand') + ': ' + hand[1]
  if (r === 'the installation was cancelled') return tt('The installation was cancelled')
  const never = /^the installer finished but .* never appeared — check: (.*)$/.exec(r)
  if (never) return tt('The installer finished, but the Vair service did not start. Check') + ': ' + never[1]
  return tt(r)
}

// Why the configuration form will not build or save a configuration (core
// formToURL, BuildConfigURL, AddManualConfig, UpdateConfig), in the interface
// language. What the parser said after "didn't validate" is its own detail and
// stays as it came; an address quoted back stays as typed.
export function formErrText(r: string, tt: (s: string) => string): string {
  if (!r) return ''
  const dv = /^the config didn't validate: (.*)$/.exec(r)
  if (dv) return tt("The configuration did not pass the check") + ': ' + dv[1]
  const proto = /^unknown protocol "(.*)"$/.exec(r)
  if (proto) return tt('Unknown protocol') + ': ' + proto[1]
  const empty = /^the address has an empty part: "(.*)"$/.exec(r)
  if (empty) return tt('The address has an empty part') + ': ' + empty[1]
  const ip = /^"(.*)" looks like an incomplete IP address$/.exec(r)
  if (ip) return ip[1] + ': ' + tt('looks like an incomplete IP address')
  return tt(r)
}

// Why the kill-switch's block does not hold or could not be put up
// (internal/killswitch), in the interface language. The two about Windows Firewall
// are of a block an earlier version put up through it. What else Windows answers is
// shown as it is, without what was being done.
export function blockGapText(r: string, tt: (s: string) => string): string {
  if (/0x00000005\b/.test(r) || r === 'the persistent kill-switch needs the same privileges as TUN mode')
    return tt('it takes the Vair service or administrator rights')
  if (r.includes("Windows has not made the tunnel's adapter")) return tt("Windows has not made the tunnel's adapter")
  if (r === 'this tunnel was started without the Vair service') return tt('this tunnel was started without the Vair service')
  if (r === "the block's filters are not in place in the Windows Filtering Platform")
    return tt("the block's filters are not in place in the Windows Filtering Platform")
  const off = /^the Windows firewall is switched off for this network \(the (\w+) profile\), so the block does not apply to it$/.exec(r)
  if (off) return tt('Windows Firewall is switched off for this network, so the block does not apply to it') + ' (' + off[1] + ')'
  const other = /^the (\w+) profile did not take the block/.exec(r)
  if (other) return tt('Windows Firewall did not take the block for this network') + ' (' + other[1] + ')'
  return tt(r.replace(/^the block could not be put (up —|in place:) /, ''))
}
