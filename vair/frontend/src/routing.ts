// routeOf reads the routing mode the way the engines do: the pre-2.1 name and
// the older "Russian sites directly" switch are the country mode.
export function routeOf(raw: string | undefined, ruDirect?: boolean): string {
  switch (raw) {
    case 'proxy_all':
    case 'only_blocked':
    case 'only_blocked_cn':
    case 'only_selected':
    case 'bypass_countries':
      return raw
    case 'bypass_ru':
      return 'bypass_countries'
  }
  return ruDirect ? 'bypass_countries' : 'proxy_all'
}

// What the connection bar's routing chip says for each routing mode of a TUN
// session that does not send everything through the tunnel.
export const ROUTE_CHIP: Record<string, string> = {
  proxy_all: 'by the routing rules',
  bypass_countries: 'all but the chosen countries',
  only_blocked: 'only blocked sites',
  only_blocked_cn: 'only blocked sites',
  only_selected: 'only selected sites',
}
