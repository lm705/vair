import type { ReactNode } from 'react'
import FloatingMenu from '../FloatingMenu'
import { countConfigs } from '../i18n'
import { IS_REMOTE } from '../remote'
import type { Menu, TT } from './types'
import { useCloseOnClick } from './useCloseOnClick'

export type MenuActions = {
  connectChain: () => void
  chainOrder: () => string
  copy: () => void
  editOrView: (idx: number, view: boolean) => void
  rename: (idx: number) => void
  setExit: (idx: number) => void // makes the row's server the permanent exit, or no longer
  showQR: (idx: number) => void
  selectAll: () => void
  move: (idx: number, target: number) => void // -2 the top, -1 the bottom
  test: (idx: number, what: 'ping' | 'speed' | 'exit') => void
  unlock: () => void
  history: (idx: number) => void
  del: (idx: number) => void
  delDuplicates: (idx: number) => void
  delFailed: () => void
  addConfig: () => void
  paste: () => void
  scanScreen: () => void
  scanFile: () => void
  sourcesSettings: () => void
  tabSettings: (id: string) => void
  delTab: (tab: any) => void
}

// The menu of a row, of the space around the rows, or of a tab. An item closes
// it, and so does a click anywhere else.
export default function ContextMenu({ menu, onClose, tab, selCount, canReorder, removable, exit, qrScreen, act, lang, tt }: {
  menu: Menu
  onClose: () => void
  tab: string
  selCount: number
  canReorder: boolean
  removable: number // rows whose ping or speed failed
  exit: '' | 'can' | 'is' // the row's server can be the permanent exit, or is it
  qrScreen: boolean // the screen can be read here
  act: MenuActions
  lang: string
  tt: TT
}) {
  useCloseOnClick(onClose, menu)
  const selLabel = selCount > 1 ? countConfigs(lang, selCount) : tt('config')
  const own = tab !== 'main' // the user's own tab: Sources is a read-only list
  const item = (run: () => void, label: ReactNode, danger = false, title?: string) => (
    <div
      className={'ctx-menu-item' + (danger ? ' danger' : '')}
      title={title}
      onClick={() => {
        run()
        onClose()
      }}
    >
      {label}
    </div>
  )
  const bringIn = (
    <>
      {own && item(act.addConfig, tt('Add config…'))}
      {item(act.paste, tt('Paste configs'))}
      {/* Screen capture needs a portal handshake on Wayland that
          this build does not do, so the item is hidden rather than
          left to fail with "no QR found" — which reads as "your QR
          is bad", not "this cannot work here". Scanning from a FILE
          is unaffected and stays. */}
      {!IS_REMOTE && qrScreen && item(act.scanScreen, tt('Scan QR from screen'))}
      {/* The screen scanned and the file chosen are the computer's,
          so from a phone both are gestures with no visible result. */}
      {!IS_REMOTE && item(act.scanFile, tt('Scan QR from file'))}
    </>
  )
  return (
    <FloatingMenu className="ctx-menu" x={menu.x} y={menu.y} onClose={onClose}>
      {menu.kind === 'row' && (
        <>
          {/* Ordered by what each item acts on, and inside that by how often
              it is wanted: this row, then the measurements of it, then the
              destructive ones, then the things that are about the TAB and
              merely happen to have been opened over a row. Before this,
              "rename" sat between the service check and delete, and adding a
              config was three items below deleting one. */}
          {selCount > 1 && (
            <>
              {item(act.connectChain, <>{tt('Connect as chain')} ({selCount})</>, false, act.chainOrder())}
              <div className="ctx-sep" />
            </>
          )}
          {item(act.copy, <>{tt('Copy')} {selLabel}</>)}
          {selCount <= 1 && item(() => act.editOrView(menu.idx, !own), own ? tt('Edit config…') : tt('View config…'))}
          {selCount <= 1 && own && item(() => act.rename(menu.idx), tt('Rename'))}
          {selCount <= 1 && item(() => act.showQR(menu.idx), tt('Show QR'))}
          {selCount <= 1 &&
            exit !== '' &&
            item(() => act.setExit(menu.idx), exit === 'is' ? tt('Remove the permanent exit') : tt('Make it the permanent exit'))}
          {item(act.selectAll, tt('Select all'))}
          {canReorder && item(() => act.move(menu.idx, -2), tt('Move to top'))}
          {canReorder && item(() => act.move(menu.idx, -1), tt('Move to bottom'))}

          <div className="ctx-sep" />
          {item(() => act.test(menu.idx, 'ping'), <>{tt('Test ping')} — {selLabel}</>)}
          {item(() => act.test(menu.idx, 'speed'), <>{tt('Test speed')} — {selLabel}</>)}
          {item(() => act.test(menu.idx, 'exit'), <>{tt('Check exit IP')} — {selLabel}</>)}
          {item(act.unlock, tt('Service check…'))}
          {selCount <= 1 && item(() => act.history(menu.idx), tt('Measurement history…'))}

          {own && (
            <>
              <div className="ctx-sep" />
              {item(() => act.del(menu.idx), <>{tt('Delete')} {selLabel}</>, true)}
              {selCount <= 1 && item(() => act.delDuplicates(menu.idx), tt('Delete duplicates of this one'), true)}
              {removable > 0 && item(act.delFailed, <>{tt('Delete failed ping/speed')} ({removable})</>, true)}

              <div className="ctx-sep" />
              {bringIn}
            </>
          )}
        </>
      )}
      {menu.kind === 'empty' && bringIn}
      {menu.kind === 'tab' &&
        (menu.tab.is_main ? (
          item(act.sourcesSettings, tt('Settings'))
        ) : (
          <>
            {item(() => act.tabSettings(menu.tab.id), tt('Settings'))}
            <div className="ctx-sep" />
            {item(() => act.delTab(menu.tab), tt('Delete tab'), true)}
          </>
        ))}
    </FloatingMenu>
  )
}
