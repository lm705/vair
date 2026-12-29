// The main window. This file holds what its parts share and hands it to them;
// the parts are in app/, one per file: the header, the toolbar, the table, the
// dock, the connection bar, and a hook for each piece of state behind them.
//
// The ids and classes are those of 1.10's web/index.html, which style.css was
// written for. The main window stays English on purpose; menus, dialogs and
// messages are translated.
import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AutoService,
  ConfigService,
  ConnService,
  DPIService,
  QRService,
  SettingsService,
  TabService,
  TestService,
} from '../bindings/vair/internal/services'
import ConfigTable, { type Lit } from './app/ConfigTable'
import ConnBar from './app/ConnBar'
import ContextMenu, { type MenuActions } from './app/ContextMenu'
import Dock from './app/Dock'
import Header from './app/Header'
import QRModal from './app/QRModal'
import { RowStore } from './app/rowstore'
import SubBar from './app/SubBar'
import Titlebar from './app/Titlebar'
import Toast from './app/Toast'
import Toolbar, { type Anchor } from './app/Toolbar'
import { TabListMenu, TypeMenu } from './app/ToolbarMenus'
import { STANDALONE_AUTO, type Menu } from './app/types'
import UpdateBanner from './app/UpdateBanner'
import RemoteLost from './app/RemoteLost'
import { useAuto } from './app/useAuto'
import { useBulkTests } from './app/useBulkTests'
import { useConnection } from './app/useConnection'
import { useDock } from './app/useDock'
import { useDpi } from './app/useDpi'
import { useEvent, useWailsEvent } from './app/useEvent'
import { useFileDrop } from './app/useFileDrop'
import { useGlobalKeys } from './app/useGlobalKeys'
import { useImport } from './app/useImport'
import { useInspector } from './app/useInspector'
import { useSelection } from './app/useSelection'
import { useSettings } from './app/useSettings'
import { useTabs } from './app/useTabs'
import { useToast } from './app/useToast'
import { useView } from './app/useView'
import AutoModal from './AutoModal'
import { callError } from './callerr'
import { copyText } from './clipboard'
import ConfigModal from './ConfigModal'
import HistoryModal from './HistoryModal'
import { HintHost } from './hints'
import { countConfigs } from './i18n'
import Inspector from './Inspector'
import LinkConfirm from './LinkConfirm'
import { chainErrText, dropText, endReasonText, privilegeErrText } from './reasons'
import { IS_REMOTE, REMOTE_RESYNC } from './remote'
import ReportModal from './ReportModal'
import SettingsModal from './SettingsModal'
import SourcesModal from './SourcesModal'
import TabModal from './TabModal'
import UnlockModal from './UnlockModal'

// The most a QR code holds (internal/link QRMaxBytes).
const QR_MAX_BYTES = 2953

const NONE: string[] = []

export default function App() {
  const { toast, showToast, closeToast, closeStaying } = useToast()
  const a = useAuto()
  const settings = useSettings((applied) => a.setAuto(!!applied?.auto_connect))
  const { stg, lang, tt } = settings
  const c = useConnection(tt, showToast, closeStaying, settings.hold)
  const { conn } = c
  const d = useDpi(tt, showToast)
  const [store] = useState(() => new RowStore())
  const t = useTabs(tt, showToast, () => store.countedTab, () => v.reload())
  const { tabs, activeTab, loading } = t
  const v = useView(activeTab, (tab) => (store.countedTab = tab))
  const activeNow = useCallback(() => t.active.current, [t.active])
  const statsNow = useEvent(() => v.stats)
  const sel = useSelection(store, v.view, activeNow)
  const tests = useBulkTests(activeNow, v.statsSoon, v.reload)
  const imports = useImport(tt, showToast, activeNow, t.show, () => {
    t.load()
    v.reload()
  })
  const dock = useDock()
  const insp = useInspector()
  useFileDrop(activeTab)

  const [version, setVersion] = useState('')
  const [appInfo, setAppInfo] = useState<any>({ singbox_available: true, is_admin: true })
  const caps = appInfo?.caps
  const loadAppInfo = () => {
    ConnService.AppInfo().then(setAppInfo)
  }

  // ── what is open over the window ────────────────────────────────────
  const [menu, setMenu] = useState<Menu | null>(null)
  const [tabList, setTabList] = useState<Anchor | null>(null)
  const [typeList, setTypeList] = useState<Anchor | null>(null)
  const [renaming, setRenaming] = useState<{ idx: number; raw: string } | null>(null)
  const [tabModalId, setTabModalId] = useState<string | null>(null)
  const [sourcesOpen, setSourcesOpen] = useState(false)
  // Add / edit / view a config manually (the ConfigModal form). null = closed.
  const [configModal, setConfigModal] = useState<
    { mode: 'add' | 'edit' | 'view'; tabId: string; idx?: number; raw?: string } | null
  >(null)
  const [unlockOpen, setUnlockOpen] = useState(false)
  // The configuration whose measurement history is open. The dialog is about the
  // configuration, not the row number, which a refresh of the tab's source gives
  // to another row. The AUTO panel opens the same dialog for its own candidates
  // and keeps that state itself, so the detached window has it too.
  const [history, setHistory] = useState<{ idx: number; raw: string } | null>(null)
  const [qrSrc, setQrSrc] = useState<string | null>(null)
  const [reportOpen, setReportOpen] = useState(false)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const openSettings = () => {
    settings.refresh()
    setSettingsOpen(true)
  }
  const closeMenu = useEvent(() => setMenu(null))
  const closeTabList = useEvent(() => setTabList(null))
  const closeTypeList = useEvent(() => setTypeList(null))

  // ── the state of the program, asked for ─────────────────────────────
  const loadState = useEvent(() => {
    c.load()
    loadAppInfo()
    a.load()
    d.load()
    SettingsService.Version().then(setVersion)
    settings.load().then(c.startMode)
    t.load()
  })
  useEffect(() => {
    loadState()
  }, [loadState])
  // The web page lost its events for a while (remote.ts): ask again for
  // everything they would have told.
  useWailsEvent(REMOTE_RESYNC, () => {
    loadState()
    t.setLoading(null)
    tests.reset()
    v.reload()
  })

  // ── the active tab and its rows, as the program reports them ────────
  useWailsEvent('tabs_update', t.refreshTabs)
  useWailsEvent('active_tab', (e: any) => {
    const id = e?.data?.payload
    if (id)
      t.follow(id, () => {
        sel.clear()
        tests.tabShown(id)
        v.reload()
      })
  })
  useWailsEvent('loaded', (e: any) => {
    const tab = e?.data?.tab
    if (tab) t.sourceLoaded(tab)
    t.refreshTabs()
    if (tab && tab !== activeNow()) {
      // A background refresh changed a tab that is not on screen: its held rows
      // are not its rows any more.
      store.forget(tab)
      return
    }
    t.setLoading(null)
    v.reload()
    // The menu and a rename in progress were opened on a row that may have moved.
    setMenu((m) => (m && m.kind === 'row' ? null : m))
    setRenaming(null)
    sel.followReload()
  })
  // A file was dropped onto the window.
  useWailsEvent('dropped', (e: any) => {
    t.load()
    v.reload()
    showToast(dropText(e?.data?.payload, tt))
  })
  // "+N −M" after a reload changed the tab. For this tab only: a background
  // refresh of ANOTHER one must not put a message over it.
  useWailsEvent('reload_delta', (e: any) => {
    if (e?.data?.tab && e.data.tab !== activeNow()) return
    if (imports.suppressDelta.current) {
      imports.suppressDelta.current = false
      return
    }
    const p = e?.data?.payload
    // Duplicates deleted by the tab's deduplication come with an Undo.
    if (p?.undo && (p?.removed > 0 || p?.hidden > 0)) {
      offerUndo(p.removed || 0, tt('Duplicates removed'), p.hidden || 0)
      return
    }
    const parts: string[] = []
    if (p?.added > 0) parts.push('+' + p.added)
    if (p?.removed > 0) parts.push('−' + p.removed)
    if (parts.length) showToast(parts.join('   '))
    if (Array.isArray(p?.idx) && p.idx.length) store.flash(e?.data?.tab || activeNow(), p.idx)
  })

  // SOURCES can be hidden by a setting, and it is the tab the program starts on.
  // Hidden and still active, it left the window showing a table nobody could
  // navigate away from — no tab looked selected and the list was empty: move to
  // the first tab that is visible.
  const sourcesOff = stg?.sources_enabled === false
  const visibleTabs = useMemo(() => tabs.filter((tb) => !(tb.id === 'main' && sourcesOff)), [tabs, sourcesOff])
  useEffect(() => {
    if (!activeTab || !visibleTabs.length || visibleTabs.some((tb) => tb.id === activeTab)) return
    if (activeTab === 'main') t.switchTab(visibleTabs[0].id)
    else t.catchUp()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visibleTabs, activeTab])

  // ── what is done to the rows ────────────────────────────────────────
  const [copied, setCopied] = useState<Set<number>>(new Set()) // the ✓ on a row's copy button
  const flashCopied = useEvent((idxs: number[]) => {
    if (!idxs.length) return
    setCopied(new Set(idxs))
    setTimeout(() => setCopied(new Set()), 1000)
  })

  // offerUndo follows every delete from the table: the rows, their places and
  // what was measured on them come back with one click. A delete used to be
  // final, and on a tab of its own there was nowhere to get the rows back from.
  // hidden: of what went, the copies the tab's exclude filter hides — counted
  // apart, since they leave nothing on screen.
  const offerUndo = (n: number, label = tt('Deleted'), hidden = 0) => {
    const more = hidden ? ', ' + tt('hidden by the exclude filter') + ': ' + hidden : ''
    showToast(label + ': ' + countConfigs(lang, n) + more, {
      label: tt('Undo'),
      run: () =>
        ConfigService.UndoDelete().then((r: any) =>
          showToast(r?.reason ? tt(r.reason) : tt('Restored') + ': ' + countConfigs(lang, r?.restored || 0)),
        ),
    })
  }
  const undoIfAny = (n: number) => {
    if (n > 0) offerUndo(n)
  }
  // The configurations go with the indices: an index is a position, and a
  // refresh of the tab's source numbers the rows again — Delete removed the row
  // that took the selected one's place (core resolveRows).
  const deleteSelected = (idx?: number) => {
    const idxs = sel.or(idx)
    if (idxs.length === 0) return
    const raws = idxs.map(sel.rawOf)
    sel.clear()
    ConfigService.DeleteEntries(idxs, raws).then(undoIfAny)
  }
  const copySelected = (): string | null => {
    const { idxs, raws } = sel.inViewOrder()
    if (!raws.length) return null
    flashCopied(idxs)
    showToast(tt('Copied') + (raws.length > 1 ? ' ' + raws.length : ''))
    return raws.join('\n')
  }
  const moveRows = useEvent((idxs: number[], target: number, after: boolean) =>
    // The new order is read now rather than on the "loaded" event alone: the
    // rows on screen carry the old indices, and a result arriving for a row in
    // between is patched onto whichever row held its index before.
    sel.move(idxs, target, after, v.reload),
  )
  // connectChain connects the selection as a chain, in the order it was PICKED:
  // the first config clicked is the entry hop, the last is the exit whose
  // address sites see. Screen order was wrong for this — the table re-sorts
  // itself as results arrive, so the same two clicks built a different chain
  // depending on what the pings did in between.
  const connectChain = () => {
    const ordered = sel.or()
    if (ordered.length < 2) return
    ConnService.ConnectChain(ordered, ordered.map(sel.rawOf), c.selectedMode).then((err) => {
      if (err) showToast(chainErrText(err, tt))
    })
  }
  // The hops in the order they were picked, entry first: the order decides the
  // chain, and the menu item says only how many there are. The order is in the
  // item's hover text — written into the label, it widened the whole menu.
  const chainHopName = (i: number) => {
    const name = store.find(i)?.name
    if (name) return name
    const raw = sel.rawOf(i)
    const h = raw.lastIndexOf('#')
    if (h >= 0) {
      try {
        return decodeURIComponent(raw.slice(h + 1)) || '#' + (i + 1)
      } catch {
        return raw.slice(h + 1)
      }
    }
    return '#' + (i + 1)
  }
  // A test that could not start says why.
  const runTest = useEvent((started: Promise<void>) => {
    started.catch((e: any) => showToast(tt(callError(e))))
  })
  const test = (idx: number, what: 'ping' | 'speed' | 'exit') => {
    const idxs = sel.or(idx)
    const raws = idxs.map(sel.rawOf)
    if (what === 'speed') runTest(TestService.SpeedSelected(idxs, raws))
    else if (what === 'exit') runTest(TestService.ExitSelected(idxs, raws))
    else runTest(TestService.PingSelected(idxs, raws))
  }

  // ── adding and editing configurations, QR codes ─────────────────────
  const addConfig = useEvent(() => {
    if (activeTab !== 'main') setConfigModal({ mode: 'add', tabId: activeTab })
  })
  // Sources rows open read-only: configurations from a list are not edited here.
  const editOrView = (idx: number, view: boolean) => {
    const row = store.find(idx)
    if (row) setConfigModal({ mode: view ? 'view' : 'edit', tabId: activeTab, idx, raw: row.raw })
  }
  const showQRText = async (text: string) => {
    const src = (await QRService.ForText(text)) || ''
    if (src) setQrSrc(src)
    // A code too long to draw says so; the menu item used to do nothing.
    else if (text)
      showToast(tt('Too long for a QR code') + ': ' + new TextEncoder().encode(text).length + ' / ' + QR_MAX_BYTES + ' ' + tt('bytes'))
  }
  const showQR = async (idx: number) => {
    const raw = sel.rawOf(idx)
    if (raw) return showQRText(raw)
    const src = (await QRService.ForConfig(idx)) || ''
    if (src) setQrSrc(src)
  }
  // The permanent exit: the last server of every connection (core connect_exit.go).
  const [exit, setExitShown] = useState({ key: '', name: '' })
  useEffect(() => {
    ConnService.PermanentExit().then(setExitShown)
  }, [stg?.permanent_exit])
  const exitOf = (idx: number) => {
    const row = store.find(idx)
    if (row && exit.key && row.key === exit.key) return 'is'
    return row && ['wireguard', 'hysteria', 'hysteria2', 'tuic'].includes(row.proto) ? 'can' : ''
  }
  const setExit = (raw: string) =>
    ConnService.SetPermanentExit(raw).then((why: string) => {
      if (why) showToast(endReasonText(why, tt))
      else showToast(tt(raw ? 'The permanent exit is set. It takes effect on the next connection.' : 'The permanent exit is removed. This takes effect on the next connection.'))
    })
  const openHistory = useEvent((idx: number, raw: string) => setHistory({ idx, raw }))
  const openTabSettings = useEvent(() => (activeTab === 'main' ? setSourcesOpen(true) : setTabModalId(activeTab)))
  // Deleted at once, with an Undo on the notification for a minute: a tab of
  // one's own configurations has nowhere to load them from again (core
  // tab_undo.go).
  const deleteTab = (tab: any) =>
    TabService.Delete(tab.id).then(() =>
      showToast(tt('Tab deleted') + ': ' + tab.name, {
        label: tt('Undo'),
        run: () =>
          TabService.UndoDelete().then((r: any) =>
            showToast(r?.reason ? tt(r.reason) : tt('Tab restored') + ': ' + (r?.name || tab.name)),
          ),
      }),
    )

  const menuActs: MenuActions = {
    connectChain,
    chainOrder: () => sel.or().map(chainHopName).join(' → '),
    copy: () => {
      const text = copySelected()
      if (text) copyText(text)
    },
    editOrView,
    rename: (idx) => setRenaming({ idx, raw: store.find(idx)?.raw || '' }),
    setExit: (idx) => setExit(exitOf(idx) === 'is' ? '' : sel.rawOf(idx)),
    showQR,
    selectAll: sel.all,
    move: (idx, target) => moveRows(sel.or(idx).sort((x, y) => x - y), target, false),
    test,
    unlock: () => setUnlockOpen(true),
    history: (idx) => setHistory({ idx, raw: sel.rawOf(idx) }),
    del: deleteSelected,
    delDuplicates: (idx) =>
      ConfigService.DeleteDuplicatesOf(idx, sel.rawOf(idx)).then((n: number) =>
        n > 0 ? offerUndo(n) : showToast(tt('No duplicates of this one')),
      ),
    delFailed: () => {
      sel.clear()
      ConfigService.DeleteFailed(activeTab).then(undoIfAny)
    },
    addConfig,
    paste: imports.pasteFromClipboard,
    scanScreen: imports.scanQRScreen,
    scanFile: imports.scanQRFile,
    sourcesSettings: () => setSourcesOpen(true),
    tabSettings: setTabModalId,
    delTab: deleteTab,
  }

  useGlobalKeys({
    selectAll: sel.all,
    del: () => {
      if (!sel.now.current.size || activeNow() === 'main') return false
      deleteSelected()
      return true
    },
    // A menu open: Esc closes it and the selection it was opened over stays.
    escape: () => {
      if (menu) setMenu(null)
      else if (sel.now.current.size > 0) sel.clear()
    },
    paste: imports.importPayload,
    copyRows: copySelected,
  })

  // acquirePrivilege gets whatever TUN mode is missing: elevation on Windows,
  // the helper service on Linux. Windows never comes back from a successful
  // call — the elevated copy takes over — while Linux does, so capabilities are
  // re-read afterwards or the chip would keep offering an install that has
  // already happened.
  const acquirePrivilege = () => {
    // From a phone there is nothing to acquire: the elevation prompt, and the
    // relaunched copy behind it, are on the computer. Doing it anyway would
    // restart the program under the user's nose and drop this browser session
    // with no explanation, so it says where the click has to happen instead.
    if (IS_REMOTE) {
      showToast(tt('This has to be done on the computer itself — it asks for permission there.'))
      return
    }
    ConnService.RestartAdmin().then((why: string) => {
      if (why) {
        showToast(privilegeErrText(why, tt))
        return
      }
      loadAppInfo()
    })
  }

  // What the table shows of the connection; the same object until one of these
  // changes.
  const lit: Lit = useMemo(
    () => ({
      status: conn?.status,
      mode: conn?.mode,
      connRaw: conn?.conn_raw,
      connKey: conn?.conn_key,
      chainRaws: conn?.chain_raws || NONE,
      chainKeys: conn?.chain_keys || NONE,
      outdated: !!conn?.outdated,
    }),
    [
      conn?.status, conn?.mode, conn?.conn_raw, conn?.conn_key,
      conn?.chain_raws?.join('\n'), conn?.chain_keys?.join('\n'), !!conn?.outdated,
    ],
  )
  // Rows can be moved in the tab's own order only: sorted by ping there is no
  // "between" to drop into. Not in Sources, whose order is the sources' own.
  const canReorder = activeTab !== 'main' && v.sort === 'idx' && !loading

  return (
    <HintHost lang={lang} hide={settings.hideHints}>
      <Titlebar caps={caps} trayEnabled={!!stg?.tray_enabled} />
      <Header
        view={v.view}
        stats={v.stats}
        conn={conn}
        auto={a.auto}
        autoLast={a.autoLast}
        setAutoEnabled={a.setAutoEnabled}
        dpi={d}
        tests={tests}
        runTest={runTest}
        dock={dock}
        inspTab={insp.inspTab}
        openInspector={insp.openInspector}
        toggleInspector={insp.toggleInspector}
        settingsOpen={settingsOpen}
        openSettings={openSettings}
        tt={tt}
      />

      <div className="prog-area">
        <div className="pbar-row">
          <div className="pbar-fill pbar-ping" id="pb-main" style={{ width: tests.barPct + '%' }} />
        </div>
      </div>

      {/* The work area: the list (toolbar, table, dock) and, beside it, the
          inspector when it is open. */}
      <div className={'main-row' + (insp.inspTab ? ' insp-open' : '')}>
        <div className="main-col">
          <Toolbar
            tabs={visibleTabs}
            allTabs={tabs}
            activeTab={activeTab}
            switchTab={t.switchTab}
            createTab={() =>
              t.createTab(() => {
                v.setTotal(0)
                v.setTabTotal(0)
              })
            }
            setTabs={t.setTabs}
            setMenu={setMenu}
            tabList={tabList}
            setTabList={setTabList}
            typeList={typeList}
            setTypeList={setTypeList}
            filterText={v.filterText}
            setFilterText={v.setFilterText}
            protos={v.protos}
            count={v.filter !== '' || v.protos.length > 0 ? v.total + ' / ' + v.tabTotal : ''}
            tt={tt}
          />
          <SubBar tab={activeTab} reloadKey={v.reloadKey} tt={tt} />
          <ConfigTable
            store={store}
            view={v.view}
            reloadKey={v.reloadKey}
            total={v.total}
            tabTotal={v.tabTotal}
            stats={statsNow}
            setTotal={v.setTotal}
            setStats={v.setStats}
            onResult={v.statsSoon}
            runTest={runTest}
            reload={v.reload}
            setSort={v.setSort}
            clearFilter={v.clearFilter}
            sel={sel}
            lit={lit}
            lastKey={c.lastKey}
            exitKey={exit.key}
            mode={c.selectedMode}
            onConnect={c.connect}
            onReconnect={c.reconnect}
            loading={loading}
            actTab={t.actTab}
            srcErr={t.srcErrNow}
            sourcesOff={sourcesOff}
            tabColumns={stg?.table_columns}
            fontSize={stg?.app_font_size}
            applySettings={settings.apply}
            lang={lang}
            tt={tt}
            renaming={renaming}
            setRenaming={setRenaming}
            copied={copied}
            flashCopied={flashCopied}
            setMenu={setMenu}
            onHistory={openHistory}
            onMove={moveRows}
            onTabSettings={openTabSettings}
            onAddConfig={addConfig}
            onPaste={imports.pasteFromClipboard}
          />
          <Dock
            dock={dock}
            mode={conn?.mode || ''}
            verbose={!!stg?.rule_stats || !!stg?.verbose_logs}
            noSystemProxy={!!stg?.no_system_proxy}
            tt={tt}
          />
        </div>
        {insp.inspTab && !STANDALONE_AUTO && (
          <>
            <div className="insp-edge" onPointerDown={insp.startInspDrag} title="Drag to resize" />
            <div className="insp-wrap" style={{ width: insp.inspW }}>
              <Inspector
                tab={insp.inspTab}
                onTab={insp.openInspector}
                onClose={insp.closeInspector}
                lang={lang}
                stg={stg}
                apply={settings.apply}
                auto={a.auto}
                setAutoEnabled={a.setAutoEnabled}
                autoLast={a.autoLast}
                conn={conn}
                tabs={tabs}
                dpi={d.dpi}
                dpiMan={d.man}
                dpiBusy={d.busy}
                dpiToggle={d.toggling}
                onDpiPart={d.setPart}
                onDpiUpdate={d.updateSets}
                dpiPick={d.pick}
                onPickStart={d.startPick}
                onPickCancel={() => DPIService.CancelPick()}
                onUsePreset={d.choosePreset}
                vpnPick={d.vpnPick}
                onVPNPickStart={d.startVPNPick}
                onVPNPickCancel={() => DPIService.CancelVPNPick()}
                onUseVPN={d.chooseVPN}
                onReport={caps?.tester_report ? () => setReportOpen(true) : undefined}
              />
            </div>
          </>
        )}
      </div>

      <ConnBar
        c={c}
        dpi={d}
        stg={stg}
        caps={caps}
        acquirePrivilege={acquirePrivilege}
        inspTab={insp.inspTab}
        openInspector={insp.openInspector}
        onReport={() => setReportOpen(true)}
        showToast={showToast}
        lang={lang}
        tt={tt}
      />

      {typeList && <TypeMenu at={typeList} protos={v.protos} setProtos={v.setProtos} onClose={closeTypeList} />}
      {tabList && (
        <TabListMenu at={tabList} tabs={visibleTabs} activeTab={activeTab} onPick={t.switchTab} onClose={closeTabList} />
      )}
      <UpdateBanner onUpdate={openSettings} tt={tt} />
      <RemoteLost tt={tt} />
      <Toast toast={toast} onClose={closeToast} />
      {menu && (
        <ContextMenu
          menu={menu}
          onClose={closeMenu}
          tab={activeTab}
          selCount={sel.selected.size}
          canReorder={canReorder}
          removable={v.stats?.removable ?? 0}
          exit={menu.kind === 'row' ? exitOf(menu.idx) : ''}
          qrScreen={caps?.qr_screen !== false}
          act={menuActs}
          lang={lang}
          tt={tt}
        />
      )}
      {qrSrc && <QRModal src={qrSrc} onClose={() => setQrSrc(null)} tt={tt} />}

      {tabModalId && (
        <TabModal tabId={tabModalId} onClose={() => setTabModalId(null)} onShowQR={showQRText} lang={lang} />
      )}
      {configModal && (
        <ConfigModal
          mode={configModal.mode}
          tabId={configModal.tabId}
          idx={configModal.idx}
          raw={configModal.raw}
          onClose={() => setConfigModal(null)}
          lang={lang}
          notify={showToast}
        />
      )}

      {/* ── Sources (main tab) settings modal (exact 1.10 port, live apply) ── */}
      {sourcesOpen && (
        <SourcesModal onClose={() => setSourcesOpen(false)} onShowQR={showQRText} notify={showToast} lang={lang} />
      )}
      {unlockOpen && (
        <UnlockModal
          onClose={() => setUnlockOpen(false)}
          lang={lang}
          tabId={activeTab}
          selected={[...sel.selected]}
          raws={[...sel.selected].map(sel.rawOf)}
          total={v.total}
          sort={v.sort}
          filter={v.filter}
          proto={v.protos}
        />
      )}
      {imports.linkPending !== null && (
        <LinkConfirm
          payload={imports.linkPending}
          lang={lang}
          tabName={activeTab === 'main' ? tt('a new tab') : t.actTab?.name || activeTab}
          onCancel={() => imports.setLinkPending(null)}
          onAdd={() => {
            const link = imports.linkPending!
            imports.setLinkPending(null)
            imports.importPayload(link, tt('Added from link'))
          }}
        />
      )}
      {history && (
        <HistoryModal idx={history.idx} raw={history.raw || undefined} onClose={() => setHistory(null)} lang={lang} />
      )}
      {settingsOpen && stg && (
        <SettingsModal
          stg={stg}
          apply={settings.apply}
          refresh={settings.refresh}
          exit={exit.name}
          removeExit={() => setExit('')}
          outdated={conn?.status === 'connected' && !!conn.outdated}
          reconnecting={c.reconnecting}
          reconnect={c.reconnect}
          onClose={() => setSettingsOpen(false)}
          notify={showToast}
          lang={lang}
          version={version}
          caps={caps}
          onReport={() => setReportOpen(true)}
        />
      )}
      {/* After the settings dialog, so a report opened from it comes up on top. */}
      {reportOpen && (
        <ReportModal
          lang={lang}
          logToFile={!!stg?.log_to_file}
          testers={!!caps?.tester_report}
          onClose={() => setReportOpen(false)}
        />
      )}
      {/* The AUTO panel, in the window of its own. */}
      {STANDALONE_AUTO && stg && (
        <AutoModal
          stg={stg}
          apply={settings.apply}
          auto={a.auto}
          setAutoEnabled={a.setAutoEnabled}
          autoLast={a.autoLast}
          conn={conn}
          tabs={tabs}
          lang={lang}
          onClose={() => AutoService.CloseAuto()}
        />
      )}
    </HintHost>
  )
}
