import { ConfigService } from '../../bindings/vair/internal/services'
import { srcErrText } from '../reasons'
import type { TT } from './types'

type Props = {
  tab: string
  total: number // rows in view
  tabTotal: number // rows in the tab
  loading: { op?: string } | null
  actTab: any // the tab as the tab list describes it
  srcErr: string | undefined // why its source did not load; '' when it did not say
  sourcesOff: boolean
  tt: TT
  onTabSettings: () => void
  onAddConfig: () => void
  onPaste: () => void
  onClearFilter: () => void
}

// hasMessage: the table has no rows to show and says something instead.
export const hasMessage = (p: Pick<Props, 'loading' | 'total'>) => !!p.loading || p.total === 0

// What stands in the table's place while it has no rows: that it is loading,
// or why it is empty and what to do about it.
export default function TableMessage(p: Props) {
  const { tab, tabTotal, loading, actTab, srcErr, sourcesOff, tt } = p
  if (loading)
    return (
      <div className="center-msg" id="msg-area">
        <div className="ico">
          <span className="spinner" />
        </div>
        <p>{loading.op === 'delete' ? tt('Deleting configs…') : tt('Loading configs…')}</p>
      </div>
    )
  // The filter or the types match none of the tab's rows: say so and offer to
  // clear them, instead of the hints for an empty tab.
  if (tabTotal > 0)
    return (
      <div className="center-msg" id="msg-area">
        <p style={{ marginBottom: 12 }}>{tt('No configs match the filter')}</p>
        <button className="btn ghost" onClick={p.onClearFilter}>
          {tt('Clear filter')}
        </button>
      </div>
    )
  // The tab HAS a source, it just couldn't be fetched — say that instead of the
  // "add a config" hints, which imply the tab is unconfigured.
  if (srcErr !== undefined)
    return (
      <div className="center-msg" id="msg-area">
        <p style={{ marginBottom: 6 }}>{tt('Source unavailable')}</p>
        {srcErr ? (
          <p style={{ marginBottom: 12, color: 'var(--dim)', fontSize: 12 }}>{srcErrText(srcErr, tt)}</p>
        ) : null}
        <div style={{ display: 'flex', gap: 8, justifyContent: 'center', flexWrap: 'wrap' }}>
          <button className="btn ghost" onClick={() => ConfigService.Reload(tab)}>
            {tt('Retry')}
          </button>
          <button className="btn ghost" onClick={p.onTabSettings}>
            {tt('Tab settings')}
          </button>
        </div>
      </div>
    )
  // Everything is there and none of it is shown: the tab's exclude filter keeps
  // it out. It used to say "This tab is empty" and offer to add configurations
  // the tab already had. Only when the tab itself counts none in view: its
  // counts arrive before the rows do, and the first start said this for a moment
  // about a list with no filter at all.
  if ((actTab?.all ?? 0) > 0 && actTab?.count === 0)
    return (
      <div className="center-msg" id="msg-area">
        <p style={{ marginBottom: 12 }}>
          {tt('All configurations of this tab are hidden by its exclude filter')} ({actTab?.all})
        </p>
        <button className="btn ghost" onClick={p.onTabSettings}>
          {tt('Tab settings')}
        </button>
      </div>
    )
  if ((actTab?.count ?? 0) > 0) return null // the rows are on their way
  if (tab === 'main')
    return (
      <div className="center-msg" id="msg-area">
        <p style={{ marginBottom: 12 }}>
          {sourcesOff ? tt('SOURCES is turned off in Settings') : tt('SOURCES is empty')}
        </p>
        {!sourcesOff && (
          <button className="btn ghost" onClick={() => ConfigService.Reload('main')}>
            {tt('Load the list')}
          </button>
        )}
      </div>
    )
  // A user tab with nothing in it: the ways to fill it — the context menu that
  // holds them is invisible until you know to right-click.
  return (
    <div className="center-msg" id="msg-area">
      <p style={{ marginBottom: 12 }}>{tt('This tab is empty')}</p>
      <div style={{ display: 'flex', gap: 8, justifyContent: 'center', flexWrap: 'wrap' }}>
        <button className="btn ghost" onClick={p.onAddConfig}>{tt('Add config…')}</button>
        <button className="btn ghost" onClick={p.onPaste}>{tt('Paste configs')}</button>
        <button className="btn ghost" onClick={p.onTabSettings}>{tt('Add a source')}</button>
      </div>
    </div>
  )
}
