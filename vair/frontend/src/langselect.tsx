// The language picker for the dialogs that are not Settings — tab settings,
// Sources, AUTO. Settings has had it in its title bar; someone reading a tab's
// settings in the wrong language had to close it, open Settings, switch, and
// come back.
//
// The change announces itself (settings_update), and every window, the detached
// AUTO panel included, relabels from that.
import { SettingsService } from '../bindings/vair/internal/services'
import { t10 } from './i18n'
import Select from './Select'

export default function LangSelect({ lang }: { lang: string }) {
  const change = (v: string) => {
    if (v !== lang) SettingsService.Change({ language: v })
  }
  return (
    <Select
      className="modal-input set-title-sel"
      aria-label={t10(lang, 'Language')}
      title={t10(lang, 'Language')}
      value={lang === 'ru' ? 'ru' : 'en'}
      onChange={(e) => change(e.target.value)}
    >
      <option value="en">English</option>
      <option value="ru">Русский</option>
    </Select>
  )
}
