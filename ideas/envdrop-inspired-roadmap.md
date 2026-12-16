# Идеи для `agent-vault` (по мотивам `envdrop` v0.5.2)

Собранный роадмап улучшений для `pvault` и `PvaultMenuBar.app`, отобранных после разбора исходников `envdrop` (Go + Wails).
Хранение секретов в plaintext / системном `env` осознанно **не** перенимаем — сохраняем security-модель `pvault` (ноль токенов в `env` агента, шифрованный vault, подписанные политики, shim + scrubber + approvals).

---

## Быстрые победы (реализовано ✅)

### Этап 1. Усиление блоклиста опасных `env`-переменных — ✅ done (`e44ac48`)
- Расширить `FORBIDDEN_ENV_PATTERNS` в `vault/src/policy/presets.rs` shell-опасными и config-redirect переменными:
  - `IFS`, `BASH_FUNC_*`, `BASHOPTS`, `SHELLOPTS`, `PROMPT_COMMAND`, `PS4`, `CDPATH`, `FPATH`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`.
- Покрыть unit-тестами (включая регистронезависимые совпадения).

### Этап 2. Чистая установка и упаковка `PvaultMenuBar.app` (macOS) — ✅ done (`e44ac48`)
- `macos/scripts/install-app.sh`:
  - Сборка через `build-app.sh` (с флагом `--skip-build` при необходимости).
  - Стейджинг в `/Applications/.PvaultMenuBar-staging.app` + smoke-тест `Contents/MacOS/pvault --version`.
  - Мягкое закрытие запущенного инстанса (`osascript` по `com.pentimento.pvault-mac`).
  - Атомарная замена `/Applications/PvaultMenuBar.app` через `.backup` с автоматическим откатом при ошибке.
  - Дерегистрация `lsregister -u` копии в `macos/build/`, удаление дубля и `lsregister -f` установленного бандла (чтобы LaunchServices / Spotlight / Notification Center не путали два `.app`).
- `macos/scripts/package-dmg.sh`:
  - Сборка сжатого `.dmg` (`hdiutil create -format UDZO`) с симлинком на `/Applications`.

### Этап 3. Защита жизненного цикла `PvaultMenuBar.app` и буфера обмена — ✅ done (`e44ac48`)
- **Детект эфемерного пути (`BundlePathGuard`)**:
  - Проверка `Bundle.main.bundlePath` на `/AppTranslocation/`, `/Volumes/`, `/tmp/`, `/private/tmp/`, `/var/tmp/`, `NSTemporaryDirectory()`, `/.build/`, `/macos/build/`.
  - Предупреждение в Settings и отказ включать `Launch at Login`, пока `.app` не перенесён в `/Applications`.
- **Single-instance + Reopen**:
  - `applicationShouldHandleReopen` открывает popover при повторном клике по `.app`.
  - Если запущена вторая копия (например, из другого пути), она шлёт distributed notification `com.pentimento.pvault-mac.reopen` живому инстансу и завершается, не плодя вторую иконку в menu bar.
- **Верификация записи в буфер обмена**:
  - Проверять `Bool`-результат `NSPasteboard.general.setString(_:forType:)` — никогда не показывать «Copied», если запись не удалась.

---

## Среднесрочные улучшения (реализовано ✅)

### Этап 4. Безопасная автонастройка `PATH` в shell-профилях (`pvault shell-hook`) — ✅ done
Опциональная CLI-команда `pvault shell-hook install | remove | status` (и диагностика в `pvault doctor`), чтобы не править `~/.zshenv` / `~/.profile` вручную:
- Идемпотентный маркерный блок `# >>> pvault >>>` / `# <<< pvault <<<`, добавляющий `~/.pvault/bin` в `PATH`.
- Защита от `set -x` / `set -v` (`case "$-" in *x*|*v*) ...`).
- **Symlink-safe** для dotfiles / GNU stow: резолвить симлинк к регулярному целевому файлу и атомарно писать именно цель, сохраняя права и сам симлинк.
- **Явная проверка на запись (`O_WRONLY | O_APPEND`)** до atomic rename (иначе Unix `rename(2)` перезапишет `0444`-файл в доступном на запись каталоге).
- Отказ при повреждённых/несбалансированных маркерах; принудительные LF-переносы в управляемом блоке даже для CRLF-профилей.
- Полное чистое удаление блока через `pvault shell-hook remove`.

### Этап 5. Персистентный lock-файл и чистый `pvault uninstall` — ✅ done
- Аудит блокировок: `pvaultd` использует `fcntl(F_SETLK)` на `run/pvaultd.pid` (связан с peer-PID проверкой `F_GETLK`, поэтому путь оставлен на месте); `pvault uninstall` сначала останавливает демон и проверяет `shim::daemon_lock_holder(paths) == None`, отказывая в удалении `run/`, если лок ещё держится.
- Команда `pvault uninstall [--purge-vault] [--yes]`: остановка `pvaultd`, снятие shell-хуков, удаление только управляемых симлинков в `shims/` и `bin/`, очистка `run/`. Файлы хранилища (`vault.pv`, `policy.toml*`, `audit.log*`, `inbox/`) по умолчанию сохраняются и удаляются только с `--purge-vault` (с подтверждением на `/dev/tty`, либо `--yes`).

### Этап 6. Единые правила валидации и 1-click копирование ссылок в `PvaultMenuBar.app` — ✅ done
- Экспортировать лимиты и regex-правила имён секретов из Rust-хелпера (`pvault`) в Swift, чтобы клиент и сервер не расходились.
- 1-click кнопки копирования безопасных ссылок (`secret:<name>` в `ToolRulesForm`, готовая команда `pvault agent-launch -- ...` в Onboarding/Tools) — никогда не копируя сырые значения.
- Валидатор имени секрета (`^[a-z0-9][a-z0-9._-]{0,63}$`) + **1-click нормализация** (например, `OPENAI_API_KEY` / `GitHub Token` → `openai-api-key` / `github-token`).

---

## Крупная фича (требует отдельного дизайн-спека)

### Этап 7. Write-only окно «Secrets…» в `PvaultMenuBar.app`
Полноценное добавление, ротация и удаление секретов с Mac без SSH-терминала, с сохранением строгой write-only модели (сырые значения никогда не читаются обратно в GUI).

#### Архитектурный выбор транспорта (проработать в спеке)
1. **Вариант A — Sealed Inbox (`PNAI`, ML-KEM-1024) — предпочтительный:**
   - Mac кэширует `vault.pub` хоста с TOFU-пином отпечатка (аналогично `policyKdfPins`).
   - Новый секрет шифруется локально на Mac на `vault.pub` и передаётся на хост в виде запечатанного `PNAI`-конверта — релей/агент в Mode H вообще не видит plaintext.
   - Работает **даже когда vault заблокирован** (секрет ждёт в inbox); если vault разблокирован, в той же MAC-сессии сразу выполняется `inbox_accept` по `(id, digest)` под Touch ID.
2. **Вариант B — Расширение `PNAVCTRL` с E2E-шифрованием payload:**
   - Сейчас `PNAVCTRL` делает MAC без шифрования; перед отправкой секрета нужно добавить AEAD-шифрование на сессионном ключе.
3. **Метаданные (`secret_list`) и удаление (`secret_rm`):**
   - Возвращать только `name`, `created_unix`, `updated_unix`, `rotations`, `multiline: bool` и (опционально) необратимый короткий отпечаток (первые 6 hex символов BLAKE3 от значения вместо открытых хвостовых символов — помогает убедиться, что ключ ротировался, без утечки символов секрета).
   - При `secret_rm` предупреждать, если секрет упоминается в текущем `policy.toml`.

#### UX-детали окна `SecretsWindowView`
- Зарегистрировать `SecureWindowKind.secrets` в `AppModel` (общий `PasswordCache` + Touch ID + автоочистка при закрытии последнего защищённого окна).
- Поиск/фильтр по списку (появляется при 3+ секретах), счётчик ротаций, относительное время обновления, бейдж `multiline`, клик по имени копирует `secret:<name>`.
- **Умная форма ввода:**
  - Авто-нормализация имени по клику (`Use <normalized>`).
  - При совпадении имени — бейдж «Overwrites existing» и переключение кнопки Save → **Rotate**.
  - Детектор случайных пробелов по краям значения + кнопка **Trim spaces** в 1 клик.
  - Умная вставка (`paste`): обрезать хвостовой `\n` в однострочном поле; при внутренних переносах автоматически переключаться в multiline.
  - Запрет `copy`/`cut`/`drag` на замаскированном multiline-поле.
  - 2-шаговое inline-подтверждение удаления (автосброс через 3.5 сек, отмена по `Esc`).
- После сохранения — баннер успеха с 1-click кнопкой **Copy `secret:<name>`** и автоматическое обновление списка секретов в открытом окне `Rules…`.
