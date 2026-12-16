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

## Крупная фича (реализовано ✅)

### Этап 7. Write-only окно «Secrets…» в `PvaultMenuBar.app` — ✅ done
Реализовано по ревью-спеку [`plans/done/2026-12-16-mac-secrets-manager/spec.md`](../plans/done/2026-12-16-mac-secrets-manager/spec.md) (rev 4):
- **Постквантовое E2E-запечатывание (`PNAI` v2 + v1):** прямые записи (`secret_put` в режимах `create`/`rotate`) используют доменно-разделённый `PNAI` v2 (`CTX_CTL_SEAL`, AAD включает `mode_byte`), а дропы при заблокированном vault (`ctl_inbox_drop`) используют `PNAI` v1 с обязательным `--ek-pin`, дедупликацией и проверкой лимита (64).
- **Сверка ревизий и защита от отката:** `inbox_accept` привязан к `expected_vault_generation` и `expected_dest` (`absent` или `present{updated_unix, rotations, tag}`), отлавливает дубли имён в батче (`ctl`-only, без поломки CLI) и помечает в UI `From this Mac` vs `External / unverified` и `Older than current`.
- **Zeroing-пайплайн:** `ZeroizingBufReader<File>` поверх клонированного fd 0 + `sync_channel(8)` в `pvault ctl-client`; `NDJSONHelperProcess.writeSecretLine` через `swap` + `defer { zeroBytes }` в Swift; `PasteInterceptingSecureField` и защищённый `SecureMultilineField` (`allowsUndo = false`, блокировка copy/cut/drag/Services/Accessibility при маскировании).
- **Окно `SecretsWindowView` + интеграция:** `SecureWindowKind.secrets`, независимые `hostVaultPubPins` и `localInboxDrops` в `Settings` («Forget host pins»), живая синхронизация списка имён секретов в открытое окно `Rules…` без потери черновиков.
