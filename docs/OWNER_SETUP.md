# Настройка выпуска BITA для владельца

**Сейчас ничего не включаем.** Главная ветка каталога ещё не изменена, постоянных ключей нет, Owner не публиковался. Шаги ниже выполняются только после принятия кандидата и отдельного разрешения на соответствующий этап. Если не совпадает ожидаемый результат, остановись; не переключай настройки на более слабые «чтобы заработало».

## 1. Защита GitHub, ещё без ключей

| Куда нажать | Что выбрать | Что должно получиться |
|---|---|---|
| [Каталог → Settings → General](https://github.com/TacTicRush/bita-update/settings) → Releases | Включить **Enable release immutability** и сохранить | После заморозки будущего тестового release API показывает `immutable: true`, активы и тег невозможно заменить. Пустой release-list не является проверкой тумблера. Private-репозиторий не открывать. |
| [Developer settings → GitHub Apps](https://github.com/settings/apps) → New GitHub App, дважды | Имена: например `BITA Internal Publisher` и `BITA Owner Publisher`. Webhook отключить, если не используется. Install: **Only on this account**, **Only select repositories → bita-update**. Permissions: **Contents → Read and write**, только обязательная **Metadata → Read-only**. Всё остальное (Workflows, Administration, Actions) — **No access**. | Два разных App ID и два разных Client ID, ни у одного приложения нет private-репозитория. Числовые **App ID** нужны для Rulesets; **Client ID** нужны workflow. Пароли/PEM на этом шаге не генерировать. |
| [Каталог → Settings → Rules → Rulesets](https://github.com/TacTicRush/bita-update/settings/rules) | Создать правила из локальных файлов `build-id.json`, `main-no-rewrite.json`, `main-review.json` или повторить их в UI. Все **Active**. `refs/tags/bita-build/*`: запрет Update/Delete, обход пустой. `main`: запрет force-push/delete без обхода; отдельное требование PR с одним reviewer, dismiss stale approvals, require approval of most recent push. | Никто не может переписать или удалить защищённые BUILD_ID-теги или сам main. Только два утверждённых App ID могут обойти **PR-требование** для автоматической CAS-записи channel JSON; они не обходят запрет rewrite/delete и не могут менять Actions YAML без Workflows. GitHub Contents permission не ограничивается файлом: поэтому workflow выполняет только проверенный полный SHA. |
| [Каталог → Settings → Environments](https://github.com/TacTicRush/bita-update/settings/environments) → New environment, дважды | Имена ровно `bita-internal`, `bita-owner`. Required reviewers: **один** согласованный независимый GitHub пользователь. Включить **Prevent self-review**, выключить **Allow administrators to bypass configured protection rules**. Deployment branches and tags: **Selected branches and tags → Branch → main**, других правил не добавлять. | На каждом окружении один reviewer, только ветка main, нельзя одобрить собственный запуск или пропустить правила администратором. На non-main даже заявка не получает секретов. Если любой флажок не доступен, production не разрешать. |
| [Каталог → Settings → Actions → General](https://github.com/TacTicRush/bita-update/settings/actions) | Default workflow permissions: **Read repository contents and packages**; выключить **Allow GitHub Actions to create and approve pull requests**. Разрешить только необходимый проверенный набор Actions, где возможно. | Обычный `GITHUB_TOKEN` не публикует и не одобряет работу. Запись выдаётся только короткоживущему токену правильного App после независимого approval. |

### Ускоренный вариант: подготовить значения локально

На машине владельца, после проверки выбранных двух Apps, взять numeric reviewer ID командой `gh api users/LOGIN_РЕВЬЮЕРА --jq .id`. Не перепутать numeric App ID с буквенно-цифровыми Client IDs. Запустить из проверенной копии этого каталога:

```bash
python3 tools/setup_plan.py plan \
  --reviewer-id ID_РЕВЬЮЕРА \
  --internal-app-id NUMERIC_APP_ID_INTERNAL \
  --owner-app-id NUMERIC_APP_ID_OWNER \
  --out /путь/к/новому/каталогу/plan
```

Команда **только** создаёт пять локальных JSON без секретов, не меняет GitHub:
- три rulesets — по очереди **New ruleset → Import a ruleset** (если в интерфейсе недоступно, скопировать значения из JSON);
- два шаблона окружения/branch filters — сверить через UI. Admin bypass проверяется отдельно в UI, этот переключатель не считается подтверждённым из-за отсутствия поля в REST-ответе.
- После настройки запустить `python3 tools/setup_plan.py inspect --via-gh --reviewer-id ID_РЕВЬЮЕРА`. Ожидание: `main_branch_protected`, теги, два правила main, exact reviewer и main-only на обоих окружениях = `true`. Непрочитанные поля не считаются passed. `gh` использует существующую авторизацию только для GET. Сверить admin bypass вручную.

## 2. Независимый reviewer

- Это **другой человек** с собственным аккаунтом GitHub. Не владелец, не инициатор или повторный инициатор, не человек, собиравший или подписывавший этот кандидат, не держатель ключа публикации этого канала. Не второй аккаунт того же человека, не бот. Права чтения каталога и доступа к approval/проверочным данным достаточны; не давать административные права ради ревью.
- Username указывается в Settings → Environments. Workflow привязывается к постоянному numeric ID `BITA_RELEASE_REVIEWER_ID`, а не только к сменяемому имени. Если независимого человека пока нет, Actions можно гонять в сухом режиме, но **Owner и постоянные ключи не включать**.
- Перед approval reviewer сверяет **канал, номер выпуска, версию, launcher floor, текст changelog, tag, полный source SHA, SHA полного PCK, SHA подписанной квитанции сборки, BUILD_ID** и доказательства freeze для Owner. Из проверенной копии APK/PCK или независимого протокола проверяет нужный пакет; не утверждает только по сообщению инициатора. Если у reviewer нет доступа к draft, передать напрямую ровно отобранные несекретные артефакты и signed build attestation по одобренному каналу и сверить их хеши. Не повышать роль лишь ради просмотра draft.
- В [Actions](https://github.com/TacTicRush/bita-update/actions) открыть **этот** run и summary предварительной проверки. Нажать **Review deployments**, выбрать ровно ожидаемое окружение, в комментарий вставить строку `BITA-APPROVE <64 hex>` из этой проверки, затем **Approve and deploy**. Не копировать код из чужого run/чата на слово, не добавлять свой текст. Workflow проверяет через API фактические ID человека/окружения и код для данного run. Несовпадение или rerun не подписывает и не публикует.

## 3. После отдельного разрешения: доверие и переменные

1. Утвердить только каталоговый код и его точный SHA на проверенной main; исходники игры туда не добавлять. Затем задать repo Variables в [Settings → Secrets and variables → Actions → Variables](https://github.com/TacTicRush/bita-update/settings/variables/actions):  
   - `BITA_RELEASE_TOOLS_SHA` = полный 40-значный SHA **проверенного коммита в истории main**, не плавающая ветка.  
   - `BITA_RELEASE_REVIEWER_ID` = numeric ID утверждённого человека.  
   - `BITA_INTERNAL_APP_CLIENT_ID` и `BITA_OWNER_APP_CLIENT_ID` = **Client IDs** из двух разных каталоговых Apps.  
   - `BITA_IMMUTABLE_RELEASES_APPROVED` = `true` только после UI-проверки шага 1; это предварительная отметка, каждый релиз ещё проверяется по API после freeze.
2. На доверенной машине владельца приготовить **три разных RSA 3072+**: приватной сборки, Internal и Owner. Первый приватный ключ остаётся **только офлайн на машине сборки**; workflow получает только соответствующий публичный ключ. Три публичных DER base64: `BITA_BUILD_ATTESTATION_PUBLIC_DER_B64`, `BITA_INTERNAL_PUBLIC_DER_B64`, `BITA_OWNER_PUBLIC_DER_B64`. Android signing key — четвёртая роль, также только у доверенной сборки; `BITA_ANDROID_CERT_SHA256` = lowercase SHA-256 фактического DER-сертификата, **не APK**. Для уже установленного приложения сначала сверить сертификат, чтобы не потерять доступ к его сейвам. На доверенной машине публичный DER можно экспортировать командой `openssl pkey -in КЛЮЧ.pem -pubout -outform DER | openssl base64 -A`; в GitHub отправлять только публичный DER.
3. Только когда защиты и условия приняты: в каждом `Settings → Environments → имя → Environment secrets` добавить `BITA_MANIFEST_KEY_PEM` именно **своего** канала и `BITA_CATALOG_APP_PRIVATE_KEY` именно **своего** App (в его настройках **Generate a private key**). Не задавать эти значения как repo-wide secrets, не пересылать в чат и не сохранять в исходниках. Токен минтится автоматически после независимого approval, только для `bita-update`, Contents write, без PAT fallback. Позднее, в Environment variables, поставить `BITA_RELEASE_ENABLED=true` только для явно утверждённого канала. Оставить unset/false до GO.

## 4. Первый A: собрать один раз, не нажимать Publish Release вручную

1. На приватной машине/доверенном закрытом сборщике сохранить `game.pck`, `build.json`, `launcher.apk` из **одного** экспорта утверждённого SHA. Для первой версии: `sequence=1` только если оба канала всё ещё пусты, например `version=0.699-U1D2-A`, `min_launcher=2` только если versionCode APK подходит, `apk_channel=owner`, `register_embedded_baseline=true`. Если уже есть подписанный канал или официальный APK с другими ключом/кодом, остановиться и согласовать миграцию.
2. Локально подписать набор из проверенного каталога (команда без сети; параметры пример, выбрать утверждённые):
   ```bash
   python3 tools/build_attestation.py \
     --repo /путь/к/private-clone --artifacts /путь/к/исходному-экспорту \
     --release-dir /путь/к/новому/каталогу/A-upload --key /путь/к/offline-build.pem \
     --source-sha ПОЛНЫЙ_УТВЕРЖДЁННЫЙ_SHA --previous-sha ПОЛНЫЙ_ПРЕДЫДУЩИЙ_SHA \
     --sequence 1 --version 0.699-U1D2-A --min-launcher 2 --changelog 'Первый выпуск A' \
     --include-apk --register-embedded-baseline
   ```
   В окружении этой команды только публичные DER Internal/Owner, **не** каталожные токены. Возможен интерактивный запрос пароля локального ключа. Ожидание: ровно `game.pck`, `launcher.apk`, `build.attestation.json` в A-upload и JSON-вывод с tag и двумя SHA-256. `build.json`, приватный клон, PEM и логи сборки не выгружать.
3. Только после разрешения завести кандидат каталога: [Releases → Draft a new release](https://github.com/TacTicRush/bita-update/releases/new), tag из JSON (`u1-1-<12 знаков source SHA>`), target `main` **публичного каталога**. Загрузить ровно три файла из A-upload. Нажать **Save draft**, не **Publish release**. Не добавлять архив проекта или посторонние assets; адаптер их отклонит. Передать reviewer несекретные хеши и проверочные данные.
4. [Actions → BITA catalog release](https://github.com/TacTicRush/bita-update/actions/workflows/catalog-release.yml) → **Run workflow → Branch main**. Выбрать Internal; перенести из JSON `approved_tag`, `approved_source_sha`, `approved_pck_sha256`, `approved_attestation_sha256`, sequence/version/min_launcher/changelog и включить регистрацию APK A. Дождаться отдельного approval по шагу 2. Ожидание: тот же APK/PCK проверены, draft закрывается как immutable, публикуется подписанный Internal ref. Нет положительного immutable readback — указатель канала не публикуется.
5. Owner — **только после отдельного разрешения**. Новый workflow, канал Owner, **те же** данные и exact SHA, но флажок регистрации оставить выключенным (Owner независимо проверит уже зарегистрированный A), новый independent approval. Job берёт уже замороженные артефакты, не экспортирует игру, не меняет assets и не принимает другой APK/PCK. Ожидание: Owner full receipt подтверждает тот же SHA встроенного A. B/C потом используют PCK и подписанную квитанцию без APK при неизменном runtime/ключах; реально проверить пропуск A → C и согласие на fallback на Galaxy S25.

**Остановиться**, если draft изменился, APK не совпал по сертификату или встроенным байтам, отсутствует approval, GitHub не подтвердил freeze, не тот подписанный предыдущий выпуск, сломан BUILD_ID/tag gate или sequence не монотонна. Не отключать проверку и не подменять tag/ref. Если сбой произошёл до freeze после загрузки вычисленных файлов, открыть отчёт, сверить точные данные и не удалять ничего вслепую; если full уже опубликован, он работает без sidecar, а точное повторение через **новый** согласованный dispatch восстанавливает sidecar по правилам адаптера.
