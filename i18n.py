"""Two-language UI (English default) for WalletTg Vanity Studio.

The source keeps Russian literals; this module renders them to English and back.
Static widget texts are translated by walking the widget tree once after the UI is
built, which is reversible: the original Russian text is remembered on the widget.
Dynamic messages go through `tr()` at the point where they are produced.
"""
from __future__ import annotations
import json
import pathlib
import tkinter as tk

SETTINGS = pathlib.Path(__file__).resolve().parent / 'ui_settings.json'
LANGUAGES = ('en', 'ru')

# Russian -> English. Templates keep their {placeholders}.
TABLE = {
    # ---- modes, positions, cases -------------------------------------------
    'Точный текст / окончание': 'Literal text / suffix',
    'Маска структуры': 'Structural mask',
    'Рекорды по символам': 'Character records',
    'Нужный символ в любом месте': 'Wanted character anywhere',
    'В конце': 'At the end',
    'В начале после UQ': 'At the start after UQ',
    'В любом месте': 'Anywhere',
    'Точный регистр': 'Exact case',
    'Без учёта регистра': 'Case-insensitive',
    'Только большие буквы в образце': 'Force UPPERCASE in the pattern',
    'Только маленькие буквы в образце': 'Force lowercase in the pattern',
    # ---- metrics ------------------------------------------------------------
    'Больше всего цифр': 'Most digits',
    'Больше всего строчных букв': 'Most lowercase letters',
    'Больше всего заглавных букв': 'Most uppercase letters',
    'Больше всего знаков - и _ вместе': 'Most - and _ together',
    'Больше всего дефисов -': 'Most dashes -',
    'Больше всего подчёркиваний _': 'Most underscores _',
    'Больше всего букв вообще': 'Most letters overall',
    'Больше всего разных символов': 'Most distinct characters',
    'Больше всего уникальных цифр': 'Most distinct digits',
    'Самая длинная серия цифр': 'Longest digit run',
    'Самая длинная серия заглавных букв': 'Longest uppercase run',
    'Самая длинная серия строчных букв': 'Longest lowercase run',
    'Самая длинная серия букв': 'Longest letter run',
    'Самая длинная серия дефисов -': 'Longest dash run -',
    'Самая длинная серия подчёркиваний _': 'Longest underscore run _',
    'Самая длинная серия знаков -/_': 'Longest -/_ run',
    'Максимум одинаковых символов': 'Most repeated characters',
    'Максимум одинаковых букв': 'Most repeated letters',
    'Максимум одинаковых букв (без учёта регистра)': 'Most repeated letters (case-insensitive)',
    'Максимум одинаковых цифр': 'Most repeated digits',
    'Максимум одинаковых знаков': 'Most repeated signs',
    'Самая длинная серия одинаковых символов': 'Longest run of one character',
    'Больше всего соседних одинаковых пар': 'Most adjacent identical pairs',
    'Больше всего соседних одинаковых -/_': 'Most adjacent identical -/_',
    'Больше всего чередований регистра': 'Most case alternations',
    'Больше всего чередований цифра/буква': 'Most digit/letter alternations',
    # ---- presets ------------------------------------------------------------
    'Текст · TUGITA в конце': 'Text · TUGITA at the end',
    'Текст · tugita без регистра': 'Text · tugita, case-insensitive',
    'Текст · 777777': 'Text · 777777',
    'Текст · 000000': 'Text · 000000',
    'Текст · 123456': 'Text · 123456',
    'Текст · AAAAAA': 'Text · AAAAAA',
    'Текст · aaaaaa': 'Text · aaaaaa',
    'Текст · ------': 'Text · ------',
    'Текст · ______': 'Text · ______',
    'Маска · 8 цифр: 99999999': 'Mask · 8 digits: 99999999',
    'Маска · 10 заглавных: AAAAAAAAAA': 'Mask · 10 uppercase: AAAAAAAAAA',
    'Маска · 10 строчных: aaaaaaaaaa': 'Mask · 10 lowercase: aaaaaaaaaa',
    'Маска · 4 заглавных + 4 цифры: AAAA9999': 'Mask · 4 uppercase + 4 digits: AAAA9999',
    'Маска · 4 строчных + 4 цифры: aaaa9999': 'Mask · 4 lowercase + 4 digits: aaaa9999',
    'Маска · чередование регистра: AaAaAaAaAa': 'Mask · alternating case: AaAaAaAaAa',
    'Маска · буква/цифра: A9a9A9a9': 'Mask · letter/digit: A9a9A9a9',
    'Маска · дефисы по краям: -AA9999-': 'Mask · dashes on both edges: -AA9999-',
    'Маска · подчёркивания по краям: _aa9999_': 'Mask · underscores on both edges: _aa9999_',
    'Маска · 4 цифры, затем дефис: 9999-': 'Mask · 4 digits then dash: 9999-',
    'Маска · 4 цифры, затем _: 9999_': 'Mask · 4 digits then _: 9999_',
    'Маска · разрыв в середине: AA??9999': 'Mask · gap in the middle: AA??9999',
    'Символ · буква T в любом месте': 'Char · letter T anywhere',
    'Символ · буква t в любом месте': 'Char · letter t anywhere',
    'Символ · T или t в любом месте': 'Char · T or t anywhere',
    'Символ · знак - в любом месте': 'Char · dash - anywhere',
    'Символ · знак _ в любом месте': 'Char · underscore _ anywhere',
    'Символ · цифра 7 в любом месте': 'Char · digit 7 anywhere',
    'Символ · цифра 0 в любом месте': 'Char · digit 0 anywhere',
    'Рекорд · больше всего цифр': 'Record · most digits',
    'Рекорд · больше всего дефисов -': 'Record · most dashes -',
    'Рекорд · больше всего подчёркиваний _': 'Record · most underscores _',
    'Рекорд · самая длинная серия -': 'Record · longest dash run',
    'Рекорд · самая длинная серия _': 'Record · longest underscore run',
    'Рекорд · повторяющиеся буквы': 'Record · repeated letters',
    'Рекорд · чередование регистра': 'Record · case alternation',
    'Рекорд · больше разных символов': 'Record · most distinct characters',
    'Рекорд · серия цифр': 'Record · digit run',
    # ---- static UI ---------------------------------------------------------
    'LOP3 CH — быстрый контроль': 'LOP3 CH — quick control',
    'Trimmed64 + LOP3 CH — победитель теста 20M': 'Trimmed64 + LOP3 CH — winner of the 20M test',
    'Маска: A = заглавная, a = строчная, 9 = цифра, - = дефис, _ = подчёркивание, ? = любой.':
        'Mask: A = uppercase, a = lowercase, 9 = digit, - = dash, _ = underscore, ? = any.',
    'Выберите кошелёк: список закрепится для просмотра.':
        'Select a wallet: the list will be pinned for viewing.',
    '  С 12 словами · BIP39  ': '  12 words · BIP39  ',
    '  Без 12 слов · приватный ключ  ': '  No 12 words · private key  ',
    'CUDA-ядро': 'CUDA kernel',
    'Тип поиска': 'Search type',
    'Позиция совпадения': 'Match position',
    'Регистр': 'Case',
    'Выберите готовый шаблон…': 'Choose a ready template…',
    'Готовые шаблоны': 'Ready templates',
    'Можно изменить после выбора': 'Editable after choosing',
    'Искомые символы': 'Target characters',
    'Искать похожие': 'Also store near matches',
    'Минимум совпавших позиций': 'Minimum matched positions',
    'Искомый символ': 'Target character',
    'Сколько раз (0 = новые рекорды)': 'How many times (0 = new records)',
    'Сколько раз (0 = только рекорды)': 'How many times (0 = records only)',
    'Поиск по всему адресу, кроме неизменяемого UQ': 'Searched across the whole address except the fixed UQ',
    'Какой рекорд искать': 'Which record to look for',
    'Минимум (0 = каждый новый рекорд)': 'Minimum (0 = every new record)',
    'НАЧАТЬ ПОИСК': 'START SEARCH',
    'Остановить': 'Stop',
    'Собрать оба CUDA-ядра': 'Build both CUDA kernels',
    'Открыть папку результатов': 'Open results folder',
    'Готов к работе. Для начала нужна сборка CUDA на этом компьютере.':
        'Ready. A CUDA build on this machine is required first.',
    'Ключей проверено': 'Keys checked',
    'Кошельков/с': 'Keys/s',
    'Нагрузка GPU': 'GPU load',
    'Мощность': 'Power',
    'Точные': 'Exact',
    'Похожие': 'Near',
    'Копировать адрес': 'Copy address',
    'Посмотреть 12 слов': 'Show 12 words',
    'Очистить экран': 'Clear screen',
    'Показать сохранённые / обновить': 'Show saved / refresh',
    'Удалить все из базы…': 'Delete everything from DB…',
    'Точные совпадения и рекорды': 'Exact matches and records',
    'Похожие кошельки': 'Near wallets',
    'Адрес TON (UQ или EQ)': 'TON address (UQ or EQ)',
    'Адрес TON (UQ)': 'TON address (UQ)',
    'Результат': 'Result',
    'Время': 'Time',
    'Журнал': 'Log',
    'Выбран: ': 'Selected: ',
    '  |  Таблица закреплена; новые кошельки сохраняются. Обновление: «Показать сохранённые / обновить».':
        '  |  Table pinned; new wallets are still saved. Refresh: "Show saved / refresh".',
    'Экран очищен. Новые находки появятся автоматически; старые сохранены в SQLite.':
        'Screen cleared. New finds will appear automatically; old ones stay in SQLite.',
    'Экран очищен. Кошельки остались в базе; новые находки появятся здесь.':
        'Screen cleared. Wallets stay in the database; new finds will appear here.',
    'Список обновлён. Выберите адрес для закрепления и открытия карточки.':
        'List refreshed. Select an address to pin it and open its card.',
    'Сохранённые кошельки загружены из базы.': 'Saved wallets loaded from the database.',
    'Поиск активен': 'Search is running',
    'Остановите поиск или сборку перед удалением базы.':
        'Stop the search or the build before deleting the database.',
    'База пуста': 'Database is empty',
    'Удалять нечего.': 'Nothing to delete.',
    'Удаление кошельков': 'Delete wallets',
    'Последнее подтверждение': 'Final confirmation',
    'Для необратимого удаления всех записей напишите УДАЛИТЬ:':
        'To delete every record irreversibly, type DELETE:',
    'УДАЛИТЬ': 'DELETE',
    'Для шифрования ключей необходим Windows.': 'Windows is required to encrypt keys.',
    'Введите ровно ОДИН символ A–Z, a–z, 0–9, - или _.':
        'Enter exactly ONE character: A–Z, a–z, 0–9, - or _.',
    'Введите 1–12 символов Base64url: A–Z, a–z, 0–9, - и _.':
        'Enter 1–12 Base64url characters: A–Z, a–z, 0–9, - and _.',
    'Маска должна содержать 1–12 знаков A, a, 9, -, _, ? и хотя бы одно ограничение.':
        'The mask must contain 1–12 of A, a, 9, -, _, ? and at least one constraint.',
    'Маска: 1–12 знаков A, a, 9, -, _, ? и хотя бы одно ограничение.':
        'Mask: 1–12 of A, a, 9, -, _, ? and at least one constraint.',
    'Неверный порог похожести.': 'Invalid similarity threshold.',
    'Много похожих результатов': 'Many near matches',
    'Низкий порог похожести может сильно замедлить поиск из-за проверки множества кошельков. Продолжить?':
        'A low similarity threshold can slow the search down a lot because many wallets are verified. Continue?',
    'Порог должен находиться от 0 до 46.': 'The threshold must be between 0 and 46.',
    'Порог должен быть от 0 до 46.': 'The threshold must be between 0 and 46.',
    'Очень частые совпадения': 'Very frequent matches',
    'Один символ встречается в большинстве адресов TON. При пороге 1–3 GPU часто переполняет буфер результатов, и поиск будет остановлен. Рекомендуется 0 (рекорды) либо минимум 5–6. Продолжить?':
        'A single character appears in most TON addresses. With a threshold of 1–3 the GPU often overflows the result buffer and the search stops. Use 0 (records) or at least 5–6. Continue?',
    'Много результатов': 'Many results',
    'Низкий минимальный порог может генерировать слишком много результатов. Для поиска рекордов рекомендуется 0. Продолжить?':
        'A low minimum can produce far too many results. For records 0 is recommended. Continue?',
    'Настройки': 'Settings',
    'Сборка двух ядер CUDA: время не ограничено': 'Building both CUDA kernels: no time limit',
    'Параллельная компиляция двух ядер. Подробные логи в compile.log, без повторяющейся статистики CPU.':
        'Parallel compilation of both kernels. Full logs in compile.log, without repeated CPU stats.',
    'GPU: проверка 64 кошельков, затем поиск': 'GPU: verifying 64 wallets, then searching',
    'Запуск ': 'Starting ',
    ' · формат BOTH: UQ и EQ одного ключа проверяются за один проход (2x к числу адресов).':
        ' · BOTH format: UQ and EQ of one key are checked in one pass (2x the addresses).',
    'Неверное сообщение результата: ': 'Malformed result message: ',
    'Остановка GPU-поиска…': 'Stopping the GPU search…',
    'Останавливаю текущий процесс. Уже сохранённые результаты останутся в базе.':
        'Stopping the current process. Already saved results stay in the database.',
    'Ошибка формата адреса': 'Bad address format',
    'КРИТИЧЕСКАЯ ОШИБКА СОХРАНЕНИЯ: ': 'CRITICAL STORAGE ERROR: ',
    'Защита результатов': 'Result protection',
    'GPU: поиск активен': 'GPU: search is running',
    'Адресов проверено (UQ+EQ): ': 'Addresses checked (UQ+EQ): ',
    'Адресов проверено (UQ+EQ): —': 'Addresses checked (UQ+EQ): —',
    ' · адресов/с: ': ' · addresses/s: ',
    ' Вт': ' W',
    ' МБ': ' MB',
    'ОШИБКА ': 'ERROR ',
    'Ошибка — смотрите журнал': 'Error — see the log',
    'Ошибка проверки собранных ядер: ': 'Error while checking the built kernels: ',
    'Сборка завершена': 'Build finished',
    'Ошибка сборки: см. compile.log': 'Build failed: see compile.log',
    'Поиск остановлен': 'Search stopped',
    'Поиск завершён': 'Search finished',
    'Ошибка интерфейса: ': 'UI error: ',
    'Адрес скопирован в буфер обмена': 'Address copied to the clipboard',
    'Адрес': 'Address',
    'Выберите адрес в таблице.': 'Select an address in the table.',
    'Адрес не найден': 'Address not found',
    'Эта запись уже удалена из базы.': 'This record was already deleted from the database.',
    'Кошелёк TON — ': 'TON wallet — ',
    'Карточка найденного кошелька': 'Found wallet card',
    'Полный адрес TON (UQ):': 'Full TON address (UQ):',
    'Полный адрес TON (UQ/EQ, оба формата одного кошелька):':
        'Full TON address (UQ/EQ — both formats of the same wallet):',
    'Точное совпадение': 'Exact match',
    'Похожий адрес': 'Near address',
    'Рекорд': 'Record',
    'Найденный кошелёк': 'Found wallet',
    'Закрыть': 'Close',
    'Секретные слова': 'Secret words',
    'Показать секретную фразу': 'Show the secret phrase',
    '12 слов дают полный доступ к кошельку. Не показывайте их при демонстрации экрана и не отправляйте другим людям. Показать?':
        '12 words give full access to the wallet. Do not show them while sharing your screen and never send them to anyone. Show?',
    'Ошибка BIP39: ': 'BIP39 error: ',
    'Некорректная мнемоника': 'Invalid mnemonic',
    'Секретная фраза': 'Secret phrase',
    'Секретные слова — не передавать': 'Secret words — do not share',
    'Буфер обмена': 'Clipboard',
    'Секретные слова временно находятся в буфере обмена. Очистите его после сохранения.':
        'The secret words are temporarily in the clipboard. Clear it after saving.',
    'Копировать 12 слов': 'Copy 12 words',
    # ---- raw mode ----------------------------------------------------------
    'ТЕСТОВЫЙ РЕЖИМ БЕЗ BIP39. Генерируется голый 32-байтный приватный ключ: BIP39, PBKDF2 и SLIP-0010 не используются. 12 слов не существует — восстановить кошелёк можно только по приватному ключу; импорт по фразе в обычные TON-кошельки невозможен. Не храните здесь крупные суммы и не запускайте одновременно с поиском по 12 словам.':
        'TEST MODE WITHOUT BIP39. A bare 32-byte private key is generated: BIP39, PBKDF2 and SLIP-0010 are not used. '
        'There are no 12 words — the wallet can only be restored from the private key, and a phrase import into '
        'regular TON wallets is impossible. Do not keep large amounts here and do not run it together with the 12-word search.',
    'Ядро': 'Kernel',
    'raw_search.exe · Ed25519 + TON · без PBKDF2': 'raw_search.exe · Ed25519 + TON · no PBKDF2',
    'Позиция': 'Position',
    'НАЧАТЬ (без 12 слов)': 'START (no 12 words)',
    'Показать приватный ключ': 'Show private key',
    'Показать сохранённые': 'Show saved',
    'Удалить все (тест)…': 'Delete everything (test)…',
    'Готово к тесту. Каждый кандидат независимо проверяется в Node, затем ключ шифруется DPAPI.':
        'Ready to test. Every candidate is verified independently in Node, then the key is DPAPI-encrypted.',
    'Ключей/с': 'Keys/s',
    'Адресов/с (UQ+EQ)': 'Addresses/s (UQ+EQ)',
    'Найдено (тест)': 'Found (test)',
    'Тип': 'Type',
    'Совпало': 'Matched',
    'Журнал режима «без 12 слов»': 'Log of the "no 12 words" mode',
    'Режим без BIP39: PBKDF2 не выполняется, 2048 итераций отсутствуют.':
        'Mode without BIP39: PBKDF2 is not executed, the 2048 iterations are absent.',
    'Шаблон применён: {name}. Параметры можно изменить перед запуском.':
        'Template applied: {name}. You can change the parameters before starting.',
    'Остановите поиск по 12 словам: два поиска конкурируют за одну видеокарту.':
        'Stop the 12-word search first: two searches compete for one GPU.',
    'Остановите поиск или сборку перед удалением базы.':
        'Stop the search or build before deleting the database.',
    'Нет ядра': 'No kernel',
    'Не найден research\\raw_search.exe. Соберите его: BUILD_RAW.cmd.':
        'research\\raw_search.exe not found. Build it with BUILD_RAW.cmd.',
    'Запуск: BIP39 и PBKDF2 не используются, только Ed25519. Проверка каждого кандидата в Node обязательна.':
        'Starting: BIP39 and PBKDF2 are not used, only Ed25519. Every candidate must be verified in Node.',
    'Старт: тип={mode}, цель={target}, позиция={pos}, регистр={case}, порог={minimum}, похожие={near}, формат=BOTH':
        'Start: type={mode}, target={target}, position={pos}, case={case}, threshold={minimum}, near={near}, format=BOTH',
    'Остановка тестового поиска…': 'Stopping the test search…',
    'Останавливаю тестовый процесс; сохранённые ключи останутся в базе.':
        'Stopping the test process; saved keys stay in the database.',
    'Ошибка: ': 'Error: ',
    'Тестовый поиск остановлен': 'Test search stopped',
    'Тестовый поиск завершён': 'Test search finished',
    'формат адреса': 'address format',
    'формат приватного ключа': 'private key format',
    'метаданные': 'metadata',
    'Найден адрес: {address} ({kind}, {score})': 'Address found: {address} ({kind}, {score})',
    'Защита тестовых ключей': 'Test key protection',
    'Адрес скопирован: {address}': 'Address copied: {address}',
    'Приватный ключ': 'Private key',
    'Ключ не найден': 'Key not found',
    '32-байтный приватный ключ — единственный способ распоряжаться этим кошельком.\n12 слов не существует, восстановить его иначе нельзя.\nНе показывайте ключ при демонстрации экрана и не пересылайте его. Показать?':
        'A 32-byte private key is the only way to control this wallet.\nThere are no 12 words and no other way to restore it.\n'
        'Do not show the key while sharing your screen and never send it to anyone. Show?',
    'Приватный ключ — только для офлайн-копии': 'Private key — for an offline copy only',
    'Приватный ключ (32 байта, hex). Единственный способ восстановления:':
        'Private key (32 bytes, hex). The only way to restore this wallet:',
    'Ключ временно находится в буфере обмена. Очистите его после сохранения.':
        'The key is temporarily in the clipboard. Clear it after saving.',
    'Копировать ключ': 'Copy key',
    'Приватный ключ показан для {address}': 'Private key shown for {address}',
    'Экран очищен. Ключи остались в базе — вернуть их можно кнопкой «Показать сохранённые».':
        'Screen cleared. The keys stay in the database — bring them back with "Show saved".',
    'Экран очищен, записи в базе сохранены.': 'Screen cleared, the database records are kept.',
    'Загружено тестовых записей из базы: {total}.': 'Test records loaded from the database: {total}.',
    'Показаны сохранённые тестовые записи: {total}.': 'Saved test records shown: {total}.',
    'Остановите тестовый поиск перед удалением.': 'Stop the test search before deleting.',
    'Пусто': 'Empty',
    'Тестовая таблица пуста.': 'The test table is empty.',
    'Удаление тестовых ключей': 'Delete test keys',
    'Удалить {n} тестовых кошельков вместе с зашифрованными приватными ключами?\nВосстановить их будет невозможно.':
        'Delete {n} test wallets together with their encrypted private keys?\nThey cannot be restored.',
    'Удалено {n} тестовых записей. Действие необратимо.': 'Deleted {n} test records. This cannot be undone.',
    'Удалено {n} тестовых записей.': 'Deleted {n} test records.',
    'точный': 'exact',
    'похожий': 'near',
    'рекорд': 'record',
    'Ключей проверено': 'Keys checked',
    'Ожидаемое время': 'Expected time',
    'Начать поиск': 'Start search',
    'Шаблон применён: ': 'Template applied: ',
    'Шаблон применён: {name}. Параметры можно изменить перед поиском.':
        'Template applied: {name}. You can change the parameters before searching.',
    'Шаблон применён: {name}. Параметры можно изменить перед запуском.':
        'Template applied: {name}. You can change the parameters before starting.',
    'Выбран: {address}  |  Таблица закреплена; новые кошельки сохраняются. Обновление: «Показать сохранённые / обновить».':
        'Selected: {address}  |  Table pinned; new wallets are still saved. Refresh: "Show saved / refresh".',
    'Вы собираетесь навсегда удалить {count} записей, включая зашифрованные секреты.\nВосстановить их без ранее сохранённых 12 слов невозможно. Продолжить?':
        'You are about to permanently delete {count} records, including encrypted secrets.\n'
        'Without the previously saved 12 words they cannot be restored. Continue?',
    'Удалены {count} записей из базы. Действие необратимо.':
        'Deleted {count} records from the database. This cannot be undone.',
    '{kind_text}  •  результат: {score}  •  {utc}': '{kind_text}  •  result: {score}  •  {utc}',
    'Запуск {kernel} · формат BOTH: UQ и EQ одного ключа проверяются за один проход (2x к числу адресов).':
        'Starting {kernel} · BOTH format: UQ and EQ of one key are checked in one pass (2x the addresses).',
    'Адресов проверено (UQ+EQ): {checked} · адресов/с: {speed}':
        'Addresses checked (UQ+EQ): {checked} · addresses/s: {speed}',
    'Старт: тип={mode}, цель={target}, позиция={pos}, регистр={case}, порог={minimum}, похожие={near}, формат=BOTH':
        'Start: type={mode}, target={target}, position={pos}, case={case}, threshold={minimum}, near={near}, format=BOTH',
    'English': 'English',
}

STATE = {'lang': 'en'}


# --------------------------------------------------------------- persistence
def load():
    try:
        data = json.loads(SETTINGS.read_text(encoding='utf-8'))
        lang = data.get('language', 'en')
    except (OSError, ValueError):
        lang = 'en'
    STATE['lang'] = lang if lang in LANGUAGES else 'en'
    return STATE['lang']


def save():
    try:
        SETTINGS.write_text(json.dumps({'language': STATE['lang']}, indent=2), encoding='utf-8')
    except OSError:
        pass


def lang():
    return STATE['lang']


def set_lang(value):
    if value in LANGUAGES:
        STATE['lang'] = value
        save()


def other():
    return 'ru' if STATE['lang'] == 'en' else 'en'


# ------------------------------------------------------------------ rendering
def tr(ru, **fmt):
    """Render one message (Russian source) into the current language."""
    text = ru if STATE['lang'] == 'ru' else TABLE.get(ru, ru)
    if fmt:
        try:
            text = text.format(**fmt)
        except (KeyError, IndexError):
            pass
    return text


def tr_en(ru):
    """Always English, for internal parsing."""
    return TABLE.get(ru, ru)


def label(mapping, value):
    """Display label for a value of a RU-keyed mapping."""
    for ru, v in mapping.items():
        if v == value:
            return tr(ru)
    return str(value)


def value(mapping, shown):
    """Reverse of `label`: accept both the translated and the original label."""
    for ru, v in mapping.items():
        if tr(ru) == shown or ru == shown:
            return v
    return None


# ------------------------------------------------------- static widget script
def _iter_widgets(widget):
    for child in widget.winfo_children():
        yield child
        yield from _iter_widgets(child)


def apply_widgets(root):
    """Translate static widget texts once; reversible via the stored original."""
    for w in _iter_widgets(root):
        # plain text option
        try:
            text = w.cget('text')
        except tk.TclError:
            text = None
        if isinstance(text, str) and text:
            ru = getattr(w, '_ru_text', None)
            if ru is None:
                ru = text
                try:
                    w._ru_text = ru
                except Exception:
                    pass
            try:
                w.configure(text=tr(ru))
            except tk.TclError:
                pass
        # Treeview headings
        if w.winfo_class() == 'Treeview':
            cols = w.cget('columns')
            if isinstance(cols, str):
                cols = cols.split()
            store = getattr(w, '_ru_headings', None)
            if store is None:
                store = {}
                for c in cols:
                    try:
                        store[c] = w.heading(c).get('text', '')
                    except tk.TclError:
                        store[c] = ''
                try:
                    w._ru_headings = store
                except Exception:
                    pass
            for c, ru in store.items():
                if ru:
                    try:
                        w.heading(c, text=tr(ru))
                    except tk.TclError:
                        pass
        # Notebook tab labels
        if w.winfo_class() == 'TNotebook':
            store = getattr(w, '_ru_tabs', None)
            if store is None:
                store = {}
                for tab in w.tabs():
                    try:
                        store[tab] = w.tab(tab, 'text')
                    except tk.TclError:
                        pass
                try:
                    w._ru_tabs = store
                except Exception:
                    pass
            for tab, ru in store.items():
                if ru:
                    try:
                        w.tab(tab, text=tr(ru))
                    except tk.TclError:
                        pass
        # Combobox items + current selection
        if w.winfo_class() == 'TCombobox':
            vals = list(w.cget('values') or ())
            ru_vals = getattr(w, '_ru_values', None)
            if ru_vals is None:
                ru_vals = [str(v) for v in vals]
                try:
                    w._ru_values = ru_vals
                except Exception:
                    pass
            try:
                w.configure(values=[tr(v) for v in ru_vals])
            except tk.TclError:
                pass
            try:
                name = w.cget('textvariable')
                if name:
                    var = root.getvar(name)
                    if isinstance(var, str) and var:
                        ru = var
                        for orig in ru_vals:
                            if tr(orig) == var or orig == var:
                                ru = orig
                                break
                        root.setvar(name, tr(ru))
            except (tk.TclError, ValueError):
                pass
