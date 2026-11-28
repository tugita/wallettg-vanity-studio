"""Test tab: raw private-key search (no BIP39, no PBKDF2, no SLIP-0010).

The whole mode lives in its own top-level tab with its own settings, counters and
journal. Filters are at full parity with the BIP39 tab: exact text, structural
mask, single character, 26 record metrics, and near matches.
"""
from __future__ import annotations
import json, os, pathlib, re, subprocess, threading, time
import tkinter as tk
from tkinter import ttk, messagebox
from secure_store import encrypt_raw, decrypt_raw
import eta
import i18n

ROOT = pathlib.Path(__file__).resolve().parent
RAW_EXE = ROOT / 'research' / 'raw_search.exe'
RAW_RATE = 1400000  # measured keys/s of the raw-key kernel
RAW_MODES = {'Точный текст / окончание': 'pattern',
             'Маска структуры': 'mask',
             'Рекорды по символам': 'metric',
             'Нужный символ в любом месте': 'char'}
WARN_TEXT = ('ТЕСТОВЫЙ РЕЖИМ БЕЗ BIP39. Генерируется голый 32-байтный приватный ключ: '
             'BIP39, PBKDF2 и SLIP-0010 не используются. 12 слов не существует — восстановить кошелёк '
             'можно только по приватному ключу; импорт по фразе в обычные TON-кошельки невозможен. '
             'Не храните здесь крупные суммы и не запускайте одновременно с поиском по 12 словам.')


class RawTabMixin:
    # ---------------------------------------------------------------- setup
    def _raw_init(self):
        self.db.executescript('''CREATE TABLE IF NOT EXISTS raw_wallets (
            id INTEGER PRIMARY KEY AUTOINCREMENT, session INTEGER, utc TEXT,
            address TEXT NOT NULL UNIQUE, score INTEGER NOT NULL, protected_seed TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS raw_score_idx ON raw_wallets(score DESC,id DESC);''')
        cols = [r[1] for r in self.db.execute('PRAGMA table_info(raw_wallets)')]
        if 'kind' not in cols:
            self.db.execute('ALTER TABLE raw_wallets ADD COLUMN kind INTEGER NOT NULL DEFAULT 1')
        self.db.commit()
        self._closing = False
        self.raw_running = False
        self.raw_proc = None
        self.raw_worker = None
        self.raw_session = 0
        self._gen = getattr(self, '_gen', 0) + 1
        self.raw_checked = 0
        self.raw_speed = 0.0
        self.raw_after_id = 0

    @staticmethod
    def _app():
        import app as _m
        return _m

    # --------------------------------------------------------------- layout
    def _raw_layout(self, mainnb):
        a = self._app()
        page = ttk.Frame(mainnb, padding=10)
        mainnb.add(page, text='  Без 12 слов · приватный ключ  ')

        ttk.Label(page, text=i18n.tr(WARN_TEXT), foreground=a.WARNING, wraplength=1130,
                  justify='left').pack(anchor='w', pady=(0, 6))

        # ---- type + presets ----------------------------------------------
        row = ttk.Frame(page); row.pack(fill='x', pady=(0, 4))
        ttk.Label(row, text='Ядро').pack(side='left')
        ttk.Label(row, text='raw_search.exe · Ed25519 + TON · без PBKDF2',
                  style='Muted.TLabel').pack(side='left', padx=(6, 16))
        ttk.Label(row, text='Тип поиска').pack(side='left')
        self.raw_mode = tk.StringVar(value=list(RAW_MODES)[0])
        self.raw_mode_box = ttk.Combobox(row, textvariable=self.raw_mode, values=list(RAW_MODES),
                                         state='readonly', width=27)
        self.raw_mode_box.pack(side='left', padx=(6, 0))
        self.raw_mode_box.bind('<<ComboboxSelected>>', lambda e: self._raw_mode_ui())

        rowp = ttk.Frame(page); rowp.pack(fill='x', pady=(0, 4))
        ttk.Label(rowp, text='Готовые шаблоны').pack(side='left')
        self.raw_preset = tk.StringVar(value='Выберите готовый шаблон…')
        preset_box = ttk.Combobox(rowp, textvariable=self.raw_preset, values=list(a.PRESETS),
                                  state='readonly', width=52)
        preset_box.pack(side='left', padx=(6, 12))
        preset_box.bind('<<ComboboxSelected>>', lambda e: self._raw_apply_preset())
        ttk.Label(rowp, text='Можно изменить после выбора', style='Muted.TLabel').pack(side='left')

        # ---- filter fields, one frame per mode ---------------------------
        self.raw_pattern = tk.StringVar(value='TUGITA')
        self.raw_similar = tk.IntVar(value=3)
        self.raw_near_on = tk.BooleanVar(value=False)
        self.raw_metric = tk.StringVar(value=list(a.METRICS)[0])
        self.raw_minimum = tk.IntVar(value=0)

        self.raw_f_pattern = ttk.Frame(page)
        ttk.Label(self.raw_f_pattern, text='Искомые символы').pack(side='left')
        self._input(self.raw_f_pattern, self.raw_pattern, width=20).pack(side='left', padx=(8, 14))
        ttk.Checkbutton(self.raw_f_pattern, text='Искать похожие',
                        variable=self.raw_near_on).pack(side='left')
        ttk.Label(self.raw_f_pattern, text='Минимум совпавших позиций').pack(side='left', padx=(12, 6))
        self._spin(self.raw_f_pattern, self.raw_similar, 1, 12, width=4).pack(side='left')

        self.raw_f_maskhint = ttk.Frame(page)
        ttk.Label(self.raw_f_maskhint, text=a.MASK_HINT, style='Muted.TLabel').pack(side='left')

        self.raw_f_char = ttk.Frame(page)
        ttk.Label(self.raw_f_char, text='Искомый символ').pack(side='left')
        self._input(self.raw_f_char, self.raw_pattern, width=5).pack(side='left', padx=(8, 16))
        ttk.Label(self.raw_f_char, text='Сколько раз (0 = только рекорды)').pack(side='left')
        self._spin(self.raw_f_char, self.raw_minimum, 0, 46, width=4).pack(side='left', padx=(8, 0))

        self.raw_f_metric = ttk.Frame(page)
        ttk.Label(self.raw_f_metric, text='Какой рекорд искать').pack(side='left')
        ttk.Combobox(self.raw_f_metric, textvariable=self.raw_metric, values=list(a.METRICS),
                     state='readonly', width=50).pack(side='left', padx=(8, 14))
        ttk.Label(self.raw_f_metric, text='Минимум (0 = каждый новый рекорд)').pack(side='left')
        self._spin(self.raw_f_metric, self.raw_minimum, 0, 46, width=4).pack(side='left', padx=(8, 0))

        row3 = ttk.Frame(page); row3.pack(fill='x', pady=(0, 6))
        ttk.Label(row3, text='Позиция').pack(side='left')
        self.raw_position = tk.StringVar(value='В конце')
        self.raw_pos_box = ttk.Combobox(row3, textvariable=self.raw_position, values=list(a.POSITIONS),
                                        state='readonly', width=18)
        self.raw_pos_box.pack(side='left', padx=(6, 16))
        ttk.Label(row3, text='Регистр').pack(side='left')
        self.raw_case = tk.StringVar(value='Точный регистр')
        self.raw_case_box = ttk.Combobox(row3, textvariable=self.raw_case, values=list(a.CASES),
                                         state='readonly', width=30)
        self.raw_case_box.pack(side='left', padx=(6, 0))
        self.raw_row3 = row3

        self.raw_eta_var = tk.StringVar(value='')
        ttk.Label(page, textvariable=self.raw_eta_var, foreground=a.ACCENT,
                  wraplength=1130).pack(fill='x', pady=(0, 4))

        # ---- buttons ------------------------------------------------------
        btns = ttk.Frame(page); btns.pack(fill='x', pady=(0, 5))
        self.raw_start_btn = self._button(btns, 'НАЧАТЬ (без 12 слов)', self._raw_start, accent=True)
        self.raw_start_btn.pack(side='left')
        self.raw_stop_btn = self._button(btns, 'Остановить', self._raw_stop, state='disabled')
        self.raw_stop_btn.pack(side='left', padx=8)
        self._button(btns, 'Копировать адрес', self._raw_copy).pack(side='left', padx=7)
        self._button(btns, 'Показать приватный ключ', self._raw_show_key).pack(side='left', padx=7)
        self._button(btns, 'Очистить экран', self._raw_clear).pack(side='left', padx=7)
        self._button(btns, 'Показать сохранённые', self._raw_show_saved).pack(side='left', padx=7)
        self._button(btns, 'Удалить все (тест)…', self._raw_delete_all).pack(side='left', padx=7)

        self.raw_status = tk.StringVar(value=i18n.tr('Готово к тесту. Каждый кандидат независимо '
                                             'проверяется в Node, затем ключ шифруется DPAPI.'))
        ttk.Label(page, textvariable=self.raw_status, foreground=a.ACCENT,
                  wraplength=1130).pack(anchor='w', pady=(0, 4))

        # ---- own counters --------------------------------------------------
        st = ttk.Frame(page); st.pack(fill='x', pady=(0, 5))
        self.raw_checked_var = tk.StringVar(value='—')
        self.raw_speed_var = tk.StringVar(value='—')
        self.raw_addr_speed_var = tk.StringVar(value='—')
        self.raw_hits_var = tk.StringVar(value='0')
        tiles = [('Ключей проверено', self.raw_checked_var), ('Ключей/с', self.raw_speed_var),
                 ('Адресов/с (UQ+EQ)', self.raw_addr_speed_var), ('Нагрузка GPU', self.stvars['gpu']),
                 ('GPU °C', self.stvars['temp']), ('Мощность', self.stvars['power']),
                 ('VRAM', self.stvars['mem']), ('SM MHz', self.stvars['clock']),
                 ('Найдено (тест)', self.raw_hits_var)]
        for label, var in tiles:
            tile = ttk.Frame(st, style='Panel.TFrame', padding=6)
            tile.pack(side='left', expand=True, fill='x', padx=2)
            ttk.Label(tile, text=label, font=('Segoe UI', 8), style='Panel.TLabel').pack()
            ttk.Label(tile, textvariable=var, font=('Segoe UI Semibold', 12), foreground=a.ACCENT,
                      background=a.PANEL).pack(pady=(2, 0))

        # ---- results table -------------------------------------------------
        wrap = ttk.Frame(page); wrap.pack(fill='both', expand=True, pady=(0, 4))
        self.raw_tree = ttk.Treeview(wrap, columns=('address', 'kind', 'score', 'utc'),
                                     show='headings', selectmode='browse')
        for c, head, w in (('address', 'Адрес TON (UQ или EQ)', 660),
                           ('kind', 'Тип', 110), ('score', 'Совпало', 90), ('utc', 'Время', 180)):
            self.raw_tree.heading(c, text=head)
            self.raw_tree.column(c, width=w, stretch=(c == 'address'))
        ys = ttk.Scrollbar(wrap, orient='vertical', command=self.raw_tree.yview)
        self.raw_tree.configure(yscrollcommand=ys.set)
        self.raw_tree.pack(side='left', fill='both', expand=True)
        ys.pack(side='right', fill='y')
        self.raw_tree.bind('<Double-1>', lambda e: self._raw_show_key())

        # ---- own journal ----------------------------------------------------
        ttk.Label(page, text='Журнал режима «без 12 слов»', style='Muted.TLabel'
                  ).pack(anchor='w', pady=(2, 2))
        self.raw_log_text = tk.Text(page, height=5, bg='#0a111c', fg='#b8d7ea',
                                    font=('Consolas', 9), relief='flat', state='disabled', wrap='word')
        self.raw_log_text.pack(fill='x', pady=(0, 2))
        self._raw_log('Режим без BIP39: PBKDF2 не выполняется, 2048 итераций отсутствуют.')
        for v in (self.raw_mode, self.raw_pattern, self.raw_position, self.raw_case,
                  self.raw_similar, self.raw_near_on, self.raw_minimum, self.raw_metric):
            v.trace_add('write', lambda *_: self._raw_update_eta())
        self._raw_mode_ui()
        self._raw_populate()

    def _raw_mode_ui(self):
        """Show only the filter fields that belong to the selected search type."""
        a = self._app()
        mode = i18n.value(RAW_MODES, self.raw_mode.get())
        for f in (self.raw_f_pattern, self.raw_f_maskhint, self.raw_f_char, self.raw_f_metric):
            f.pack_forget()
        if mode in ('pattern', 'mask'):
            self.raw_f_pattern.pack(fill='x', pady=(0, 4), before=self.raw_row3)
            if mode == 'mask':
                self.raw_f_maskhint.pack(fill='x', pady=(0, 4), before=self.raw_row3)
            self.raw_pos_box.configure(state='readonly')
            self.raw_case_box.configure(state='disabled' if mode == 'mask' else 'readonly')
        elif mode == 'char':
            self.raw_f_char.pack(fill='x', pady=(0, 4), before=self.raw_row3)
            self.raw_pos_box.configure(state='disabled')
            self.raw_case_box.configure(state='readonly')
        else:
            self.raw_f_metric.pack(fill='x', pady=(0, 4), before=self.raw_row3)
            self.raw_pos_box.configure(state='disabled')
            self.raw_case_box.configure(state='disabled')
        self._raw_update_eta()

    def _raw_update_eta(self):
        try:
            mode = i18n.value(RAW_MODES, self.raw_mode.get())
            near = int(self.raw_similar.get()) if (mode in ('pattern', 'mask')
                                                     and self.raw_near_on.get()) else 0
            rate = self.raw_speed if (self.raw_speed and self.raw_speed > 0) else RAW_RATE
            self.raw_eta_var.set(eta.text_for(
                mode, rate, pattern=self.raw_pattern.get().strip(),
                position=i18n.value(self._app().POSITIONS, self.raw_position.get()),
                case=i18n.value(self._app().CASES, self.raw_case.get()), near_min=near,
                minimum=int(self.raw_minimum.get()),
                metric_name=i18n.value(self._app().METRICS, self.raw_metric.get()), both=True,
                lang=i18n.lang()))
        except (ValueError, tk.TclError, KeyError):
            self.raw_eta_var.set('')

    def _raw_apply_preset(self):
        a = self._app()
        data = i18n.value(a.PRESETS, self.raw_preset.get())
        if not data:
            return
        mode, template, position, reg = data
        self.raw_mode.set(i18n.label(RAW_MODES, mode))
        self.raw_position.set(i18n.label(a.POSITIONS, position))
        self.raw_case.set(i18n.label(a.CASES, reg))
        if mode == 'metric':
            self.raw_metric.set(i18n.label(a.METRICS, template))
            self.raw_minimum.set(0)
        else:
            self.raw_pattern.set(template)
            if mode == 'char':
                self.raw_minimum.set(0)
        self.raw_near_on.set(False)
        if mode in ('pattern', 'mask'):
            self.raw_similar.set(max(1, min(12, sum(c != '?' for c in template) - 1)))
        self._raw_mode_ui()
        self.raw_status.set(i18n.tr('Шаблон применён: {name}. Параметры можно изменить перед запуском.',
                                    name=self.raw_preset.get()))

    def _raw_log(self, msg):
        try:
            self.raw_log_text.configure(state='normal')
            self.raw_log_text.insert('end', f'{time.strftime("%H:%M:%S")} {msg[:220]}\n')
            self.raw_log_text.see('end')
            if int(self.raw_log_text.index('end-1c').split('.')[0]) > 400:
                self.raw_log_text.delete('1.0', '200.0')
            self.raw_log_text.configure(state='disabled')
        except Exception:
            pass

    # -------------------------------------------------------------- control
    def _raw_start(self):
        a = self._app()
        if getattr(self, 'running', False) or getattr(self, 'building', False):
            messagebox.showwarning(i18n.tr('Поиск активен'),
                                   i18n.tr('Остановите поиск по 12 словам: два поиска конкурируют за одну видеокарту.'))
            return
        if self.raw_running:
            return
        mode = i18n.value(RAW_MODES, self.raw_mode.get())
        p = self.raw_pattern.get().strip()
        near, minimum, metric = 0, 0, 'digits'
        try:
            if mode in ('pattern', 'mask'):
                if mode == 'pattern' and not re.fullmatch('[A-Za-z0-9_-]{1,12}', p):
                    raise ValueError(i18n.tr('Введите 1–12 символов Base64url: A–Z, a–z, 0–9, - и _.'))
                if mode == 'mask' and (not re.fullmatch(r'[Aa9_?\-]{1,12}', p) or p.count('?') == len(p)):
                    raise ValueError(i18n.tr('Маска: 1–12 знаков A, a, 9, -, _, ? и хотя бы одно ограничение.'))
                max_similar = sum(c != '?' for c in p) if mode == 'mask' else len(p)
                near = int(self.raw_similar.get()) if self.raw_near_on.get() else 0
                near = max(0, min(near, max_similar))
            elif mode == 'char':
                if not re.fullmatch(r'[A-Za-z0-9_-]', p):
                    raise ValueError(i18n.tr('Введите ровно ОДИН символ A–Z, a–z, 0–9, - или _.'))
                minimum = int(self.raw_minimum.get())
            else:
                metric = i18n.value(a.METRICS, self.raw_metric.get())
                minimum = int(self.raw_minimum.get())
            if not 0 <= minimum <= 46:
                raise ValueError(i18n.tr('Порог должен быть от 0 до 46.'))
        except (ValueError, tk.TclError) as e:
            messagebox.showerror(i18n.tr('Настройки'), str(e))
            return
        if not RAW_EXE.is_file():
            messagebox.showerror(i18n.tr('Нет ядра'), i18n.tr('Не найден research\\raw_search.exe. Соберите его: BUILD_RAW.cmd.'))
            return
        args = ['node', str(ROOT / 'baseline' / 'raw_verify.mjs'), '--exe', str(RAW_EXE),
                '--search-mode', mode, '--pattern', p,
                '--position', i18n.value(a.POSITIONS, self.raw_position.get()),
                '--case', i18n.value(a.CASES, self.raw_case.get()), '--format', 'BOTH',
                '--metric', metric, '--minimum', str(minimum), '--near-min', str(near),
                '--keys', '9000000000000000']
        self.raw_running = True
        self.raw_session = int(time.time())
        self.raw_checked = 0
        self.raw_speed = 0.0
        self.raw_checked_var.set('0')
        self.raw_speed_var.set('0')
        self.raw_addr_speed_var.set('0')
        self.raw_start_btn.configure(state='disabled')
        self.raw_stop_btn.configure(state='normal')
        self.raw_status.set(i18n.tr('Запуск: BIP39 и PBKDF2 не используются, только Ed25519. '
                                    'Проверка каждого кандидата в Node обязательна.'))
        target = metric if mode == 'metric' else p
        self._raw_log(i18n.tr('Старт: тип={mode}, цель={target}, позиция={pos}, '
                              'регистр={case}, порог={minimum}, похожие={near}, формат=BOTH',
                              mode=mode, target=target, pos=self.raw_position.get(),
                              case=self.raw_case.get(), minimum=minimum, near=near))
        self.raw_worker = threading.Thread(target=self._raw_process, args=(args,), daemon=True)
        self.raw_worker.start()

    def _raw_stop(self):
        self.raw_running = False
        p = self.raw_proc
        if not p or p.poll() is not None:
            return
        self.raw_status.set(i18n.tr('Остановка тестового поиска…'))
        self._raw_log(i18n.tr('Останавливаю тестовый процесс; сохранённые ключи останутся в базе.'))

        def kill():
            if os.name == 'nt':
                subprocess.run(['taskkill', '/T', '/F', '/PID', str(p.pid)],
                               capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
            else:
                p.terminate()
        threading.Thread(target=kill, daemon=True).start()

    def _raw_process(self, args):
        try:
            flags = (subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP) if os.name == 'nt' else 0
            proc = subprocess.Popen(args, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    encoding='utf-8', errors='replace', bufsize=1, creationflags=flags)
            self.raw_proc = proc
            for line in proc.stdout:
                line = line.strip()
                if line.startswith('[VERIFIED_EVENT] '):
                    try:
                        self.q.put(('raw_event', json.loads(line[len('[VERIFIED_EVENT] '):])))
                    except ValueError as e:
                        self.q.put(('raw_log', i18n.tr('Неверное сообщение результата: ') + str(e)))
                elif line.startswith('[PROGRESS]'):
                    m = re.search(r'keys=(\d+)/\d+.*?speed=([\d.]+)', line)
                    if m:
                        self.q.put(('raw_progress', (int(m.group(1)), float(m.group(2)))))
                elif line.startswith(('[RAW_SELFTEST', '[START]', '[TOTAL]', '[FINISHED]',
                                      '[FAIL]', '[ERROR]')):
                    self.q.put(('raw_log', line))
            rc = proc.wait()
            self.q.put(('raw_done', rc))
        except Exception as e:
            self.q.put(('raw_log', f'raw: {type(e).__name__}: {e}'))
            self.q.put(('raw_done', -1))

    # ------------------------------------------------------------ queue side
    def _raw_poll(self, kind, data):
        if kind == 'raw_log':
            self._raw_log(data)
            if '[RAW_SELFTEST PASSED]' in data:
                self.raw_status.set(data)
            elif '[FAIL]' in data or '[ERROR]' in data:
                self.raw_status.set(i18n.tr('Ошибка: ') + data[:200])
            elif data.startswith(('[TOTAL]', '[FINISHED]')):
                self.raw_status.set(data[:200])
        elif kind == 'raw_progress':
            self.raw_checked, self.raw_speed = data
            self.raw_checked_var.set(f'{self.raw_checked:,}'.replace(',', ' '))
            self.raw_speed_var.set(f'{self.raw_speed:,.0f}'.replace(',', ' '))
            self.raw_addr_speed_var.set(f'{self.raw_speed * 2:,.0f}'.replace(',', ' '))
            self._raw_update_eta()
        elif kind == 'raw_event':
            self._raw_event(data)
        elif kind == 'raw_done':
            self.raw_running = False
            self.raw_proc = None
            self.raw_start_btn.configure(state='normal')
            self.raw_stop_btn.configure(state='disabled')
            self.raw_status.set(i18n.tr('Тестовый поиск остановлен') if data else i18n.tr('Тестовый поиск завершён'))
            self._raw_log(i18n.tr('Тестовый поиск остановлен') if data else i18n.tr('Тестовый поиск завершён'))
            self._raw_populate()

    def _raw_event(self, d):
        try:
            address = d['address']
            seed = d['seed']
            score = int(d['score'])
            kind = int(d['kind'])
            if not re.fullmatch(r'[EU]Q[A-Za-z0-9_-]{46}', address):
                raise ValueError(i18n.tr('формат адреса'))
            if not re.fullmatch(r'[0-9a-f]{64}', seed):
                raise ValueError(i18n.tr('формат приватного ключа'))
            if not 0 <= score <= 46 or kind not in (1, 2, 3):
                raise ValueError(i18n.tr('метаданные'))
            cipher = encrypt_raw(seed)
            inserted = self.db.execute(
                'INSERT OR IGNORE INTO raw_wallets(session,utc,address,score,protected_seed,kind) '
                'VALUES(?,?,?,?,?,?)',
                (self.raw_session, d['utc'], address, score, cipher, kind)).rowcount
            if kind == 2 and inserted:
                # Keep the 500 best near matches, exactly like the BIP39 tab.
                self.db.execute('DELETE FROM raw_wallets WHERE kind=2 AND id NOT IN '
                                '(SELECT id FROM raw_wallets WHERE kind=2 ORDER BY score DESC,id DESC LIMIT 500)')
            self.db.commit()
            if inserted:
                self._raw_log(i18n.tr('Найден адрес: {address} ({kind}, {score})', address=address,
                                      kind=i18n.tr(_KIND_TEXT.get(kind, '?')), score=score))
                self._raw_populate()
        except Exception as e:
            self._raw_log(i18n.tr('КРИТИЧЕСКАЯ ОШИБКА СОХРАНЕНИЯ: ') + str(e))
            self.raw_status.set(i18n.tr('КРИТИЧЕСКАЯ ОШИБКА СОХРАНЕНИЯ: ') + str(e))
            self._raw_stop()
            messagebox.showerror(i18n.tr('Защита тестовых ключей'), str(e))

    # ---------------------------------------------------------------- table
    def _raw_populate(self):
        rows = self.db.execute(
            'SELECT id,address,score,utc,kind FROM raw_wallets WHERE id>? '
            'ORDER BY score DESC,id DESC LIMIT 300', (self.raw_after_id,)).fetchall()
        wanted = {str(r[0]) for r in rows}
        selected = set(self.raw_tree.selection())
        for iid in self.raw_tree.get_children():
            if iid not in wanted and iid not in selected:
                self.raw_tree.delete(iid)
        for wid, addr, score, utc, kind in rows:
            iid = str(wid)
            values = (addr, i18n.tr(_KIND_TEXT.get(kind, '—')), score, utc.replace('T', ' ')[:19])
            if self.raw_tree.exists(iid):
                self.raw_tree.item(iid, values=values)
            else:
                self.raw_tree.insert('', 'end', iid=iid, values=values)
        total = self.db.execute('SELECT count(*) FROM raw_wallets').fetchone()[0]
        self.raw_hits_var.set(str(total))

    def _raw_selected(self):
        sel = self.raw_tree.selection()
        return int(sel[0]) if sel else None

    def _raw_copy(self):
        wid = self._raw_selected()
        if wid is None:
            messagebox.showinfo(i18n.tr('Адрес'), i18n.tr('Выберите адрес в таблице.'))
            return
        row = self.db.execute('SELECT address FROM raw_wallets WHERE id=?', (wid,)).fetchone()
        if row:
            self.root.clipboard_clear()
            self.root.clipboard_append(row[0])
            self.root.update_idletasks()
            self.raw_status.set(i18n.tr('Адрес скопирован в буфер обмена'))
            self._raw_log(i18n.tr('Адрес скопирован: {address}', address=row[0]))

    def _raw_show_key(self, wid=None, event=None):
        if wid is None:
            wid = self._raw_selected()
        if wid is None:
            messagebox.showinfo(i18n.tr('Приватный ключ'), i18n.tr('Выберите адрес в таблице.'))
            return
        row = self.db.execute('SELECT address,protected_seed FROM raw_wallets WHERE id=?',
                              (wid,)).fetchone()
        if not row:
            messagebox.showwarning(i18n.tr('Ключ не найден'), i18n.tr('Эта запись уже удалена из базы.'))
            return
        address, cipher = row
        if not messagebox.askyesno(
                i18n.tr('Показать приватный ключ'),
                i18n.tr('32-байтный приватный ключ — единственный способ распоряжаться этим кошельком.\n'
                        '12 слов не существует, восстановить его иначе нельзя.\n'
                        'Не показывайте ключ при демонстрации экрана и не пересылайте его. Показать?')):
            return
        try:
            seed = decrypt_raw(cipher)
        except Exception as e:
            messagebox.showerror(i18n.tr('Приватный ключ'), str(e))
            return
        a = self._app()
        top = tk.Toplevel(self.root)
        top.title(i18n.tr('Приватный ключ — только для офлайн-копии'))
        top.configure(bg=a.BG)
        top.geometry('820x250')
        top.transient(self.root)
        ttk.Label(top, text=address, foreground=a.ACCENT).pack(pady=(16, 4))
        ttk.Label(top, text=i18n.tr('Приватный ключ (32 байта, hex). Единственный способ восстановления:'),
                  style='Muted.TLabel').pack(anchor='w', padx=20)
        var = tk.StringVar(value=seed)
        entry = self._input(top, var, width=72)
        entry.configure(state='readonly', readonlybackground=a.INPUT_BG)
        entry.pack(padx=20, pady=10, ipady=4)

        def copy():
            top.clipboard_clear()
            top.clipboard_append(seed)
            messagebox.showwarning(i18n.tr('Буфер обмена'),
                                   i18n.tr('Ключ временно находится в буфере обмена. Очистите его после сохранения.'))
        self._button(top, i18n.tr('Копировать ключ'), copy).pack(pady=6)
        self._raw_log(i18n.tr('Приватный ключ показан для {address}', address=address))

    def _raw_clear(self):
        self.raw_after_id = self.db.execute('SELECT COALESCE(MAX(id),0) FROM raw_wallets').fetchone()[0]
        self.raw_tree.selection_remove(*self.raw_tree.selection())
        for iid in self.raw_tree.get_children():
            self.raw_tree.delete(iid)
        self.raw_checked_var.set('0')
        self.raw_speed_var.set('0')
        self.raw_addr_speed_var.set('0')
        self.raw_status.set(i18n.tr('Экран очищен. Ключи остались в базе — вернуть их можно кнопкой «Показать сохранённые».'))
        self._raw_log(i18n.tr('Экран очищен, записи в базе сохранены.'))

    def _raw_show_saved(self):
        self.raw_after_id = 0
        self.raw_tree.selection_remove(*self.raw_tree.selection())
        self._raw_populate()
        total = self.db.execute('SELECT count(*) FROM raw_wallets').fetchone()[0]
        self.raw_status.set(i18n.tr('Загружено тестовых записей из базы: {total}.', total=total))
        self._raw_log(i18n.tr('Показаны сохранённые тестовые записи: {total}.', total=total))

    def _raw_delete_all(self):
        if self.raw_running:
            messagebox.showwarning(i18n.tr('Поиск активен'), i18n.tr('Остановите тестовый поиск перед удалением.'))
            return
        n = self.db.execute('SELECT count(*) FROM raw_wallets').fetchone()[0]
        if not n:
            messagebox.showinfo(i18n.tr('Пусто'), i18n.tr('Тестовая таблица пуста.'))
            return
        if not messagebox.askyesno(
                i18n.tr('Удаление тестовых ключей'),
                i18n.tr('Удалить {n} тестовых кошельков вместе с зашифрованными приватными ключами?\n'
                        'Восстановить их будет невозможно.', n=n), icon='warning'):
            return
        with self.db:
            self.db.execute('DELETE FROM raw_wallets')
        self.raw_after_id = 0
        self.raw_tree.delete(*self.raw_tree.get_children())
        self.raw_hits_var.set('0')
        self.raw_status.set(i18n.tr('Удалено {n} тестовых записей. Действие необратимо.', n=n))
        self._raw_log(i18n.tr('Удалено {n} тестовых записей.', n=n))


_KIND_TEXT = {1: 'точный', 2: 'похожий', 3: 'рекорд'}
