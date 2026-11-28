"""WalletTg Vanity Studio: a Windows Tkinter application with GPU CUDA backend."""
from __future__ import annotations
import json, os, pathlib, queue, re, sqlite3, subprocess, sys, threading, time, hashlib
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog
from secure_store import encrypt, decrypt
from raw_tab import RawTabMixin
import eta
import i18n

i18n.load()
ROOT=pathlib.Path(__file__).resolve().parent
DB=ROOT/'results'/'wallets_dpapi.sqlite3'
BASE=ROOT/'baseline'
TWO=('v211_lop3_ch','v211_trimmed64_lop3_ch')
BASE_RATE=240000  # keys/s used for the waiting-time estimate before a real measurement
# BOTH format: every key is checked as one UQ and one EQ address.
ADDR_FACTOR=2
LABELS={'v211_lop3_ch':'LOP3 CH - быстрый контроль',
        'v211_trimmed64_lop3_ch':'Trimmed64 + LOP3 CH - лучший результат на 20M'}
MODES={'Точный текст / окончание':'pattern','Маска структуры':'mask','Рекорды по символам':'metric','Нужный символ в любом месте':'char'}
POSITIONS={'В конце':'suffix','В начале после UQ':'prefix','В любом месте':'any'}
CASES={'Точный регистр':'strict','Без учёта регистра':'insensitive','Только большие буквы в образце':'upper','Только маленькие буквы в образце':'lower'}
METRICS={
 'Больше всего цифр':'digits','Больше всего строчных букв':'lower','Больше всего заглавных букв':'upper',
 'Больше всего знаков - и _ вместе':'symbols','Больше всего дефисов -':'dashes',
 'Больше всего подчёркиваний _':'underscores','Больше всего букв вообще':'letters',
 'Больше всего разных символов':'unique','Больше всего уникальных цифр':'unique_digits',
 'Самая длинная серия цифр':'digit_run','Самая длинная серия заглавных букв':'upper_run',
 'Самая длинная серия строчных букв':'lower_run','Самая длинная серия букв':'letter_run',
 'Самая длинная серия дефисов -':'dash_run','Самая длинная серия подчёркиваний _':'underscore_run',
 'Самая длинная серия знаков -/_':'symbol_run',
 'Максимум одинаковых символов':'repeated','Максимум одинаковых букв':'same_letters',
 'Максимум одинаковых букв (без учёта регистра)':'same_letters_fold',
 'Максимум одинаковых цифр':'same_digits','Максимум одинаковых знаков':'same_symbols',
 'Самая длинная серия одинаковых символов':'run','Больше всего соседних одинаковых пар':'adjacent_pairs',
 'Больше всего соседних одинаковых -/_':'symbol_pairs',
 'Больше всего чередований регистра':'case_alternations',
 'Больше всего чередований цифра/буква':'digit_letter_alternations'}
MASK_HINT='Маска: A = заглавная, a = строчная, 9 = цифра, - = дефис, _ = подчёркивание, ? = любой.'
# category, text/mask/metric, position, case; preset values are editable after applying.
PRESETS={
 'Текст · TUGITA в конце':('pattern','TUGITA','suffix','strict'),
 'Текст · tugita без регистра':('pattern','tugita','suffix','insensitive'),
 'Текст · 777777':('pattern','777777','suffix','strict'),
 'Текст · 000000':('pattern','000000','suffix','strict'),
 'Текст · 123456':('pattern','123456','suffix','strict'),
 'Текст · AAAAAA':('pattern','AAAAAA','suffix','strict'),
 'Текст · aaaaaa':('pattern','aaaaaa','suffix','strict'),
 'Текст · ------':('pattern','------','suffix','strict'),
 'Текст · ______':('pattern','______','suffix','strict'),
 'Маска · 8 цифр: 99999999':('mask','99999999','suffix','strict'),
 'Маска · 10 заглавных: AAAAAAAAAA':('mask','AAAAAAAAAA','suffix','strict'),
 'Маска · 10 строчных: aaaaaaaaaa':('mask','aaaaaaaaaa','suffix','strict'),
 'Маска · 4 заглавных + 4 цифры: AAAA9999':('mask','AAAA9999','suffix','strict'),
 'Маска · 4 строчных + 4 цифры: aaaa9999':('mask','aaaa9999','suffix','strict'),
 'Маска · чередование регистра: AaAaAaAaAa':('mask','AaAaAaAaAa','suffix','strict'),
 'Маска · буква/цифра: A9a9A9a9':('mask','A9a9A9a9','suffix','strict'),
 'Маска · дефисы по краям: -AA9999-':('mask','-AA9999-','suffix','strict'),
 'Маска · подчёркивания по краям: _aa9999_':('mask','_aa9999_','suffix','strict'),
 'Маска · 4 цифры, затем дефис: 9999-':('mask','9999-','suffix','strict'),
 'Маска · 4 цифры, затем _: 9999_':('mask','9999_','suffix','strict'),
 'Маска · разрыв в середине: AA??9999':('mask','AA??9999','suffix','strict'),
 'Символ · буква T в любом месте':('char','T','any','strict'),
 'Символ · буква t в любом месте':('char','t','any','strict'),
 'Символ · T или t в любом месте':('char','T','any','insensitive'),
 'Символ · знак - в любом месте':('char','-','any','strict'),
 'Символ · знак _ в любом месте':('char','_','any','strict'),
 'Символ · цифра 7 в любом месте':('char','7','any','strict'),
 'Символ · цифра 0 в любом месте':('char','0','any','strict'),
 'Рекорд · больше всего цифр':('metric','digits','suffix','strict'),
 'Рекорд · больше всего дефисов -':('metric','dashes','suffix','strict'),
 'Рекорд · больше всего подчёркиваний _':('metric','underscores','suffix','strict'),
 'Рекорд · самая длинная серия -':('metric','dash_run','suffix','strict'),
 'Рекорд · самая длинная серия _':('metric','underscore_run','suffix','strict'),
 'Рекорд · повторяющиеся буквы':('metric','same_letters_fold','suffix','strict'),
 'Рекорд · чередование регистра':('metric','case_alternations','suffix','strict'),
 'Рекорд · больше разных символов':('metric','unique','suffix','strict'),
 'Рекорд · серия цифр':('metric','digit_run','suffix','strict'),
}
BG='#0e1420';PANEL='#172334';INK='#e6eef8';MUTED='#a0b4cd';ACCENT='#3dd3c6';WARNING='#f5ba62'
INPUT_BG='#f2f7ff';INPUT_FG='#142339';INPUT_FOCUS='#63e0d2'

class Studio(RawTabMixin):
 def __init__(self,root):
  self.root=root;root.title('WalletTg Vanity Studio v22.0 - GPU · UQ+EQ (2x)');root.geometry('1260x790');root.minsize(1040,690)
  root.configure(bg=BG)
  self.q=queue.Queue();self.proc=None;self.worker=None;self.building=False;self.running=False;self.pending=False
  self.session=0;self.checked=0;self.speed=0.;self.exacts=0;self.nears=0;self.records=0;self.gpu_stop=threading.Event()
  # Visual clear is non-destructive. The cursor suppresses old SQLite rows until reloaded.
  self.display_after_id=0;self._results_dirty=False;self._last_refresh=0.0
  # A selected row must never disappear while new search hits are arriving.
  self._locked_tables=set();self._table_busy_until={'exact':0.0,'near':0.0}
  self._open_wallet_ids=set();self.list_notice=tk.StringVar(value=i18n.tr('Выберите кошелёк: список закрепится для просмотра.'))
  DB.parent.mkdir(exist_ok=True)
  self.db=sqlite3.connect(DB)
  self.db.execute('PRAGMA journal_mode=WAL')
  self.db.executescript('''CREATE TABLE IF NOT EXISTS wallets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,session INTEGER,utc TEXT,address TEXT NOT NULL,
    kind INTEGER NOT NULL,score INTEGER NOT NULL,ordinal TEXT,
    protected_entropy TEXT NOT NULL,UNIQUE(address,kind));
    CREATE INDEX IF NOT EXISTS score_idx ON wallets(kind,score DESC,id DESC);''')
  self.db.commit()
  self._raw_init()
  self._style();self._layout();self._populate();self._poll()
  root.protocol('WM_DELETE_WINDOW',self._close)
  threading.Thread(target=self._gpu_sampler,args=(self.gpu_stop,),daemon=True).start()

 def _style(self):
  s=ttk.Style(self.root);s.theme_use('clam')
  s.configure('.',background=BG,foreground=INK,font=('Segoe UI',10))
  s.configure('TFrame',background=BG);s.configure('Panel.TFrame',background=PANEL)
  s.configure('TLabel',background=BG,foreground=INK)
  s.configure('Muted.TLabel',background=BG,foreground=MUTED)
  s.configure('Panel.TLabel',background=PANEL,foreground=INK)
  # Light input surfaces against dark panels: visible text, selection and caret on Windows.
  s.configure('TCombobox',fieldbackground=INPUT_BG,background=INPUT_BG,foreground=INPUT_FG,
              selectbackground='#296f82',selectforeground='#ffffff',arrowcolor='#134353',padding=(5,5))
  s.map('TCombobox',fieldbackground=[('disabled','#c8d1de'),('readonly',INPUT_BG),('focus',INPUT_BG)],
        foreground=[('disabled','#596879'),('readonly',INPUT_FG),('focus',INPUT_FG)],
        selectbackground=[('readonly','#296f82')],selectforeground=[('readonly','#ffffff')],
        background=[('active','#d7f5f3'),('readonly',INPUT_BG)])
  s.configure('Studio.TEntry',fieldbackground=INPUT_BG,foreground=INPUT_FG,padding=(6,6),
              selectbackground='#296f82',selectforeground='#ffffff')
  s.map('Studio.TEntry',foreground=[('disabled','#596879'),('!disabled',INPUT_FG)],
        fieldbackground=[('disabled','#c8d1de'),('!disabled',INPUT_BG)])
  self.root.option_add('*TCombobox*Listbox.background',INPUT_BG)
  self.root.option_add('*TCombobox*Listbox.foreground',INPUT_FG)
  self.root.option_add('*TCombobox*Listbox.selectBackground','#296f82')
  self.root.option_add('*TCombobox*Listbox.selectForeground','#ffffff')
  s.configure('TButton',padding=(13,8),background='#243d54',foreground=INK)
  s.map('TButton',background=[('pressed','#4b718c'),('active','#34516d')],
        relief=[('pressed','sunken'),('!pressed','raised')],foreground=[('disabled','#8293a6'),('active','#ffffff')])
  s.configure('Accent.TButton',padding=(16,9),background='#087e79',foreground='white')
  s.map('Accent.TButton',background=[('pressed','#055c58'),('active','#11978d')],
        relief=[('pressed','sunken'),('!pressed','raised')])
  s.configure('TNotebook',background=BG,borderwidth=0)
  s.configure('TNotebook.Tab',padding=(18,9),background='#213348',foreground=INK)
  s.map('TNotebook.Tab',background=[('selected','#0a7779')])
  s.configure('Treeview',background='#162234',foreground=INK,fieldbackground='#162234',rowheight=29)
  s.map('Treeview',background=[('selected','#087e79')],foreground=[('selected','#ffffff')])
  s.configure('Treeview.Heading',background='#283e56',foreground=INK)

 def _button(self,parent,text,command,accent=False,**kwargs):
  """Native button for immediate hover/press feedback, reliable on Windows Tk themes."""
  idle='#087e79' if accent else '#29435a'
  hover='#119d92' if accent else '#3a5b76'
  b=tk.Button(parent,text=text,command=command,bg=idle,fg='#ffffff',
              activebackground='#056660' if accent else '#52718e',
              activeforeground='#ffffff',disabledforeground='#aab8c8',
              bd=1,relief='raised',overrelief='ridge',
              highlightbackground=INPUT_FOCUS,highlightcolor=INPUT_FOCUS,
              highlightthickness=1,cursor='hand2',font=('Segoe UI Semibold',10),
              padx=14,pady=9,takefocus=1,**kwargs)
  def on_enter(_):
   if str(b.cget('state'))=='normal':b.configure(bg=hover)
  def on_leave(_):b.configure(bg=idle)
  b.bind('<Enter>',on_enter);b.bind('<Leave>',on_leave)
  b.bind('<FocusIn>',on_enter);b.bind('<FocusOut>',on_leave)
  return b

 def _input(self,parent,variable,width=18):
  """Native text input: enforce visible foreground, background, caret and selection."""
  return tk.Entry(parent,textvariable=variable,width=width,bg=INPUT_BG,fg=INPUT_FG,
                  insertbackground=INPUT_FG,selectbackground='#296f82',
                  selectforeground='#ffffff',disabledbackground='#c8d1de',
                  disabledforeground='#596879',highlightbackground='#61788f',
                  highlightcolor=INPUT_FOCUS,highlightthickness=2,relief='flat',
                  font=('Segoe UI',11),bd=4)

 def _spin(self,parent,variable,start,stop,width=5):
  return tk.Spinbox(parent,from_=start,to=stop,textvariable=variable,width=width,
                    bg=INPUT_BG,fg=INPUT_FG,insertbackground=INPUT_FG,
                    selectbackground='#296f82',selectforeground='#ffffff',
                    buttonbackground='#d8e8f0',relief='flat',
                    highlightbackground='#61788f',highlightcolor=INPUT_FOCUS,
                    highlightthickness=2,font=('Segoe UI',11))

 def _layout(self):
  root=self.root
  self.mainnb=ttk.Notebook(root);self.mainnb.pack(fill='both',expand=True,padx=8,pady=(0,4))
  page=ttk.Frame(self.mainnb);self.mainnb.add(page,text='  С 12 словами · BIP39  ')
  title=ttk.Frame(page);title.pack(fill='x',padx=20,pady=(3,2))
  ttk.Label(title,text='WalletTg Vanity Studio',font=('Segoe UI Semibold',17),foreground=ACCENT).pack(side='left')
  self.lang_btn=self._button(title,'Русский' if i18n.lang()=='en' else 'English',self._switch_lang)
  self.lang_btn.pack(side='right',padx=(10,0))
  ttk.Label(title,text='TON · RTX CUDA · BIP39 2048 · WalletTrampoline',style='Muted.TLabel').pack(side='right')
  line=ttk.Frame(page,style='Panel.TFrame',padding=10);line.pack(fill='x',padx=20,pady=5)
  def field(parent,label,value,width=24):
   frame=ttk.Frame(parent,style='Panel.TFrame');frame.pack(side='left',padx=(0,14))
   ttk.Label(frame,text=label,style='Panel.TLabel').pack(anchor='w')
   widget=ttk.Combobox(frame,textvariable=value,width=width,values=[],state='readonly');widget.pack(pady=(3,0));return widget
  self.kernel=tk.StringVar(value=TWO[0]);self.mode=tk.StringVar(value=list(MODES)[0]);self.position=tk.StringVar(value='В конце');self.case=tk.StringVar(value='Точный регистр')
  self.kbox=field(line,'CUDA-ядро',self.kernel,29);self.kbox.configure(values=TWO)
  self.mbox=field(line,'Тип поиска',self.mode,24);self.mbox.configure(values=list(MODES));self.mbox.bind('<<ComboboxSelected>>',lambda e:self._mode_ui())
  self.pbox=field(line,'Позиция совпадения',self.position,20);self.pbox.configure(values=list(POSITIONS))
  self.cbox=field(line,'Регистр',self.case,32);self.cbox.configure(values=list(CASES))
  opts=ttk.Frame(page,style='Panel.TFrame',padding=(12,6));opts.pack(fill='x',padx=20,pady=(0,5))
  self.pattern=tk.StringVar(value='TUGITA');self.similar=tk.IntVar(value=3);self.near_on=tk.BooleanVar(value=True)
  self.metric=tk.StringVar(value=list(METRICS)[0]);self.minimum=tk.IntVar(value=0)
  self.presets=tk.StringVar(value='Выберите готовый шаблон…')
  presetrow=ttk.Frame(opts,style='Panel.TFrame');presetrow.pack(fill='x',pady=(0,9))
  ttk.Label(presetrow,text='Готовые шаблоны',style='Panel.TLabel').pack(side='left')
  self.presetbox=ttk.Combobox(presetrow,textvariable=self.presets,values=list(PRESETS),state='readonly',width=55)
  self.presetbox.pack(side='left',padx=(10,12))
  self.presetbox.bind('<<ComboboxSelected>>',lambda e:self._apply_preset())
  ttk.Label(presetrow,text='Можно изменить после выбора',style='Panel.TLabel').pack(side='left')
  self.pframe=ttk.Frame(opts,style='Panel.TFrame');self.pframe.pack(fill='x')
  ttk.Label(self.pframe,text='Искомые символы',style='Panel.TLabel').pack(side='left')
  self._input(self.pframe,self.pattern,width=21).pack(side='left',padx=9)
  ttk.Checkbutton(self.pframe,text='Искать похожие',variable=self.near_on).pack(side='left',padx=12)
  ttk.Label(self.pframe,text='Минимум совпавших позиций',style='Panel.TLabel').pack(side='left',padx=8)
  self._spin(self.pframe,self.similar,1,12,width=5).pack(side='left')
  self.cframe=ttk.Frame(opts,style='Panel.TFrame')
  ttk.Label(self.cframe,text='Искомый символ',style='Panel.TLabel').pack(side='left')
  self._input(self.cframe,self.pattern,width=5).pack(side='left',padx=(9,18))
  ttk.Label(self.cframe,text='Сколько раз (0 = новые рекорды)',style='Panel.TLabel').pack(side='left')
  self._spin(self.cframe,self.minimum,0,46,width=5).pack(side='left',padx=(8,14))
  ttk.Label(self.cframe,text='Поиск по всему адресу, кроме неизменяемого UQ',style='Panel.TLabel').pack(side='left')
  self.maskhelp=ttk.Label(opts,text=MASK_HINT,style='Panel.TLabel')
  self.eta_var=tk.StringVar(value='')
  self.eta_label=ttk.Label(opts,textvariable=self.eta_var,style='Panel.TLabel',wraplength=1150)
  self.mframe=ttk.Frame(opts,style='Panel.TFrame')
  ttk.Label(self.mframe,text='Какой рекорд искать',style='Panel.TLabel').pack(side='left')
  ttk.Combobox(self.mframe,textvariable=self.metric,values=list(METRICS),state='readonly',width=51).pack(side='left',padx=10)
  ttk.Label(self.mframe,text='Минимум (0 = каждый новый рекорд)',style='Panel.TLabel').pack(side='left',padx=10)
  self._spin(self.mframe,self.minimum,0,46,width=5).pack(side='left')
  controls=ttk.Frame(page);controls.pack(fill='x',padx=20,pady=4)
  self.start=self._button(controls,'НАЧАТЬ ПОИСК',self._start,accent=True);self.start.pack(side='left')
  self.stop=self._button(controls,'Остановить',self._stop,state='disabled');self.stop.pack(side='left',padx=8)
  self.build=self._button(controls,'Собрать оба CUDA-ядра',lambda:self._build(False));self.build.pack(side='left',padx=8)
  self._button(controls,'Открыть папку результатов',lambda:os.startfile(DB.parent) if os.name=='nt' else None).pack(side='left',padx=8)
  self.status=tk.StringVar(value=i18n.tr('Готов к работе. Для начала нужна сборка CUDA на этом компьютере.'))
  # Put status on its own row: long messages no longer overlap controls.
  self.statusrow=ttk.Frame(page);self.statusrow.pack(fill='x',padx=24,pady=(0,3))
  ttk.Label(self.statusrow,textvariable=self.status,foreground=ACCENT,wraplength=840).pack(side='left')
  stat=ttk.Frame(page);stat.pack(fill='x',padx=20,pady=(2,5))
  self.stvars={};labels=[('checked','Ключей проверено'),('speed','Кошельков/с'),('gpu','Нагрузка GPU'),('temp','GPU °C'),('power','Мощность'),('mem','VRAM'),('hits','Точные'),('near','Похожие'),('clock','SM MHz')]
  for name,label in labels:
   box=ttk.Frame(stat,style='Panel.TFrame',padding=7);box.pack(side='left',expand=True,fill='x',padx=3)
   ttk.Label(box,text=label,font=('Segoe UI',8),style='Panel.TLabel').pack()
   v=tk.StringVar(value='-');self.stvars[name]=v
   ttk.Label(box,textvariable=v,font=('Segoe UI Semibold',13),foreground=ACCENT,background=PANEL).pack(pady=(2,0))
  self.ratevar=tk.StringVar(value=i18n.tr('Адресов проверено (UQ+EQ): -'))
  ttk.Label(self.statusrow,textvariable=self.ratevar,foreground=ACCENT,
            font=('Segoe UI Semibold',10)).pack(side='right',padx=(12,0))
  foot=ttk.Frame(page);foot.pack(fill='x',padx=20,pady=(0,4))
  self._button(foot,'Копировать адрес',self._copy_address).pack(side='left')
  self._button(foot,'Посмотреть 12 слов',self._reveal).pack(side='left',padx=7)
  self._button(foot,'Очистить экран',self._clear_view).pack(side='left',padx=7)
  self._button(foot,'Показать сохранённые / обновить',self._show_saved).pack(side='left',padx=7)
  self._button(foot,'Удалить все из базы…',self._delete_all).pack(side='left',padx=7)

  ttk.Label(page,textvariable=self.list_notice,style='Muted.TLabel',wraplength=1150).pack(anchor='w',padx=24,pady=(0,4))
  nb=ttk.Notebook(page);nb.pack(fill='both',expand=True,padx=20,pady=(0,4));self.nb=nb
  self.trees={}
  for key,title in [('exact','Точные совпадения и рекорды'),('near','Похожие кошельки')]:
   tab=ttk.Frame(nb,padding=7);nb.add(tab,text=title)
   cols=('address','score','utc');tree=ttk.Treeview(tab,columns=cols,show='headings',selectmode='browse')
   for c,head,w in [('address','Адрес TON (UQ или EQ)',650),('score','Результат',140),('utc','Время',190)]:tree.heading(c,text=head);tree.column(c,width=w,stretch=c=='address')
   tree.pack(side='left',fill='both',expand=True);ys=ttk.Scrollbar(tab,orient='vertical',command=tree.yview);ys.pack(side='right',fill='y');tree.configure(yscrollcommand=ys.set)
   for seq in ('<ButtonPress-1>','<B1-Motion>','<MouseWheel>'):
    ys.bind(seq,lambda e,k=key:self._touch_table(k),add='+')
   tree.bind('<Double-1>',lambda e,k=key:self._view_selected(k,e))
   tree.bind('<<TreeviewSelect>>',lambda e,k=key:self._on_table_select(k))
   # Wait until a mouse press, scroll or keyboard navigation completes before updating.
   for seq in ('<ButtonPress-1>','<MouseWheel>','<Button-4>','<Button-5>','<KeyPress>'):
    tree.bind(seq,lambda e,k=key:self._touch_table(k),add='+')
   self.trees[key]=tree
  logtab=ttk.Frame(nb,padding=8);nb.add(logtab,text='Журнал')
  self.log=tk.Text(logtab,height=10,bg='#0a111c',fg='#b8d7ea',font=('Consolas',10),
                   relief='flat',state='disabled',wrap='word')
  self.log.pack(fill='both',expand=True)
  for _v in (self.mode,self.position,self.case,self.pattern,self.similar,self.near_on,
             self.minimum,self.metric):
   _v.trace_add('write',lambda *_:self._update_eta())
  self._mode_ui()
  self._raw_layout(self.mainnb)
  i18n.apply_widgets(self.root)

 def _switch_lang(self):
  i18n.set_lang(i18n.other())
  self._lang_rebuild()

 def _lang_rebuild(self):
  """Rebuild the window in the other language, keeping the database open."""
  self._closing=True
  try:self._raw_stop()
  except Exception:pass
  try:
   if self.proc and self.proc.poll() is None:self._stop()
  except Exception:pass
  try:self.db.commit();self.db.close()
  except Exception:pass
  for w in self.root.winfo_children():w.destroy()
  self.__init__(self.root)

 def _update_eta(self):
  try:
   mode=i18n.value(MODES,self.mode.get())
   near=int(self.similar.get()) if (mode in ('pattern','mask') and self.near_on.get()) else 0
   rate=self.speed if (self.speed and self.speed>0) else BASE_RATE
   self.eta_var.set(eta.text_for(mode,rate,pattern=self.pattern.get().strip(),
     position=i18n.value(POSITIONS,self.position.get()),case=i18n.value(CASES,self.case.get()),near_min=near,
     minimum=int(self.minimum.get()),metric_name=i18n.value(METRICS,self.metric.get()),both=True,
     lang=i18n.lang()))
  except (ValueError,tk.TclError):
   self.eta_var.set('')

 def _mode_ui(self):
  mode=i18n.value(MODES,self.mode.get())
  self.maskhelp.pack_forget()
  self.cframe.pack_forget()
  if mode=='char':
   self.pframe.pack_forget();self.mframe.pack_forget();self.cframe.pack(fill='x')
   self.pbox.configure(state='disabled');self.cbox.configure(state='readonly')
  elif mode=='metric':
   self.pframe.pack_forget();self.mframe.pack(fill='x')
   self.pbox.configure(state='disabled');self.cbox.configure(state='disabled')
  else:
   self.mframe.pack_forget();self.pframe.pack(fill='x')
   self.pbox.configure(state='readonly')
   self.cbox.configure(state='disabled' if mode=='mask' else 'readonly')
   if mode=='mask':self.maskhelp.pack(fill='x',pady=(6,0))
  self.eta_label.pack_forget();self.eta_label.pack(fill='x',pady=(4,0))
  self._update_eta()

 def _apply_preset(self):
  data=i18n.value(PRESETS,self.presets.get())
  if not data:return
  mode,template,position,reg=data
  self.mode.set(i18n.label(MODES,mode))
  self.position.set(i18n.label(POSITIONS,position))
  self.case.set(i18n.label(CASES,reg))
  if mode=='char':
   self.pattern.set(template)
   self.minimum.set(0)  # By default record only *improvements*, not millions of single hits.
   self.near_on.set(False)
  elif mode=='metric':
   self.metric.set(i18n.label(METRICS,template))
   self.minimum.set(0)
  else:
   self.pattern.set(template)
   # For broad category masks, automatic near matches flood the CPU verifier.
   self.near_on.set(False)
   self.similar.set(max(1,min(12,sum(c!='?' for c in template)-1)))
  self._mode_ui()
  self.status.set(i18n.tr('Шаблон применён: {name}. Параметры можно изменить перед поиском.',name=self.presets.get()))

 def _log(self,msg):
  # Reject raw private-key candidates and entropy/mnemonic from normal GUI logs.
  if any(x in msg for x in ('[CANDIDATE]','entropy=','mnemonic=')):return
  self.log.configure(state='normal');self.log.insert('end',f'{time.strftime("%H:%M:%S")} {msg[:230]}\n');self.log.see('end')
  if int(self.log.index('end-1c').split('.')[0])>180:self.log.delete('1.0','80.0')
  self.log.configure(state='disabled')

 def _touch_table(self,key):
  # Protect the mouse-down/mouse-up interval even before TreeviewSelect fires.
  self._table_busy_until[key]=time.monotonic()+1.25

 def _on_table_select(self,key):
  tree=self.trees.get(key)
  if tree is None or not tree.selection():return
  self._locked_tables.add(key)
  address=tree.item(tree.selection()[0],'values')[0]
  self.list_notice.set(i18n.tr('Выбран: {address}  |  Таблица закреплена; новые кошельки сохраняются. Обновление: «Показать сохранённые / обновить».',address=address))

 def _populate(self):
  # Incremental reconciliation: do not tear down Treeview selection or scroll position.
  visible_after=self.display_after_id
  now=time.monotonic()
  for kind,tree in [('exact',self.trees['exact']),('near',self.trees['near'])]:
   # During viewing, preserve every row until the user explicitly requests refresh.
   if kind in self._locked_tables or now<self._table_busy_until[kind]:continue
   kinds=(2,) if kind=='near' else (1,3)
   sql=f'SELECT id,address,score,utc FROM wallets WHERE kind IN ({",".join("?" for _ in kinds)}) AND id>? ORDER BY score DESC,id DESC LIMIT 300'
   rows=self.db.execute(sql,(*kinds,visible_after)).fetchall()
   wanted={str(row[0]) for row in rows}
   selected=set(tree.selection())
   for iid in tree.get_children():
    # Preserve a selected row even if its ranking falls out of the top 300.
    if iid not in wanted and iid not in selected:tree.delete(iid)
   for index,(id,addr,score,utc) in enumerate(rows):
    iid=str(id);values=(addr,score,utc.replace('T',' ')[:19])
    if tree.exists(iid):
     if tuple(map(str,tree.item(iid,'values')))!=tuple(map(str,values)):tree.item(iid,values=values)
    else:tree.insert('','end',iid=iid,values=values)
    if not selected:tree.move(iid,'',index)
  self.stvars['hits'].set(str(self.db.execute('SELECT count(*) FROM wallets WHERE kind IN (1,3) AND id>?',(visible_after,)).fetchone()[0]))
  self.stvars['near'].set(str(self.db.execute('SELECT count(*) FROM wallets WHERE kind=2 AND id>?',(visible_after,)).fetchone()[0]))
  self._results_dirty=False;self._last_refresh=time.monotonic()

 def _clear_view(self):
  """Clear the two wallet lists without destroying the only copy of secret entropy."""
  self.display_after_id=self.db.execute('SELECT COALESCE(MAX(id),0) FROM wallets').fetchone()[0]
  self._locked_tables.clear()
  for tree in self.trees.values():
   tree.selection_remove(*tree.selection())
   for iid in tree.get_children():tree.delete(iid)
  self._table_busy_until={'exact':0.0,'near':0.0}
  self.stvars['hits'].set('0');self.stvars['near'].set('0')
  self._results_dirty=False;self._last_refresh=time.monotonic()
  self.list_notice.set(i18n.tr('Экран очищен. Новые находки появятся автоматически; старые сохранены в SQLite.'))
  self.status.set(i18n.tr('Экран очищен. Кошельки остались в базе; новые находки появятся здесь.'))

 def _show_saved(self):
  """Refresh the visible lists and explicitly unlock an earlier selection."""
  self._locked_tables.clear()
  self._table_busy_until={'exact':0.0,'near':0.0}
  for tree in self.trees.values():tree.selection_remove(*tree.selection())
  self.display_after_id=0;self._populate()
  self.list_notice.set(i18n.tr('Список обновлён. Выберите адрес для закрепления и открытия карточки.'))
  self.status.set(i18n.tr('Сохранённые кошельки загружены из базы.'))

 def _delete_all(self):
  """Separate, explicit destructive action to prevent accidental secret loss."""
  if self.running or self.building:
   messagebox.showwarning(i18n.tr('Поиск активен'),i18n.tr('Остановите поиск или сборку перед удалением базы.'));return
  count=self.db.execute('SELECT count(*) FROM wallets').fetchone()[0]
  if not count:messagebox.showinfo(i18n.tr('База пуста'),i18n.tr('Удалять нечего.'));return
  if not messagebox.askyesno(i18n.tr('Удаление кошельков'),
      i18n.tr('Вы собираетесь навсегда удалить {count} записей, включая зашифрованные секреты.\n'
              'Восстановить их без ранее сохранённых 12 слов невозможно. Продолжить?',count=count),icon='warning'):return
  confirm=simpledialog.askstring(i18n.tr('Последнее подтверждение'),
      i18n.tr('Для необратимого удаления всех записей напишите УДАЛИТЬ:'),parent=self.root)
  if (confirm or '').strip() not in ('УДАЛИТЬ','DELETE'):return
  with self.db:self.db.execute('DELETE FROM wallets')
  self.display_after_id=0;self._locked_tables.clear();self._open_wallet_ids.clear();self._populate()
  self.status.set(i18n.tr('Удалены {count} записей из базы. Действие необратимо.',count=count))

 def _validate(self):
  if os.name!='nt':raise ValueError(i18n.tr('Для шифрования ключей необходим Windows.'))
  mode=i18n.value(MODES,self.mode.get())
  p=self.pattern.get().strip()
  if mode=='char' and not re.fullmatch(r'[A-Za-z0-9_-]',p):
   raise ValueError(i18n.tr('Введите ровно ОДИН символ A–Z, a–z, 0–9, - или _.'))
  if mode in ('pattern','mask'):
   if mode=='pattern' and not re.fullmatch('[A-Za-z0-9_-]{1,12}',p):
    raise ValueError(i18n.tr('Введите 1–12 символов Base64url: A–Z, a–z, 0–9, - и _.'))
   if mode=='mask' and (not re.fullmatch(r'[Aa9_?\-]{1,12}',p) or p.count('?')==len(p)):
    raise ValueError(i18n.tr('Маска должна содержать 1–12 знаков A, a, 9, -, _, ? и хотя бы одно ограничение.'))
   near=int(self.similar.get()) if self.near_on.get() else 0
   max_similar=sum(c!='?' for c in p) if mode=='mask' else len(p)
   if near>max_similar:near=max_similar
   if near<0:raise ValueError(i18n.tr('Неверный порог похожести.'))
   if near and near<=2 and not messagebox.askyesno(i18n.tr('Много похожих результатов'),i18n.tr('Низкий порог похожести может сильно замедлить поиск из-за проверки множества кошельков. Продолжить?')):return None
  else:
   near=0
  minimum=int(self.minimum.get())
  if minimum<0 or minimum>46:raise ValueError(i18n.tr('Порог должен находиться от 0 до 46.'))
  if mode=='char' and minimum>0 and minimum<=3 and not messagebox.askyesno(
      i18n.tr('Очень частые совпадения'),
      i18n.tr('Один символ встречается в большинстве адресов TON. При пороге 1–3 GPU часто переполняет буфер результатов, и поиск будет остановлен. Рекомендуется 0 (рекорды) либо минимум 5–6. Продолжить?')):
   return None
  if mode=='metric' and minimum>0 and minimum<=5 and not messagebox.askyesno(i18n.tr('Много результатов'),i18n.tr('Низкий минимальный порог может генерировать слишком много результатов. Для поиска рекордов рекомендуется 0. Продолжить?')):return None
  return ['--search-mode',mode,'--pattern',p if p else 'TUGITA','--position',i18n.value(POSITIONS,self.position.get()),
          '--case',i18n.value(CASES,self.case.get()) if mode in ('pattern','char') else 'strict','--near-min',str(near),'--metric',i18n.value(METRICS,self.metric.get()), '--minimum',str(minimum)]

 def _exe(self):return ROOT/'v20_builds'/self.kernel.get()/'v12.exe'

 def _search_source_signature(self):
  """Changes to the GPU filter must invalidate prebuilt V21.0/21.0.2 .exe files."""
  h=hashlib.sha256()
  for src in (BASE/'wallet_search_gui.h',BASE/'v12.cu',BASE/'run.mjs',ROOT/'run_v20.py'):
   h.update(src.name.encode('utf-8'));h.update(src.read_bytes())
  return h.hexdigest()

 def _build_current(self):
  marker=ROOT/'v20_builds'/'v21_0_3_search_signature.txt'
  try:
   return all((ROOT/'v20_builds'/name/'v12.exe').is_file() for name in TWO) and \
          marker.read_text(encoding='ascii').strip()==self._search_source_signature()
  except (OSError,ValueError):return False

 def _mark_build_current(self):
  marker=ROOT/'v20_builds'/'v21_0_3_search_signature.txt'
  marker.parent.mkdir(parents=True,exist_ok=True)
  marker.write_text(self._search_source_signature()+'\n',encoding='ascii')

 def _start(self):
  if self.running or self.building or getattr(self,'raw_running',False):return
  try:args=self._validate()
  except (ValueError,tk.TclError) as e:messagebox.showerror(i18n.tr('Настройки'),str(e));return
  if args is None:return
  self.options=args
  if not self._build_current():
   self.pending=True;self._build(True);return
  self._launch()

 def _build(self,will_start):
  if self.building or self.running:return
  self.building=True;self.pending=will_start;self.start.configure(state='disabled');self.build.configure(state='disabled')
  self.status.set(i18n.tr('Сборка двух ядер CUDA: время не ограничено'))
  self._log(i18n.tr('Параллельная компиляция двух ядер. Подробные логи в compile.log, без повторяющейся статистики CPU.'))
  args=[sys.executable,'-u',str(ROOT/'run_v20.py'),'--cases',*TWO,'--only-compile']
  self.worker=threading.Thread(target=self._process,args=(args,'build'),daemon=True);self.worker.start()

 def _launch(self):
  self.running=True;self.start.configure(state='disabled');self.stop.configure(state='normal');self.build.configure(state='disabled')
  self.session=int(time.time());self.checked=0;self.speed=0.;self.records=0;self.nears=0;self.exacts=0
  args=['node',str(BASE/'run.mjs'),'--exe',str(self._exe()),'--gui-events','--format','BOTH','--suffix','TUGITA',
        '--keys','9000000000000000','--batch','65536','--block','128','--streams','2','--ed-mode','fused','--selftest-count','64','--log-every','16',*self.options]
  self.status.set(i18n.tr('GPU: проверка 64 кошельков, затем поиск'))
  self._log(i18n.tr('Запуск {kernel} · формат BOTH: UQ и EQ одного ключа проверяются за один проход (2x к числу адресов).',kernel=self.kernel.get()))
  self.worker=threading.Thread(target=self._process,args=(args,'search'),daemon=True);self.worker.start()

 def _process(self,args,stage):
  try:
   flags=0
   if os.name=='nt':flags=subprocess.CREATE_NO_WINDOW|subprocess.CREATE_NEW_PROCESS_GROUP
   proc=subprocess.Popen(args,cwd=str(ROOT),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,encoding='utf-8',errors='replace',bufsize=1,creationflags=flags)
   self.proc=proc
   for line in proc.stdout:
    line=line.strip()
    if line.startswith('[VERIFIED_EVENT] '):
     try:self.q.put(('event',json.loads(line[len('[VERIFIED_EVENT] '):])))
     except ValueError as e:self.q.put(('error',i18n.tr('Неверное сообщение результата: ')+str(e)))
    elif line.startswith('[PROGRESS]'):
     m=re.search(r'keys=(\d+)/\d+.*?speed=([\d.]+)',line)
     if m:self.q.put(('progress',(int(m.group(1)),float(m.group(2)))))
    elif line.startswith('[TOTAL]'):self.q.put(('log',line))
    elif line.startswith(('[SELFTEST PASSED]','[SELFTEST FINGERPRINT]','[CPU BUILD AUTO]','[COMPILE]','[BUILT]','[CACHE HIT]','[SHARED CACHE HIT]','[GPU]','[SEARCH]','[FINISHED]','[FAIL]','[ERROR]','[STEP]')):self.q.put(('log',line))
   rc=proc.wait()
   self.q.put(('done',(stage,rc)))
  except Exception as e:self.q.put(('error',f'{stage}: {type(e).__name__}: {e}'));self.q.put(('done',(stage,-1)))

 def _stop(self):
  self.pending=False
  p=self.proc
  if not p or p.poll() is not None:return
  self.status.set(i18n.tr('Остановка GPU-поиска…'))
  self._log(i18n.tr('Останавливаю текущий процесс. Уже сохранённые результаты останутся в базе.'))
  def kill():
   if os.name=='nt':
    subprocess.run(['taskkill','/T','/F','/PID',str(p.pid)],capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW)
   else:p.terminate()
  threading.Thread(target=kill,daemon=True).start()

 def _gpu_sampler(self,stop=None):
  import shutil
  smi=shutil.which('nvidia-smi') or r'C:\Windows\System32\nvidia-smi.exe'
  ev=stop or self.gpu_stop
  while not ev.wait(2.5):
   try:
    cp=subprocess.run([smi,'--query-gpu=utilization.gpu,temperature.gpu,power.draw,memory.used,memory.total,clocks.sm',
        '--format=csv,noheader,nounits'],capture_output=True,text=True,timeout=5,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
    if cp.returncode==0:
     data=[v.strip() for v in cp.stdout.splitlines()[0].split(',')]
     if len(data)>=6:self.q.put(('gpu',data))
   except (OSError,subprocess.TimeoutExpired,IndexError):pass

 def _event(self,d):
  try:
   address=d['address'];entropy=d['entropy'];kind=int(d['kind']);score=int(d['score'])
   if not re.fullmatch(r'[EU]Q[A-Za-z0-9_-]{46}',address) or kind not in (1,2,3) or not 0<=score<=46:raise ValueError(i18n.tr('Ошибка формата адреса'))
   cipher=encrypt(entropy)
   inserted=self.db.execute('INSERT OR IGNORE INTO wallets(session,utc,address,kind,score,ordinal,protected_entropy) VALUES(?,?,?,?,?,?,?)',
     (self.session,d['utc'],address,kind,score,str(d['ordinal']),cipher)).rowcount
   if kind==2:
    # Keep selected and open-card wallets even when they drop below top 500.
    protected=set(self._open_wallet_ids)
    for tree in self.trees.values():
     protected.update(int(iid) for iid in tree.selection() if iid.isdigit())
    protected=sorted(protected)
    extra=' AND id NOT IN ('+','.join('?' for _ in protected)+')' if protected else ''
    self.db.execute('DELETE FROM wallets WHERE kind=2 AND id NOT IN (SELECT id FROM wallets WHERE kind=2 ORDER BY score DESC,id DESC LIMIT 500)'+extra,protected)
   self.db.commit()
   if inserted:
    if kind==2:self.nears+=1
    else:self.exacts+=1
    self._results_dirty=True
  except Exception as e:
   # On encryption/storage failure stop search; never silently lose key material.
   self._log(i18n.tr('КРИТИЧЕСКАЯ ОШИБКА СОХРАНЕНИЯ: ')+str(e));self._stop();messagebox.showerror(i18n.tr('Защита результатов'),str(e))

 def _poll(self,gen=None):
  if gen is None:gen=getattr(self,'_gen',0)
  if gen!=getattr(self,'_gen',0) or getattr(self,'_closing',False):return
  try:
   # Time-box UI work so clicks and typing are responsive under high hit rates.
   deadline=time.perf_counter()+0.018
   for _ in range(60):
    if time.perf_counter()>deadline:break
    try:kind,data=self.q.get_nowait()
    except queue.Empty:break
    if kind=='log':
     self._log(data)
     if '[SELFTEST PASSED]' in data:self.status.set(i18n.tr('GPU: поиск активен'))
    elif kind=='progress':
     self.checked,self.speed=data
     self.stvars['checked'].set(f'{self.checked:,}'.replace(',',' '));self.stvars['speed'].set(f'{self.speed:,.0f}'.replace(',',' '))
     self._update_eta()
     self.ratevar.set(i18n.tr('Адресов проверено (UQ+EQ): {checked} · адресов/с: {speed}',checked=f'{self.checked*ADDR_FACTOR:,}'.replace(',',' '),speed=f'{self.speed*ADDR_FACTOR:,.0f}'.replace(',',' ')))
    elif kind=='gpu':
     a,b,c,d,e,f=data;self.stvars['gpu'].set(a+'%');self.stvars['temp'].set(b+'°');self.stvars['power'].set(c+' Вт');self.stvars['mem'].set(d+'/'+e+' МБ');self.stvars['clock'].set(f)
    elif kind.startswith('raw_'):self._raw_poll(kind,data)
    elif kind=='event':self._event(data)
    elif kind=='error':self._log(i18n.tr('ОШИБКА ')+data);self.status.set(i18n.tr('Ошибка - смотрите журнал'))
    elif kind=='done':
     stage,rc=data;self.proc=None
     if stage=='build':
      self.building=False;self.build.configure(state='normal');self.start.configure(state='normal')
      if rc==0:
       try:self._mark_build_current()
       except Exception as e:self._log(i18n.tr('Ошибка проверки собранных ядер: ')+str(e));rc=-1
      if rc==0 and self.pending and self._build_current():self.pending=False;self._launch()
      else:self.status.set(i18n.tr('Сборка завершена') if rc==0 else i18n.tr('Ошибка сборки: см. compile.log'))
     else:
      self.running=False;self.start.configure(state='normal');self.stop.configure(state='disabled');self.build.configure(state='normal')
      self.status.set(i18n.tr('Поиск остановлен') if rc else i18n.tr('Поиск завершён'))
     self._populate()
   if self._results_dirty and time.monotonic()-self._last_refresh>0.75:self._populate()
  except Exception as e:self._log(i18n.tr('Ошибка интерфейса: ')+str(e))
  self.root.after(75,lambda:self._poll(gen))

 def _wallet_row(self,wallet_id):
  if wallet_id is None:return None
  try:wallet_id=int(wallet_id)
  except (TypeError,ValueError):return None
  return self.db.execute('SELECT address,protected_entropy,kind,score,utc FROM wallets WHERE id=?',(wallet_id,)).fetchone()

 def _selected_id(self):
  tab=self.nb.index(self.nb.select())
  if tab not in (0,1):return None
  tree=self.trees['exact' if tab==0 else 'near'];selection=tree.selection()
  return int(selection[0]) if selection else None

 def _selected(self):
  row=self._wallet_row(self._selected_id())
  return row[:2] if row else None

 def _copy_address(self,wallet_id=None):
  row=self._wallet_row(wallet_id if wallet_id is not None else self._selected_id())
  if row:
   self.root.clipboard_clear();self.root.clipboard_append(row[0]);self.root.update_idletasks()
   self.status.set(i18n.tr('Адрес скопирован в буфер обмена'))
  else:messagebox.showinfo(i18n.tr('Адрес'),i18n.tr('Выберите адрес в таблице.'))

 def _view_selected(self,key,event=None):
  tree=self.trees[key]
  iid=tree.identify_row(event.y) if event is not None else (tree.selection()[0] if tree.selection() else '')
  if not iid or not tree.exists(iid):return
  tree.selection_set(iid);self._locked_tables.add(key)
  self._show_wallet_card(int(iid))

 def _show_wallet_card(self,wallet_id):
  row=self._wallet_row(wallet_id)
  if not row:
   messagebox.showwarning(i18n.tr('Адрес не найден'),i18n.tr('Эта запись уже удалена из базы.'));return
  address,_,kind,score,utc=row
  self._open_wallet_ids.add(wallet_id)
  top=tk.Toplevel(self.root)
  top.title(i18n.tr('Кошелёк TON - ')+address[:14]+'…')
  top.configure(bg=BG);top.geometry('870x275');top.minsize(690,245)
  top.transient(self.root)
  def on_close():
   self._open_wallet_ids.discard(wallet_id)
   top.destroy()
  top.protocol('WM_DELETE_WINDOW',on_close)
  ttk.Label(top,text=i18n.tr('Карточка найденного кошелька'),font=('Segoe UI Semibold',17),foreground=ACCENT).pack(anchor='w',padx=20,pady=(18,8))
  ttk.Label(top,text=i18n.tr('Полный адрес TON (UQ):'),style='Muted.TLabel').pack(anchor='w',padx=20)
  # Read-only selectable field: unlike the results table, it never moves on new hits.
  address_field=tk.Entry(top,font=('Consolas',12),bg=INPUT_BG,fg=INPUT_FG,
       readonlybackground=INPUT_BG,selectbackground='#296f82',selectforeground='#ffffff',width=62)
  address_field.insert(0,address);address_field.configure(state='readonly')
  address_field.pack(fill='x',padx=20,pady=(5,10),ipady=6)
  kind_text=i18n.tr({1:'Точное совпадение',2:'Похожий адрес',3:'Рекорд'}.get(kind,'Найденный кошелёк'))
  ttk.Label(top,text=i18n.tr('{kind_text}  •  результат: {score}  •  {utc}',kind_text=kind_text,score=score,utc=utc.replace('T',' ')[:19]),style='Muted.TLabel').pack(anchor='w',padx=20,pady=(0,15))
  actions=ttk.Frame(top);actions.pack(fill='x',padx=20)
  self._button(actions,i18n.tr('Копировать адрес'),lambda:self._copy_address(wallet_id),accent=True).pack(side='left')
  self._button(actions,i18n.tr('Посмотреть 12 слов'),lambda:self._reveal(wallet_id)).pack(side='left',padx=8)
  self._button(actions,i18n.tr('Закрыть'),on_close).pack(side='right')
  top.focus_set();top.lift()
  return top

 def _reveal(self,wallet_id=None):
  row=self._wallet_row(wallet_id if wallet_id is not None else self._selected_id())
  if not row:messagebox.showinfo(i18n.tr('Секретные слова'),i18n.tr('Выберите адрес в таблице.'));return
  address,cipher=row[:2]
  if not messagebox.askyesno(i18n.tr('Показать секретную фразу'),i18n.tr('12 слов дают полный доступ к кошельку. Не показывайте их при демонстрации экрана и не отправляйте другим людям. Показать?')):return
  try:
   entropy=decrypt(cipher);sub=subprocess.run(['node',str(BASE/'reveal-entropy.mjs')],input=entropy+'\n',capture_output=True,text=True,timeout=20,cwd=str(BASE),creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
   if sub.returncode:raise RuntimeError(i18n.tr('Ошибка BIP39: ')+sub.stderr[-300:])
   mnemonic=sub.stdout.strip()
   if len(mnemonic.split())!=12:raise RuntimeError(i18n.tr('Некорректная мнемоника'))
  except Exception as e:messagebox.showerror(i18n.tr('Секретная фраза'),str(e));return
  top=tk.Toplevel(self.root);top.title(i18n.tr('Секретные слова - не передавать'));top.configure(bg=BG);top.geometry('700x200')
  ttk.Label(top,text=address,foreground=ACCENT).pack(pady=12)
  var=tk.StringVar(value=mnemonic);secret_entry=self._input(top,var,width=74)
  secret_entry.configure(state='readonly',readonlybackground=INPUT_BG);secret_entry.pack(padx=20,pady=15)
  def copy():top.clipboard_clear();top.clipboard_append(mnemonic);messagebox.showwarning(i18n.tr('Буфер обмена'),i18n.tr('Секретные слова временно находятся в буфере обмена. Очистите его после сохранения.'))
  self._button(top,i18n.tr('Копировать 12 слов'),copy).pack(pady=8)

 def _close(self):
  self._closing=True
  self._raw_stop()
  self.gpu_stop.set()
  if self.proc and self.proc.poll() is None:self._stop()
  try:self.db.commit();self.db.close()
  except Exception:pass
  self.root.destroy()

if __name__=='__main__':
 r=tk.Tk();s=Studio(r)
 if '--raw' in sys.argv:s.mainnb.select(1)
 r.mainloop()
