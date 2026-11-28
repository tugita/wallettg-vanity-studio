"""Expected search time for a filter, from the measured throughput.

Model: every generated key is an independent Bernoulli trial. The waiting time is
geometric, so
    mean   = 1/p / rate
    median = ln(2) * mean
    p90    = ln(10) * mean
`p` is the probability that ONE key produces a match. The BOTH address format
doubles it for suffixes: the CRC16-derived tail of UQ and EQ is independent
(measured 483 -> 1017 hits on the same 2M keys, same wall time).

Everything here is an estimate, not a promise: after an unsuccessful run the
expected *additional* time does not shrink.
"""
from __future__ import annotations
import math

ALPHABET = 64.0
BODY = 46          # mutable address symbols; the fixed "UQ"/"EQ" prefix is excluded
CRC_CHARS = 3      # last symbols come from CRC16, hence independent per format
TOKEN_P = {'A': 26.0 / ALPHABET, 'a': 26.0 / ALPHABET, '9': 10.0 / ALPHABET,
           '-': 1.0 / ALPHABET, '_': 1.0 / ALPHABET, '?': 1.0}


def _starts(length, position):
    if position in ('suffix', 'prefix'):
        return 1
    return max(1, BODY - length + 1)


def _distribution(probs):
    """Probability distribution of how many aligned positions match."""
    dist = [1.0]
    for pr in probs:
        nxt = [0.0] * (len(dist) + 1)
        for i, v in enumerate(dist):
            if v == 0.0:
                continue
            nxt[i] += v * (1.0 - pr)
            nxt[i + 1] += v * pr
        dist = nxt
    return dist


def _tail(dist, need):
    need = max(0, int(need))
    if need <= 0:
        return 1.0
    if need > len(dist) - 1:
        return 0.0
    return min(1.0, sum(dist[need:]))


def _both_factor(both, position, tail_symbol):
    """UQ+EQ give two independent CRC tails, so a fixed last symbol doubles the odds."""
    if both and position == 'suffix' and tail_symbol != '?':
        return 2.0
    return 1.0


def pattern_probability(pattern, position='suffix', case='strict', near_min=0, both=True):
    k = len(pattern)
    if k == 0:
        return 0.0
    if case == 'insensitive':
        probs = [(2.0 / ALPHABET) if ch.isalpha() else (1.0 / ALPHABET) for ch in pattern]
    else:
        probs = [1.0 / ALPHABET] * k
    dist = _distribution(probs)
    need = int(near_min) if near_min else k
    p_one = _tail(dist, need)
    p = 1.0 - (1.0 - p_one) ** _starts(k, position) if p_one < 1.0 else 1.0
    return min(1.0, p * _both_factor(both, position, pattern[-1]))


def mask_probability(mask, position='suffix', near_min=0, both=True):
    required = [t for t in mask if t != '?']
    if not required:
        return 0.0
    probs = [TOKEN_P.get(t, 1.0) for t in required]
    dist = _distribution(probs)
    need = int(near_min) if near_min else len(required)
    p_one = _tail(dist, need)
    p = 1.0 - (1.0 - p_one) ** _starts(len(mask), position) if p_one < 1.0 else 1.0
    return min(1.0, p * _both_factor(both, position, mask[-1]))


def character_probability(char, case='strict', minimum=0, both=True):
    q = (2.0 / ALPHABET) if (case == 'insensitive' and char.isalpha()) else (1.0 / ALPHABET)
    n = int(minimum or 0)
    if n <= 0:
        return 0.0                     # record mode: no fixed waiting time
    p = sum(math.comb(BODY, i) * q ** i * (1.0 - q) ** (BODY - i) for i in range(n, BODY + 1))
    return min(1.0, p * (2.0 if both else 1.0))


TEXT = {
    'en': {
        'both': ('Expected time: exact match — median {med}, average {mean}, 90 % within {p90} · '
                 'near matches (matched ≥ {near}) — median {med_near}'),
        'single': 'Expected time: median {med} · average {mean} · 90 % within {p90} (one match per {one_in} keys)',
        'metric': ('Expected time: not estimated for records — it depends on the current maximum; '
                   'set a threshold to get an estimate.'),
        'char_record': ('Expected time: not estimated in record mode. '
                        'Set "how many times" to see an estimate.'),
        'human': ('less than a second', '{s:.0f} s', '{s:.0f} min', '{s:.1f} h', '{s:.1f} days', '{s:.1f} years'),
    },
    'ru': {
        'both': ('Ожидаемое время: точное совпадение — медиана {med}, в среднем {mean}, 90 % за {p90} · '
                 'похожие (совпало ≥ {near}) — медиана {med_near}'),
        'single': 'Ожидаемое время: медиана {med} · среднее {mean} · 90 % за {p90} (1 совпадение на {one_in} ключей)',
        'metric': ('Ожидаемое время: не оценивается для рекордов — зависит от текущего максимума; '
                   'ставьте порог, чтобы получить оценку.'),
        'char_record': ('Ожидаемое время: не оценивается в режиме рекордов. '
                        'Укажите «сколько раз», чтобы увидеть оценку.'),
        'human': ('меньше секунды', '{s:.0f} с', '{s:.0f} мин', '{s:.1f} ч', '{s:.1f} сут', '{s:.1f} лет'),
    },
}


def human(seconds, lang='en'):
    if seconds is None or not math.isfinite(seconds) or seconds <= 0:
        return '—'
    less, sec, mins, hours, days, years = TEXT.get(lang, TEXT['en'])['human']
    if seconds < 1:
        return less
    if seconds < 90:
        return sec.format(s=seconds)
    if seconds < 5400:
        return mins.format(s=seconds / 60)
    if seconds < 172800:
        return hours.format(s=seconds / 3600)
    if seconds < 63072000:
        return days.format(s=seconds / 86400)
    return years.format(s=seconds / 31557600)


def describe(probability, keys_per_second, lang='en'):
    if not probability or probability <= 0 or not keys_per_second or keys_per_second <= 0:
        return None, None, None
    mean = (1.0 / probability) / keys_per_second
    return (human(math.log(2) * mean, lang), human(mean, lang), human(math.log(10) * mean, lang))


def text_for(mode, keys_per_second, pattern='', position='suffix', case='strict',
             near_min=0, minimum=0, metric_name='', both=True, lang='en'):
    """One-line estimate for the GUI. Returns '' when it cannot be estimated."""
    t = TEXT.get(lang, TEXT['en'])
    if mode in ('pattern', 'mask') and near_min:
        if mode == 'pattern':
            p_exact = pattern_probability(pattern, position, case, 0, both)
            p_near = pattern_probability(pattern, position, case, near_min, both)
        else:
            p_exact = mask_probability(pattern, position, 0, both)
            p_near = mask_probability(pattern, position, near_min, both)
        med_exact, mean_exact, p90_exact = describe(p_exact, keys_per_second, lang)
        med_near, _, _ = describe(p_near, keys_per_second, lang)
        if med_exact is None:
            return ''
        return t['both'].format(med=med_exact, mean=mean_exact, p90=p90_exact,
                                near=near_min, med_near=med_near)
    if mode == 'pattern':
        p = pattern_probability(pattern, position, case, near_min, both)
    elif mode == 'mask':
        p = mask_probability(pattern, position, near_min, both)
    elif mode == 'char':
        p = character_probability(pattern[:1] or '?', case, minimum, both)
    else:
        return t['metric']
    median, mean, p90 = describe(p, keys_per_second, lang)
    if median is None:
        if mode == 'char' and int(minimum or 0) <= 0:
            return t['char_record']
        return ''
    one_in = f'{1.0 / p:,.0f}'.replace(',', ' ') if p > 0 else '—'
    return t['single'].format(med=median, mean=mean, p90=p90, one_in=one_in)
