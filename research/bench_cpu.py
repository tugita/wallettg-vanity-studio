"""Measure host PBKDF2 throughput and whether CPU load steals GPU performance."""
import hashlib, os, statistics, subprocess, sys, threading, time

MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


def cpu_rate(threads=1, seconds=2.0):
    """Wallets/s for a pure-Python PBKDF2 worker set (hashlib releases the GIL)."""
    counts = [0] * threads
    stop = time.time() + seconds

    def work(k):
        n = 0
        while time.time() < stop:
            hashlib.pbkdf2_hmac("sha512", MNEMONIC.encode(), b"mnemonic", 2048, 64)
            n += 1
        counts[k] = n

    ts = [threading.Thread(target=work, args=(k,)) for k in range(threads)]
    t0 = time.time()
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return sum(counts) / (time.time() - t0), counts


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "rate"
    if mode == "rate":
        for n in (1, 4, 8, 12, 16):
            r, counts = cpu_rate(n)
            print(f"threads={n:2d} wallets/s={r:8.0f} total={sum(counts):5d}")
    elif mode == "single":
        r, _ = cpu_rate(1, 3.0)
        print(f"single-core wallets/s = {r:.0f}")
