"""V20.9 CPU build scheduler: fill usable CPU capacity without exhausting RAM.

No third-party dependencies. NVCC's --threads and --split-compile affect distinct
compiler phases; sum of both is NOT a guaranteed number of active CPU threads.
"""
from dataclasses import dataclass
import ctypes
import os
import sys
import threading
import time


def logical_cpu_count():
    try:
        if hasattr(os, 'sched_getaffinity'):
            n = len(os.sched_getaffinity(0))
            if n: return n
    except (OSError, AttributeError):
        pass
    return max(1, os.cpu_count() or 1)


def free_ram_gb():
    try:
        if os.name == 'nt':
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [('dwLength',ctypes.c_ulong), ('dwMemoryLoad',ctypes.c_ulong),
                            ('ullTotalPhys',ctypes.c_ulonglong), ('ullAvailPhys',ctypes.c_ulonglong),
                            ('ullTotalPageFile',ctypes.c_ulonglong), ('ullAvailPageFile',ctypes.c_ulonglong),
                            ('ullTotalVirtual',ctypes.c_ulonglong), ('ullAvailVirtual',ctypes.c_ulonglong),
                            ('ullAvailExtendedVirtual',ctypes.c_ulonglong)]
            s=MEMORYSTATUSEX()
            s.dwLength=ctypes.sizeof(s)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)):
                raise OSError('GlobalMemoryStatusEx failed')
            return s.ullAvailPhys/(1024**3)
        with open('/proc/meminfo',encoding='ascii') as f:
            mem=next(int(l.split()[1]) for l in f if l.startswith('MemAvailable:'))
        return mem/(1024**2)
    except Exception:
        return 0.


@dataclass(frozen=True)
class BuildPlan:
    cpus:int
    ram_gb:float
    jobs:int
    nvcc_threads:int
    split_compile:int
    reserve_gb:float
    ram_per_job_gb:float
    cases:int
    def describe(self):
        return (f'[CPU BUILD AUTO] logical cores={self.cpus}, available RAM={self.ram_gb:.2f} GiB; '
                f'parallel NVCC processes={self.jobs}, --threads={self.nvcc_threads}, '
                f'--split-compile={self.split_compile}; '
                f'target concurrency={min(self.cpus,self.jobs*self.nvcc_threads)}/{self.cpus} '
                f'logical cores; RAM reserve={self.reserve_gb:.2f} GiB, '
                f'budget per NVCC={self.ram_per_job_gb:.2f} GiB. '
                'These are limits, not a promise of constant 100% CPU usage.')


def make_plan(cpus,ram_gb,cases,requested_jobs=0,requested_threads=0,requested_split=0,
              reserve_gb=1.25,ram_per_job_gb=2.1,max_threads_per_job=8):
    if cases<1: raise ValueError('cases must be >=1')
    if cpus<1: raise ValueError('cpus must be >=1')
    if min(requested_jobs,requested_threads,requested_split)<0:raise ValueError('0=auto; negative overrides invalid')
    if reserve_gb<0 or ram_per_job_gb<=0 or max_threads_per_job<1:raise ValueError('bad RAM/CPU budget')
    # For available=6.3GiB and 16 logical cores, plan is typically 2 x 8.
    # Keep at least reserve_gb for Windows/other processes. When RAM is
    # undetectable, limit parallel compilers to one.
    memory_jobs=(max(1,int((ram_gb-reserve_gb)//ram_per_job_gb)) if ram_gb>0 else 1)
    cpu_jobs=max(1,cpus//max(1,min(4,max_threads_per_job)))
    auto_jobs=min(cases,cpu_jobs,memory_jobs)
    jobs=min(cases,requested_jobs or auto_jobs)
    # A user-forced --jobs overrides memory protection by design.
    max_cpu_per_job=max(1,(cpus+jobs-1)//jobs)
    threads=requested_threads or min(max_threads_per_job,max_cpu_per_job)
    split=requested_split or min(max_threads_per_job,max_cpu_per_job)
    return BuildPlan(cpus,ram_gb,jobs,threads,split,reserve_gb,ram_per_job_gb,cases)


class CompileGate:
    """Delay a second+ compiler if RAM headroom has shrunk while others run."""
    def __init__(self,plan, log):
        self.plan=plan
        self.log=log
        self.cv=threading.Condition()
        self.active=0
        self.last_log=0.

    def __enter__(self):
        with self.cv:
            while True:
                free=free_ram_gb()
                # Always allow the first compiler; don't deadlock on low RAM.
                can_start=(self.active==0 or free<=0 or
                           free>=self.plan.reserve_gb+self.plan.ram_per_job_gb)
                if self.active < self.plan.jobs and can_start:
                    self.active+=1
                    return self
                if time.monotonic()-self.last_log>=15:
                    self.log('[CPU BUILD RAM GUARD] waiting for RAM; active=',self.active,
                             'available GiB=',round(free,2),
                             'threshold GiB=',round(self.plan.reserve_gb+self.plan.ram_per_job_gb,2))
                    self.last_log=time.monotonic()
                self.cv.wait(timeout=2)

    def __exit__(self,*exc):
        with self.cv:
            self.active-=1
            self.cv.notify_all()


def cpu_percent_sampler():
    """Return an optional no-dependency total CPU utilization sampler."""
    if os.name=='nt':
        class FT(ctypes.Structure):
            _fields_=[('lo',ctypes.c_ulong),('hi',ctypes.c_ulong)]
            def number(self):return (self.hi<<32) | self.lo
        def sample():
            a,b,c=FT(),FT(),FT()
            if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(a),ctypes.byref(b),ctypes.byref(c)):
                return None
            return (a.number(),b.number()+c.number())
        return sample
    if sys.platform.startswith('linux'):
        def sample():
            with open('/proc/stat',encoding='ascii') as f:
                v=[int(x) for x in f.readline().split()[1:]]
            return (v[3]+v[4],sum(v))
        return sample
    return lambda:None


class CPUWatch:
    def __init__(self,logger,gate,interval=10):
        self.logger=logger;self.gate=gate;self.interval=interval
        self.stop=threading.Event();self.thread=None;self.samples=[]
    def __enter__(self):
        self.thread=threading.Thread(target=self._loop,daemon=True)
        self.thread.start()
        return self
    def _loop(self):
        sample=cpu_percent_sampler()
        try:before=sample()
        except Exception:before=None
        while not self.stop.wait(self.interval):
            try:now=sample()
            except Exception:now=None
            util=None
            if before is not None and now is not None and now[1]>before[1]:
                util=max(0.,min(100.,100.*(1-(now[0]-before[0])/(now[1]-before[1]))))
                self.samples.append(util)
            before=now
            if util is None:
                self.logger('[CPU BUILD LIVE] CPU utilization unavailable; RAM available',round(free_ram_gb(),2),'GiB')
            else:
                self.logger(f'[CPU BUILD LIVE] total CPU={util:.0f}% (system-wide); '
                            f'active NVCC={self.gate.active}/{self.gate.plan.jobs}; '
                            f'free RAM={free_ram_gb():.2f} GiB')
    def __exit__(self,*exc):
        self.stop.set()
        if self.thread:self.thread.join(timeout=3)
        if self.samples:
            self.logger(f'[CPU BUILD SUMMARY] avg total CPU={sum(self.samples)/len(self.samples):.1f}% '
                        f'peak={max(self.samples):.1f}%; samples={len(self.samples)}')
