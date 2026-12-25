"""Owned process-tree lifetime on Windows. This is NOT a filesystem/network sandbox.

The bootstrap joins the job before launching the specialist. Only the parent
retains the job handle, so parent death kills the normal child process tree.
"""

from __future__ import annotations

import ctypes
import os
import re
import secrets
import subprocess
import sys
from ctypes import wintypes
from pathlib import Path
from typing import Any, ClassVar

# The most processes a job here may run at once: OpenCode on this PC's builds (native_coder.py
# PROCESS_LIMIT); others allow 32. Its member listing has room for every one of them.
MAX_PROCESSES = 512


class BasicLimits(ctypes.Structure):
    _fields_: ClassVar[list[tuple[str, Any]]] = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class IoCounters(ctypes.Structure):
    _fields_: ClassVar[list[tuple[str, Any]]] = [
        (name, ctypes.c_uint64)
        for name in (
            "ReadOperationCount",
            "WriteOperationCount",
            "OtherOperationCount",
            "ReadTransferCount",
            "WriteTransferCount",
            "OtherTransferCount",
        )
    ]


class ExtendedLimits(ctypes.Structure):
    _fields_: ClassVar[list[tuple[str, Any]]] = [
        ("BasicLimitInformation", BasicLimits),
        ("IoInfo", IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class ProcessIds(ctypes.Structure):
    """JOBOBJECT_BASIC_PROCESS_ID_LIST with room for every member a job here may have."""

    _fields_: ClassVar[list[tuple[str, Any]]] = [
        ("NumberOfAssignedProcesses", wintypes.DWORD),
        ("NumberOfProcessIdsInList", wintypes.DWORD),
        ("ProcessIdList", ctypes.c_size_t * MAX_PROCESSES),  # ULONG_PTR
    ]


def kernel() -> Any:
    dll = ctypes.WinDLL("kernel32", use_last_error=True)
    dll.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    dll.CreateJobObjectW.restype = wintypes.HANDLE
    dll.OpenJobObjectW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    dll.OpenJobObjectW.restype = wintypes.HANDLE
    dll.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    dll.SetInformationJobObject.restype = wintypes.BOOL
    dll.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    dll.QueryInformationJobObject.restype = wintypes.BOOL
    dll.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    dll.AssignProcessToJobObject.restype = wintypes.BOOL
    dll.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    dll.IsProcessInJob.restype = wintypes.BOOL
    dll.GetCurrentProcess.restype = wintypes.HANDLE
    dll.CloseHandle.argtypes = [wintypes.HANDLE]
    dll.CloseHandle.restype = wintypes.BOOL
    return dll


class WindowsJob:
    def __init__(self, memory_limit: int | None = None, process_limit: int = 32) -> None:
        """memory_limit: bytes all the job's processes may commit together (optional).
        process_limit: how many may run at once (OpenCode on this PC builds need more)."""
        if os.name != "nt":
            raise RuntimeError("Windows process ownership requires Windows")
        if type(process_limit) is not int or not 1 <= process_limit <= MAX_PROCESSES:
            raise ValueError("Owned process limit is outside its supported bound")
        self.api = kernel()
        self.name = "Local\\private-local-bot-" + secrets.token_hex(20)
        self.handle = self.api.CreateJobObjectW(None, self.name)
        if not self.handle:
            raise RuntimeError("Cannot create owned process job")
        limits = ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = 0x2000 | 0x8  # KILL_ON_JOB_CLOSE | ACTIVE_PROCESS
        limits.BasicLimitInformation.ActiveProcessLimit = process_limit
        if memory_limit is not None:
            limits.BasicLimitInformation.LimitFlags |= 0x200  # JOB_MEMORY
            limits.JobMemoryLimit = memory_limit
        if not self.api.SetInformationJobObject(
            self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)
        ):
            self.close()
            raise RuntimeError("Cannot configure owned process job")

    def wrap(self, command: list[str]) -> list[str]:
        if getattr(sys, "frozen", False):
            host = Path(sys.executable).with_name("LocalBotHost.exe")
            return [str(host), "--job", self.name, *command]
        python = Path(sys.executable).with_name("python.exe")
        # -I (isolated): the child's environment (PYTHONPATH, PYTHONHOME, PYTHONUSERBASE...) can't
        # run code in this bootstrap before it joins the job (security review 2026-10-01, M2).
        return [str(python), "-I", str(Path(__file__).resolve()), self.name, *command]

    def hold(self, process: Any) -> None:
        """Puts a process the caller just started in the job, by its own open handle (never its id), and makes sure it
        is there. For a program that does nothing until the caller sends it its work (command_shell.py): one that acts
        by itself starts through ``wrap``, which joins the job first. ``process``: subprocess's or asyncio's."""
        transport = getattr(process, "_transport", None)
        started = process if transport is None else transport.get_extra_info("subprocess")
        handle = int(started._handle)
        if not self.handle or not self.api.AssignProcessToJobObject(self.handle, handle):
            raise RuntimeError("Cannot own the started process")
        if not self.contains(handle):
            raise RuntimeError("Cannot own the started process")

    def pids(self) -> set[int] | None:
        """The ids of the processes in the job now; None once it's closed, or if they can't be
        read. Batch 266b: whether a port's listener is the job's own."""
        if not self.handle:
            return None
        listing = ProcessIds()
        if not self.api.QueryInformationJobObject(
            self.handle, 3, ctypes.byref(listing), ctypes.sizeof(listing), None
        ):  # 3: JobObjectBasicProcessIdList
            return None
        count = listing.NumberOfProcessIdsInList
        if count > len(listing.ProcessIdList) or listing.NumberOfAssignedProcesses > count:
            return None  # A partial listing is never reported as the whole job.
        return {int(listing.ProcessIdList[index]) for index in range(count)}

    def contains(self, process_handle: Any) -> bool:
        """Whether this exact open process handle is in the job (never a reusable PID)."""
        if not self.handle or not process_handle:
            return False
        belongs = wintypes.BOOL()
        if not self.api.IsProcessInJob(process_handle, self.handle, ctypes.byref(belongs)):
            raise OSError("Native worker job membership could not be verified")
        return bool(belongs.value)

    def release(self) -> None:
        """Lets the job go without ending what is still in it: its limits are taken off first, so its programs run on by
        themselves. If Windows refuses that, they end with the job, as ``close`` does."""
        if self.handle:
            none = ExtendedLimits()
            self.api.SetInformationJobObject(self.handle, 9, ctypes.byref(none), ctypes.sizeof(none))
        self.close()

    def close(self) -> None:
        if self.handle:
            self.api.CloseHandle(self.handle)
            self.handle = None


def bootstrap() -> int:
    if len(sys.argv) < 3 or not re.fullmatch(r"Local\\private-local-bot-[a-f0-9]{40}", sys.argv[1]):
        return 2
    api = kernel()
    handle = api.OpenJobObjectW(0x1, False, sys.argv[1])  # ASSIGN_PROCESS only
    if not handle:
        return 3
    assigned = api.AssignProcessToJobObject(handle, api.GetCurrentProcess())
    # Parent keeps the sole owning handle. If it has already died, closing this
    # handle kills this bootstrap before it can launch the specialist.
    api.CloseHandle(handle)
    if not assigned:
        return 4
    process = subprocess.Popen(  # noqa: S603 -- parent-validated executable, no shell
        sys.argv[2:],
        stdin=sys.stdin,
        stdout=sys.stdout,
        stderr=sys.stderr,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    code = process.wait()
    # A Windows exit status at or above 2**31 (an NTSTATUS, such as 0xC0000135 for a missing
    # DLL) as the signed int SystemExit can carry: it was 0xFFFFFFFF before (batch 308).
    return code - 2**32 if code >= 2**31 else code


if __name__ == "__main__":
    raise SystemExit(bootstrap())
