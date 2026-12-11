"""接收序列与未确认积压窗口。模 32768，k 帧未见到 S 则不再收 I。

cut05 武装点（乙路径）：S 帧只许在「传输中」且确认序号不越窗；U 帧必须按
ACT/CON 配对、相位合法。乱序一律拒绝且不产生任何状态推进，由调度层整段隔离。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

MOD = 32768


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _forward_distance(got: int, base: int) -> int:
    """模 32768 下 got 相对 base 的前向距离（0..MOD-1）。"""
    return (got - base) % MOD


@dataclass
class WindowDecision:
    ok: bool
    reason: str
    detail: str


class SeqWindow:
    def __init__(self, expected_ns: int, unacked: int, last_nr: int, phase: str, k_max: int = 12, w_max: int = 8):
        self.expected_ns = expected_ns % MOD
        self.unacked = unacked
        self.last_nr = last_nr % MOD
        self.phase = phase or "传输中"
        self.k_max = k_max
        self.w_max = w_max

    def observe_i(self, ns: int, nr: int) -> WindowDecision:
        if self.phase == "停传":
            return WindowDecision(False, "LINK_STOPPED", "链路处于停传，I帧不入册")
        if self.unacked >= self.k_max:
            return WindowDecision(False, "BACKLOG", f"未确认I帧已达{self.unacked}，窗口k为{self.k_max}")
        got = ns % MOD
        if got != self.expected_ns:
            previous = (self.expected_ns - 1) % MOD
            if got == previous:
                return WindowDecision(False, "SEQ_DUP", f"序列{got}与上一帧重复")
            return WindowDecision(False, "SEQ_GAP", f"期望序列{self.expected_ns}，实收{got}")
        self.expected_ns = (got + 1) % MOD
        self.last_nr = nr % MOD
        self.unacked += 1
        return WindowDecision(True, "", "")

    def observe_s(self, nr: int) -> WindowDecision:
        self.last_nr = nr % MOD
        self.unacked = 0
        return WindowDecision(True, "", "")

    def check_s(self, nr: int) -> WindowDecision:
        """cut05：S 帧相位与确认序号校验，拒绝时不改动任何状态。"""
        if self.phase != "传输中":
            return WindowDecision(False, "ISU_DISORDER", f"链路{self.phase}期间不允许S帧到达")
        got = nr % MOD
        if got == self.last_nr:
            if self.unacked > 0:
                return WindowDecision(
                    False,
                    "ISU_DISORDER",
                    f"S帧N(R)={got}重复确认，仍有{self.unacked}帧未确认",
                )
            return WindowDecision(False, "ISU_DISORDER", f"S帧N(R)={got}无待确认I帧，属空确认乱序")
        distance = _forward_distance(got, self.last_nr)
        if distance > self.unacked:
            return WindowDecision(
                False,
                "ISU_DISORDER",
                f"S帧N(R)={got}越过未确认窗口（基线{self.last_nr}，在途{self.unacked}）",
            )
        return WindowDecision(True, "", "")

    def observe_u(self, uname: str) -> WindowDecision:
        if uname in {"STARTDT_ACT", "STARTDT_CON"}:
            self.phase = "传输中"
        elif uname in {"STOPDT_ACT", "STOPDT_CON"}:
            self.phase = "停传"
            self.unacked = 0
        return WindowDecision(True, "", "")

    def snapshot(self) -> dict:
        return {
            "expected_ns": self.expected_ns,
            "unacked": self.unacked,
            "last_nr": self.last_nr,
            "phase": self.phase,
            "k_max": self.k_max,
            "w_max": self.w_max,
        }


@dataclass
class PeerSlot:
    common_addr: int
    peer_name: str
    window: SeqWindow
    u_startdt: int = 0
    u_stopdt: int = 0
    u_testfr: int = 0
    s_frames: int = 0
    i_frames: int = 0
    holder: str = ""
    last_seen: str = ""
    dirty: bool = False
    # cut05：U 帧 ACT/CON 配对等待位，乱序的 U 帧不得拨相位。
    pending_start: bool = False
    pending_stop: bool = False
    pending_test: bool = False

    def _touch(self) -> None:
        self.last_seen = _stamp()
        self.dirty = True

    def snapshot(self) -> dict:
        """整槽快照，供乱序批次整段回滚，保证相位与序号零推进。"""
        return {
            "expected_ns": self.window.expected_ns,
            "unacked": self.window.unacked,
            "last_nr": self.window.last_nr,
            "phase": self.window.phase,
            "k_max": self.window.k_max,
            "w_max": self.window.w_max,
            "u_startdt": self.u_startdt,
            "u_stopdt": self.u_stopdt,
            "u_testfr": self.u_testfr,
            "s_frames": self.s_frames,
            "i_frames": self.i_frames,
            "holder": self.holder,
            "last_seen": self.last_seen,
            "dirty": self.dirty,
            "pending_start": self.pending_start,
            "pending_stop": self.pending_stop,
            "pending_test": self.pending_test,
        }

    def restore(self, snap: dict) -> None:
        self.window.expected_ns = int(snap["expected_ns"])
        self.window.unacked = int(snap["unacked"])
        self.window.last_nr = int(snap["last_nr"])
        self.window.phase = str(snap["phase"])
        self.window.k_max = int(snap["k_max"])
        self.window.w_max = int(snap["w_max"])
        self.u_startdt = int(snap["u_startdt"])
        self.u_stopdt = int(snap["u_stopdt"])
        self.u_testfr = int(snap["u_testfr"])
        self.s_frames = int(snap["s_frames"])
        self.i_frames = int(snap["i_frames"])
        self.holder = str(snap["holder"])
        self.last_seen = str(snap["last_seen"])
        self.dirty = bool(snap["dirty"])
        self.pending_start = bool(snap["pending_start"])
        self.pending_stop = bool(snap["pending_stop"])
        self.pending_test = bool(snap["pending_test"])

    def accept_i(self, ns: int, nr: int, badge: str) -> WindowDecision:
        if self.holder and badge and self.holder != badge and self.window.unacked > 0:
            return WindowDecision(False, "DUAL_MASTER", f"工牌{self.holder}仍占着未确认窗口")
        decision = self.window.observe_i(ns, nr)
        if not decision.ok:
            return decision
        if badge:
            self.holder = badge
        self.i_frames += 1
        self._touch()
        return decision

    def note_s(self, nr: int) -> WindowDecision:
        decision = self.window.check_s(nr)
        if not decision.ok:
            return decision
        applied = self.window.observe_s(nr)
        self.s_frames += 1
        self._touch()
        return applied

    def note_u(self, uname: str) -> WindowDecision:
        """cut05：先裁定 U 帧次序，合法才拨相位；乱序原样拒绝、零改动。"""
        decision = self._check_u(uname)
        if not decision.ok:
            return decision
        self.window.observe_u(uname)
        if uname.startswith("STARTDT"):
            self.u_startdt += 1
            if uname == "STARTDT_ACT":
                self.pending_start = True
            else:
                self.pending_start = False
        elif uname.startswith("STOPDT"):
            self.u_stopdt += 1
            if uname == "STOPDT_ACT":
                self.pending_stop = True
            else:
                self.pending_stop = False
        elif uname.startswith("TESTFR"):
            self.u_testfr += 1
            if uname == "TESTFR_ACT":
                self.pending_test = True
            else:
                self.pending_test = False
        self._touch()
        return WindowDecision(True, "", "")

    def _check_u(self, uname: str) -> WindowDecision:
        phase = self.window.phase
        if uname == "STARTDT_ACT":
            if self.pending_start:
                return WindowDecision(False, "ISU_DISORDER", "STARTDT激活未确认又来一帧激活")
            if phase == "传输中" and not self.pending_stop:
                return WindowDecision(False, "ISU_DISORDER", "链路已在传输中，STARTDT激活重复到达")
        elif uname == "STARTDT_CON":
            if not self.pending_start:
                return WindowDecision(False, "ISU_DISORDER", "未见STARTDT激活，确认帧乱序到达")
        elif uname == "STOPDT_ACT":
            if self.pending_stop:
                return WindowDecision(False, "ISU_DISORDER", "STOPDT激活未确认又来一帧激活")
            if phase == "停传":
                return WindowDecision(False, "ISU_DISORDER", "链路已停传，STOPDT激活重复到达")
        elif uname == "STOPDT_CON":
            if not self.pending_stop:
                return WindowDecision(False, "ISU_DISORDER", "未见STOPDT激活，确认帧乱序到达")
        elif uname == "TESTFR_ACT":
            if self.pending_test:
                return WindowDecision(False, "ISU_DISORDER", "TESTFR激活未确认又来一帧激活")
        elif uname == "TESTFR_CON":
            if not self.pending_test:
                return WindowDecision(False, "ISU_DISORDER", "未见TESTFR激活，确认帧乱序到达")
        return WindowDecision(True, "", "")

    def to_row(self) -> dict:
        snap = self.window.snapshot()
        return {
            "common_addr": self.common_addr,
            "peer_name": self.peer_name,
            "expected_ns": snap["expected_ns"],
            "unacked": snap["unacked"],
            "last_nr": snap["last_nr"],
            "phase": snap["phase"],
            "k_max": snap["k_max"],
            "w_max": snap["w_max"],
            "u_startdt": self.u_startdt,
            "u_stopdt": self.u_stopdt,
            "u_testfr": self.u_testfr,
            "s_frames": self.s_frames,
            "i_frames": self.i_frames,
            "holder_badge": self.holder,
            "last_seen": self.last_seen,
            "window_state": snap["phase"],
            "pending_start": 1 if self.pending_start else 0,
            "pending_stop": 1 if self.pending_stop else 0,
            "pending_test": 1 if self.pending_test else 0,
        }

    @classmethod
    def from_row(cls, row: dict) -> "PeerSlot":
        window = SeqWindow(
            expected_ns=int(row["expected_ns"]),
            unacked=int(row["unacked"]),
            last_nr=int(row["last_nr"]),
            phase=str(row["phase"]),
            k_max=int(row["k_max"]),
            w_max=int(row["w_max"]),
        )
        return cls(
            common_addr=int(row["common_addr"]),
            peer_name=str(row["peer_name"]),
            window=window,
            u_startdt=int(row["u_startdt"]),
            u_stopdt=int(row["u_stopdt"]),
            u_testfr=int(row["u_testfr"]),
            s_frames=int(row["s_frames"]),
            i_frames=int(row["i_frames"]),
            holder=str(row["holder_badge"] or ""),
            last_seen=str(row["last_seen"] or ""),
            pending_start=bool(row.get("pending_start", 0)),
            pending_stop=bool(row.get("pending_stop", 0)),
            pending_test=bool(row.get("pending_test", 0)),
        )

    @classmethod
    def fresh(cls, common_addr: int, peer_name: str, phase: str = "传输中", k_max: int = 12, w_max: int = 8) -> "PeerSlot":
        return cls(common_addr, peer_name, SeqWindow(0, 0, 0, phase, k_max, w_max), dirty=True)
