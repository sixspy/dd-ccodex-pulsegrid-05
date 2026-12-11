"""分阶段管道：入箱 → 校验 → 遥测册或隔离廊。链路帧只拨计数。

cut05 武装（乙路径，单选口径）：I/S/U 乱序片段一律转隔离廊「待裁定」，
命中乱序的公共地址在本批内整段隔离——链路相位、序号、计数全部回滚到批前
快照，遥测册对该段零增；待裁定期间该对端前进灯熄灭，裁定只改判隔离行，
永不晋升正式。两路乱序流并发冲击由进程内重入锁串行化，杜绝两边同时推进。
"""

from __future__ import annotations

import threading

from pulsegrid.asdu.cot_book import cot_fits
from pulsegrid.asdu.decode import AsduView, decode_asdu
from pulsegrid.asdu.measurand import ENGINEERING_TYPES
from pulsegrid.asdu.type_catalog import TypeCatalog
from pulsegrid.link.apci import parse_apci
from pulsegrid.link.seq_window import PeerSlot
from pulsegrid.pipeline.hexbody import FrameSlice, HexSyntax, ca_hint, parse_hex, split_apdu
from pulsegrid.pipeline.reasons import explain
from pulsegrid.pipeline.verdict import FrameVerdict
from pulsegrid.store.sqlite_store import SqliteStore
from pulsegrid.yard.catalog import Point, YardBook, kind_accepts

DISORDER_CODE = "ISU_DISORDER"


def _blend_limit(point: Point, type_id: int, numeric: float | None, quality: str) -> str:
    if numeric is None or type_id not in ENGINEERING_TYPES:
        return quality
    extra = ""
    if point.low is not None and numeric < point.low:
        extra = "越下限"
    elif point.high is not None and numeric > point.high:
        extra = "越上限"
    if not extra:
        return quality
    if not quality or quality == "正常":
        return extra
    return f"{quality}、{extra}"


class Dispatcher:
    def __init__(self, store: SqliteStore, yard: YardBook, catalog: TypeCatalog):
        self.store = store
        self.yard = yard
        self.catalog = catalog
        # cut05 争用防线：串行化所有入册，两路乱序流不可能同时推进。
        self._lock = threading.RLock()

    def pipeline_lock(self):
        """对外暴露的管道串行锁，裁定与入册互斥。"""
        return self._lock

    def preview(self, hex_body: str, note: str, badge: str) -> dict:
        slices = self._slices(hex_body)
        with self._lock:
            slots = self._load_slots()
            verdicts = self._walk(slices, slots, badge, note, persist=False)
        return {"frames": [item.to_dict() for item in verdicts]}

    def ingest(self, *, badge: str, batch_no: str, hex_body: str, note: str) -> dict:
        slices = self._slices(hex_body)
        with self._lock, self.store.transaction():
            slots = self._load_slots()
            snapshots = {ca: slot.snapshot() for ca, slot in slots.items()}
            verdicts = self._walk(slices, slots, badge, note, persist=True)
            tainted = {
                item.common_addr
                for item in verdicts
                if item.disposition == "quarantine" and item.reason_code == DISORDER_CODE
            }
            tainted.discard(None)
            if tainted:
                verdicts = self._freeze_tainted(verdicts, slots, snapshots, tainted)
            inbox_id = self.store.insert_inbox(batch_no, hex_body.strip(), note, len(verdicts), badge)
            ledger_rows = 0
            quarantine_rows = 0
            for item in verdicts:
                if item.disposition == "ledger":
                    for obj in item.objects:
                        self.store.insert_telemetry(
                            {
                                "inbox_id": inbox_id,
                                "batch_no": batch_no,
                                "frame_index": item.index,
                                "type_id": item.type_id,
                                "type_name": item.type_name,
                                "cot": item.cot,
                                "cot_name": item.cot_name,
                                "common_addr": item.common_addr,
                                "ioa": obj["ioa"],
                                "value_text": obj["value_text"],
                                "quality": obj["quality"],
                                "time_tag": obj["time_tag"],
                                "ns": item.ns if item.ns is not None else 0,
                                "nr": item.nr if item.nr is not None else 0,
                                "bay_code": obj.get("bay_code") or item.bay_code,
                            }
                        )
                        ledger_rows += 1
                elif item.disposition == "quarantine":
                    self.store.insert_quarantine(
                        {
                            "inbox_id": inbox_id,
                            "batch_no": batch_no,
                            "frame_index": item.index,
                            "reason_code": item.reason_code,
                            "reason_text": item.reason_text,
                            "hex_slice": item.hex_slice,
                            "type_id": item.type_id,
                            "common_addr": item.common_addr,
                            "ioa": item.ioa,
                        }
                    )
                    quarantine_rows += 1
            for ca, slot in slots.items():
                if ca in tainted:
                    # 乱序对端整段回滚：批前不存在的槽位直接丢弃，存在的槽位已恢复快照，均不写盘。
                    continue
                if slot.dirty:
                    self.store.save_link(slot.to_row())
        return {
            "inbox_id": inbox_id,
            "batch_no": batch_no,
            "frame_count": len(verdicts),
            "ledger_rows": ledger_rows,
            "quarantine_rows": quarantine_rows,
            "disorder_cas": sorted(ca for ca in tainted if ca is not None),
            "frames": [item.to_dict() for item in verdicts],
        }

    def _freeze_tainted(
        self,
        verdicts: list[FrameVerdict],
        slots: dict[int, PeerSlot],
        snapshots: dict[int, PeerSlot],
        tainted: set[int],
    ) -> list[FrameVerdict]:
        """乱序对端本批所有帧统一改判隔离，并把链路槽位恢复到批前快照。"""
        for ca in tainted:
            slot = slots.get(ca)
            snap = snapshots.get(ca)
            if slot is not None and snap is not None:
                slot.restore(snap)
        rewritten: list[FrameVerdict] = []
        for item in verdicts:
            if item.common_addr in tainted and item.reason_code != DISORDER_CODE:
                # 整段连坐：同对端本批其余拒帧（含 LINK_STOPPED/SEQ_GAP 等）统一改判乱序，
                # 原始原因并入说明，隔离廊内全部以 ISU_DISORDER 挂「待裁定」。
                origin = item.reason_text or item.reason_code
                detail = explain(DISORDER_CODE, f"公共地址{item.common_addr}本批已现乱序，整段禁推进（原判：{origin}）")
                item.disposition = "quarantine"
                item.reason_code = DISORDER_CODE
                item.reason_text = detail
                item.summary = detail
                item.objects = []
            rewritten.append(item)
        return rewritten

    def _slices(self, hex_body: str) -> list[FrameSlice]:
        buf = parse_hex(hex_body)
        slices = split_apdu(buf)
        if not slices:
            raise HexSyntax("没有可切的字节")
        if len(slices) > 64:
            raise HexSyntax("单批帧数超过64")
        return slices

    def _load_slots(self) -> dict[int, PeerSlot]:
        return {int(row["common_addr"]): PeerSlot.from_row(row) for row in self.store.list_link_board()}

    def _slot_for(self, slots: dict[int, PeerSlot], common_addr: int) -> PeerSlot | None:
        if common_addr != 0 and not self.yard.has_ca(common_addr):
            return None
        if common_addr not in slots:
            if common_addr == 0:
                slots[0] = PeerSlot.fresh(0, "链路广播")
            else:
                k_max, w_max = self.yard.window_of(common_addr)
                slots[common_addr] = PeerSlot.fresh(
                    common_addr,
                    self.yard.peer_name(common_addr),
                    self.yard.phase_of(common_addr),
                    k_max,
                    w_max,
                )
        return slots[common_addr]

    def _walk(self, slices, slots, badge: str, note: str, persist: bool) -> list[FrameVerdict]:
        del persist  # 预览与入册同走一条裁决链，保证两面临摹一致
        hinted = ca_hint(note)
        focus: int | None = None
        verdicts: list[FrameVerdict] = []
        for index, piece in enumerate(slices):
            hx = piece.raw.hex()
            if piece.garbage:
                verdicts.append(self._bad(index, hx, "BAD", "APCI_START", "出现无法对齐的字节"))
                continue
            if piece.broken:
                detail = "声明长度超出剩余缓冲" if piece.declared is not None else "长度字节缺失"
                verdicts.append(self._bad(index, hx, "BAD", "APCI_LEN", detail))
                continue
            apci = parse_apci(piece.raw)
            if apci.error:
                verdicts.append(self._bad(index, hx, "BAD", apci.error, ""))
                continue
            if apci.kind == "U":
                verdicts.append(self._on_u(index, hx, apci, slots, hinted, focus))
                continue
            if apci.kind == "S":
                verdicts.append(self._on_s(index, hx, apci, slots, hinted, focus))
                continue
            verdict, focus_ca = self._on_i(index, hx, apci, slots, badge)
            if focus_ca is not None:
                focus = focus_ca
            verdicts.append(verdict)
        return verdicts

    def _pick_ca(self, hinted: int | None, focus: int | None) -> int:
        if hinted is not None:
            return hinted
        if focus is not None:
            return focus
        return 0

    def _on_u(self, index, hx, apci, slots, hinted, focus) -> FrameVerdict:
        common = self._pick_ca(hinted, focus)
        slot = self._slot_for(slots, common)
        if slot is None:
            return self._bad(index, hx, "U", "CA_UNKNOWN", f"公共地址{common}", common_addr=common)
        decision = slot.note_u(apci.u_name)
        if not decision.ok:
            return self._bad(
                index, hx, "U", decision.reason, decision.detail, common_addr=common
            )
        return FrameVerdict(
            index, "U", "link", f"{apci.u_label} · {slot.peer_name}",
            common_addr=common, hex_slice=hx,
        )

    def _on_s(self, index, hx, apci, slots, hinted, focus) -> FrameVerdict:
        common = self._pick_ca(hinted, focus)
        slot = self._slot_for(slots, common)
        if slot is None:
            return self._bad(index, hx, "S", "CA_UNKNOWN", f"公共地址{common}", common_addr=common, nr=apci.nr)
        decision = slot.note_s(apci.nr or 0)
        if not decision.ok:
            return self._bad(
                index, hx, "S", decision.reason, decision.detail,
                common_addr=common, nr=apci.nr,
            )
        return FrameVerdict(
            index, "S", "link", f"监视确认 N(R)={apci.nr} · {slot.peer_name}",
            common_addr=common, nr=apci.nr, hex_slice=hx,
        )

    def _on_i(self, index, hx, apci, slots, badge) -> tuple[FrameVerdict, int | None]:
        if not apci.asdu:
            return self._bad(index, hx, "I", "ASDU_SHORT", "", ns=apci.ns, nr=apci.nr), None
        view = decode_asdu(apci.asdu, self.catalog)
        if view.error_code:
            return self._from_view(index, hx, view, "quarantine", view.error_code, view.error_text, apci.ns, apci.nr), view.common_addr or None
        if not cot_fits(view.direction, view.cot):
            return self._from_view(index, hx, view, "quarantine", "COT_MISMATCH", "", apci.ns, apci.nr), view.common_addr
        shaped, clash = self._shape_objects(view)
        if clash is not None:
            code, detail, ioa, bay = clash
            verdict = self._from_view(index, hx, view, "quarantine", code, detail, apci.ns, apci.nr)
            verdict.ioa = ioa
            verdict.bay_code = bay
            verdict.objects = []
            return verdict, view.common_addr
        slot = self._slot_for(slots, view.common_addr)
        if slot is None:
            return self._from_view(index, hx, view, "quarantine", "CA_UNKNOWN", "", apci.ns, apci.nr), None
        decision = slot.accept_i(apci.ns or 0, apci.nr or 0, badge)
        if not decision.ok:
            verdict = self._from_view(index, hx, view, "quarantine", decision.reason, decision.detail, apci.ns, apci.nr)
            verdict.objects = []
            return verdict, view.common_addr
        if view.formal == 0:
            slot.u_testfr += 1
            summary = "、".join(obj["value_text"] for obj in shaped) or view.type_name
            verdict = self._from_view(index, hx, view, "link", "", "", apci.ns, apci.nr)
            verdict.summary = f"测试不入册 · {summary}"
            verdict.objects = shaped
            return verdict, view.common_addr
        verdict = self._from_view(index, hx, view, "ledger", "", "", apci.ns, apci.nr)
        verdict.objects = shaped
        verdict.summary = "、".join(obj["value_text"] for obj in shaped) or view.type_name
        if shaped:
            verdict.ioa = shaped[0]["ioa"]
            verdict.bay_code = shaped[0]["bay_code"]
        return verdict, view.common_addr

    def _shape_objects(self, view: AsduView):
        shaped: list[dict] = []
        for obj in view.objects:
            ok, code, bay = self.yard.allow(view.common_addr, obj.ioa, view.direction)
            if not ok:
                return [], (code, "", obj.ioa, bay)
            point = self.yard.point_at(view.common_addr, obj.ioa)
            if point is not None and not kind_accepts(point.kind, view.type_id):
                return [], ("KIND_CLASH", f"{point.name}是{point.kind}", obj.ioa, bay)
            text = obj.value_text
            quality = obj.quality
            if point is not None:
                text = f"{point.name} {obj.value_text}"
                if obj.numeric is not None and point.unit and view.type_id in ENGINEERING_TYPES:
                    text = f"{text} {point.unit}"
                quality = _blend_limit(point, view.type_id, obj.numeric, quality)
            shaped.append(
                {
                    "ioa": obj.ioa,
                    "value_text": text,
                    "quality": quality,
                    "time_tag": obj.time_tag,
                    "bay_code": bay,
                    "raw_hex": obj.raw_hex,
                }
            )
        return shaped, None

    def _bad(self, index, hx, kind, code, detail, common_addr=None, ns=None, nr=None) -> FrameVerdict:
        return FrameVerdict(
            index=index,
            kind=kind,
            disposition="quarantine",
            summary=explain(code, detail),
            reason_code=code,
            reason_text=explain(code, detail),
            common_addr=common_addr,
            ns=ns,
            nr=nr,
            hex_slice=hx,
        )

    def _from_view(self, index, hx, view: AsduView, disposition, code, detail, ns, nr) -> FrameVerdict:
        reason = explain(code, detail) if code else ""
        ioa = view.objects[0].ioa if view.objects else None
        return FrameVerdict(
            index=index,
            kind="I",
            disposition=disposition,
            summary=reason or view.type_name,
            reason_code=code,
            reason_text=reason,
            type_id=view.type_id,
            type_name=view.type_name,
            cot=view.cot,
            cot_name=view.cot_name,
            common_addr=view.common_addr,
            ioa=ioa,
            ns=ns,
            nr=nr,
            hex_slice=hx,
        )
