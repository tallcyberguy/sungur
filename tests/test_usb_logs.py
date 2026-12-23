"""USB devices, holes in event logs, logging switched off, where to look next. python -m unittest tests.test_usb_logs"""
import types
import unittest
from datetime import datetime

import duckdb

from .test_conclusions import ROW, Base
from .test_iris import req

from app import conclusions as con, evidence as ev, store  # noqa: E402
from app.pipeline import detect, registry, usb  # noqa: E402

BERLIN = {"bias": -60, "standard": 0, "daylight": -60, "to_standard": (10, 0, 5, 3, 0), "to_daylight": (3, 0, 5, 2, 0)}
SYDNEY = {"bias": -600, "standard": 0, "daylight": -60, "to_standard": (4, 0, 1, 3, 0), "to_daylight": (10, 0, 1, 2, 0)}
TURKEY = {"bias": -180, "standard": 0, "daylight": -60, "to_standard": None, "to_daylight": None}
BOX, DUCK, PC = "{aaaaaaaa-0000-0000-0000-000000000001}", "{aaaaaaaa-0000-0000-0000-000000000002}", usb.NO_CONTAINER[0]


def entry(did, container, kind=None, name=None, first=None):
    return {"id": did, "container": container, "kind": kind, "name": name, "written": None, "first": first, "connected": None, "removed": None}


STICK = [entry(r"USB\VID_0781&PID_5567\4C5300", BOX, "storage", "USB Mass Storage Device", "2026-01-05 10:00:00"),
         entry(r"USBSTOR\Disk&Ven_Example&Prod_Stick&Rev_1.0\4C5300&0", BOX, "storage", "Example Stick")]
DUCKY = [entry(r"USB\VID_03EB&PID_2403\7&1a2b&0&1", DUCK), entry(r"USB\VID_03EB&PID_2403&MI_00\8&1&0&0000", DUCK, "storage"),
         entry(r"HID\VID_03EB&PID_2403&MI_01\9&1&0&0000", DUCK, "keyboard")]


def found(con_, node, table):
    """{rule id: [summary]} of the shipped rules on one node."""
    out = {}
    col = types.SimpleNamespace(add=lambda *a, **k: out.setdefault(k["rule_id"], []).append(k["summary"]))
    log = []
    ctx = types.SimpleNamespace(con=con_, nodes=[{"id": node, "table": table, "status": "ok"}], log=lambda m, **k: log.append(m), add_run=lambda *a, **k: None)
    detect.own_rules(ctx, col)
    assert not log, log
    return out


class Time(unittest.TestCase):
    def test_to_utc(self):
        for z, local, want in ((BERLIN, (2026, 1, 5, 12), (2026, 1, 5, 11)), (BERLIN, (2026, 7, 5, 12), (2026, 7, 5, 10)),
                               (BERLIN, (2026, 3, 29, 1), (2026, 3, 29, 0)), (BERLIN, (2026, 3, 29, 4), (2026, 3, 29, 2)),
                               (SYDNEY, (2026, 1, 5, 12), (2026, 1, 5, 1)), (SYDNEY, (2026, 7, 5, 12), (2026, 7, 5, 2)),
                               (TURKEY, (2026, 7, 5, 12), (2026, 7, 5, 9))):
            self.assertEqual(usb.to_utc(datetime(*local), z), datetime(*want), local)

    def test_setup_log_twice(self):
        c = duckdb.connect()
        c.execute("""CREATE TABLE p_setupapi_log_line AS SELECT 1::BIGINT AS row_id, TIMESTAMP '2026-07-05 12:00:00' AS "Added Time", NULL::TIMESTAMP AS "End Time",
                     '2026-07-05T12:00:00.000' AS start_time, NULL::VARCHAR AS end_time, 'Device Install (Hardware initiated) - USB\\VID_0781&PID_5567\\4C5300' AS entry_type""")
        c.execute("CREATE TABLE timeline(ts TIMESTAMP, ts_desc VARCHAR, node VARCHAR, row_id BIGINT)")
        for _ in range(2):
            usb.fix_setup_log(c, BERLIN)
            self.assertEqual(c.execute("SELECT * FROM timeline").fetchall(), [(datetime(2026, 7, 5, 10), "Added Time", "setupapi_log_line", 1)])
        self.assertEqual(usb.setup_log(c), [(r"USB\VID_0781&PID_5567\4C5300", "2026-07-05 10:00:00")])


class Devices(unittest.TestCase):
    def rows(self, entries, log=()):
        return [dict(zip(usb.COLS, r)) for r in usb.devices(entries, list(log), "SYSTEM")]

    def rules(self, entries, log=()):
        c = duckdb.connect()
        registry.make_table(c, "usb_devices", usb.COLS, usb.devices(entries, list(log), "SYSTEM"), usb.TIMES)
        return found(c, "usb_devices", "usb_devices")

    def test_normal_stick(self):
        r, = self.rows(STICK, [(r"USB\VID_0781&PID_5567\4C5300", "2026-01-05 10:00:01")])
        self.assertEqual((r["name"], r["kinds"], r["vendor_id"], r["serial"], r["found_in"]), ("Example Stick", "storage", "0781", "4C5300", "registry and setup log"))
        self.assertEqual(self.rules(STICK), {})

    def test_keyboard_and_storage(self):
        self.assertEqual(self.rows(DUCKY)[0]["kinds"], "keyboard, storage")
        self.assertEqual(list(self.rules(DUCKY + STICK)), ["tv-usb-keyboard-storage"])
        keyboard = [entry(r"USB\VID_046D&PID_C31C\6&1&0&1", BOX), entry(r"HID\VID_046D&PID_C31C\7&1&0&0000", BOX, "keyboard")]
        self.assertEqual(self.rules(keyboard), {})

    def test_known_tool(self):
        self.assertEqual(list(self.rules([entry(r"USB\VID_F000&PID_FF01\ch0", BOX)])), ["tv-usb-attack-tool"])
        self.assertEqual(list(self.rules([entry(r"USB\VID_1234&PID_0001\5&1&0&1", BOX, name="DUCKY")])), ["tv-usb-attack-tool"])

    def test_only_in_log(self):
        r, = self.rows([], [(r"USB\VID_0781&PID_5567\4C5300", "2026-01-05 10:00:00"), (r"USB\ROOT_HUB30\4&1", "2026-01-05 09:00:00")])
        self.assertEqual((r["found_in"], r["First In Setup Log"], r["serial"]), ("setup log", "2026-01-05 10:00:00", "4C5300"))

    def test_not_usb(self):
        self.assertEqual(self.rows([entry(r"HID\{00001124-0000-1000-8000-00805f9b34fb}_VID&0002046d\8&1&0&0000", BOX, "mouse"),
                                    entry(r"HID\SYNA0001&COL01\5&1&0&0000", PC, "mouse")]), [])


class Logs(unittest.TestCase):
    def gaps(self, numbers, recovered=()):
        c = duckdb.connect()
        c.execute('CREATE TABLE p_windows_evtx_record(row_id BIGINT, "Creation Time" TIMESTAMP, channel VARCHAR, record_number VARCHAR, recovered VARCHAR, source VARCHAR)')
        for i, (n, rec) in enumerate([(n, "false") for n in numbers] + [(n, "true") for n in recovered]):
            c.execute("INSERT INTO p_windows_evtx_record VALUES(?, TIMESTAMP '2026-01-05 10:00:00', 'Security', ?, ?, 'Security.evtx')", [i, str(n), rec])
        return found(c, "windows_evtx_record", "p_windows_evtx_record").get("tv-evtx-record-gap", [])

    def test_removed_records(self):
        self.assertEqual(self.gaps([9, 10, 50, 51]), ["Security: records missing before number 50, the last one present is 10"])

    def test_rolled_over_or_whole(self):
        self.assertEqual(self.gaps(range(5000, 5050)), [])
        self.assertEqual(self.gaps([1, 2, 2, 3]), [])            # one record can have several rows
        self.assertEqual(self.gaps([500, 501], [3, 90]), [])     # recovered records are older than the log

    def test_switched_off(self):
        def flags(fn, values):
            hv, it = types.SimpleNamespace(ccs="\\ControlSet001", src="h", user=""), registry.Items()
            hv.key = lambda p: p if p in values else None
            hv.values = lambda p: [(*values[p], "REG_DWORD")] if values[p] else []
            hv.subkeys = lambda k: []
            fn(hv, it)
            return [r[8] for r in it.rows]
        self.assertEqual(flags(registry.logging_items, {r"{ccs}\Services\EventLog": ("Start", 2), r"{ccs}\Services\Sysmon64": ("Start", 2)}), [None, None])
        self.assertEqual(flags(registry.logging_items, {r"{ccs}\Services\Sysmon64": ("Start", 4)}), ["service Sysmon64 is disabled"])
        self.assertEqual(len(flags(registry.logging_items, {r"{ccs}\Control\MiniNt": None})), 1)
        sysmon = "\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\Microsoft-Windows-Sysmon/Operational"
        self.assertEqual(flags(registry.software_items, {sysmon: ("Enabled", 1)}), [None])
        self.assertEqual(flags(registry.software_items, {sysmon: ("Enabled", 0)}), ["event log Microsoft-Windows-Sysmon/Operational is switched off"])


class Next(Base):
    def test_unused_first(self):
        for case in (self.a, self.b):
            db = duckdb.connect(str(store.case_dir(case) / "case.duckdb"))
            db.execute("DELETE FROM nodes")
            db.execute("ALTER TABLE nodes ADD COLUMN ord INTEGER")
            db.execute("INSERT INTO nodes(id, \"table\", label, count, ord) VALUES ('tasks_xml', 'rows', 'Tasks', 3, 1), ('reg_autostart', 'rows', 'Autostart', 5, 2), "
                       "('wmi_persistence', 'rows', 'WMI', 0, 3), ('mft', 'rows', 'MFT', 9, 4)")
            db.close()
        i = self.make(type="persistence")
        self.assertEqual({p["case"] for s in con.look_next(self.iid, i)["sources"] for p in s["places"]}, {self.a, self.b})  # no rows yet: all hosts
        con.link(self.iid, i, ROW(case=self.a, node="tasks_xml", row=0), req())
        got = con.look_next(self.iid, i)["sources"]
        self.assertEqual([(s["source"], s["linked"]) for s in got], [("Autostart keys in the registry", False), ("Scheduled tasks", True)])
        self.assertEqual([(p["case"], p["rows"]) for p in got[0]["places"]], [(self.a, 5)])
        self.assertEqual(ev.look_next("other", [(self.a, "A")], set()), [])
        self.refused(404, con.look_next, self.iid, "nope")
