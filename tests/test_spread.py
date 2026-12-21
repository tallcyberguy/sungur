"""Findings by rule over all hosts, and the search in every artifact. python -m unittest tests.test_spread"""
import json
import unittest

from . import test_combined  # first: it sets the data folder that app reads when it is imported

from fastapi import HTTPException

from app import main, spread

at = test_combined.at


class Spread(test_combined.Base):
    def setUp(self):
        super().setUp()
        self.b = self.case("PC-1", "b" * 64, "pc-1")     # the same host, collected again
        self.c = self.case("SRV-2", "c" * 64, "srv-2")
        self.d = self.case("SRV-3", "d" * 64, "srv-3")
        self.facts(self.a, "2026-12-10T08:00:00Z"), self.facts(self.b, "2026-12-10 12:00:00 UTC")

    def findings(self, cid, rows):
        """rows: [(rule, level, time, summary)]; the n-th finding is about row n"""
        con = self.con(cid)
        con.execute("CREATE OR REPLACE TABLE findings(finding_id BIGINT, source VARCHAR, rule_id VARCHAR, rule_title VARCHAR, level VARCHAR, "
                    "mitre VARCHAR, ts TIMESTAMP, summary VARCHAR, node VARCHAR, row_id BIGINT, details VARCHAR, author VARCHAR, "
                    "rule_group VARCHAR, suppressed BOOLEAN)")
        for i, (rule, level, ts, text) in enumerate(rows):
            source, _, title = rule.rpartition("/")
            con.execute("INSERT INTO findings VALUES(?, ?, 'r', ?, ?, 'T1000', ?, ?, 'n', ?, '', '', '', false)",
                        [i, source or "hayabusa", title, level, ts, text, i])
        con.close()

    def spread(self, **kw):
        d = spread.findings(self.iid, **kw)
        return {g["title"]: {x["host"]: x["hits"] for x in g["hosts"]} for g in d["groups"]}

    def small(self):
        self.findings(self.a, [("Mimikatz", "critical", at(1), "one"), ("Logon", "low", at(2), "x"), ("Logon", "low", at(2), "x")])
        self.findings(self.b, [("Mimikatz", "critical", at(1), "one"), ("Mimikatz", "critical", at(7), "two"), ("Logon", "low", at(2), "x")])
        self.findings(self.c, [("Mimikatz", "critical", at(0), "one"), ("list:lolrmm/AnyDesk", "medium", at(3), "y")])

    def test_a_rule_is_shown_with_every_host_it_hit(self):
        self.small()
        # shared by both collections of PC-1: "one" once, and the logon twice, as often as in the collection that has it most
        self.assertEqual(self.spread(), {"Mimikatz": {"PC-1": 2, "SRV-2": 1}, "AnyDesk": {"SRV-2": 1}, "Logon": {"PC-1": 2}})
        d = spread.findings(self.iid)
        self.assertEqual((d["hosts"], d["failed"], d["by_level"], d["by_source"]),
                         (2, [], {"critical": 3, "medium": 1, "low": 2}, {"hayabusa": 5, "list:lolrmm": 1}))  # SRV-3 has no findings table
        g = d["groups"][0]
        self.assertEqual((g["title"], g["count"], g["first"], g["last"]), ("Mimikatz", 3, at(0), at(7)))
        self.assertEqual([(c["id"], c["hits"]) for x in g["hosts"] if x["host"] == "PC-1" for c in x["cases"]], [(self.a, 1), (self.b, 2)])

    def test_filters(self):
        self.small()
        self.assertEqual(self.spread(levels="critical,medium"), {"Mimikatz": {"PC-1": 2, "SRV-2": 1}, "AnyDesk": {"SRV-2": 1}})
        self.assertEqual(self.spread(sources="list:lolrmm"), {"AnyDesk": {"SRV-2": 1}})
        self.assertEqual(self.spread(q="mimi"), {"Mimikatz": {"PC-1": 2, "SRV-2": 1}})
        d = spread.findings(self.iid, levels="medium")  # the chips show what the other levels have
        self.assertEqual((d["by_level"], d["by_source"]), ({"critical": 3, "medium": 1, "low": 2}, {"list:lolrmm": 1}))

    def test_a_suppressed_rule_and_a_benign_row_do_not_count(self):
        self.small()
        for cid in (self.a, self.b, self.c):
            main.findings_suppress(cid, main.SuppressReq(source="hayabusa", title="Logon", suppressed=True))
        self.assertNotIn("Logon", self.spread())
        self.assertEqual(self.spread(suppressed=1)["Logon"], {"PC-1": 2})
        self.assertEqual(spread.findings(self.iid)["hidden"], 3)
        # "one" is cleared in the older collection: the copy in the newer one is the same event
        a = main.analyst(self.a)
        a["marks"] = {"n:0": {"node": "n", "row_id": 0, "verdict": "benign", "tags": [], "note": "", "db": main.db_stamp(self.a)}}
        main.save_analyst(self.a, a)
        self.assertEqual(self.spread()["Mimikatz"], {"PC-1": 1, "SRV-2": 1})
        self.assertEqual(self.spread(suppressed=1)["Mimikatz"], {"PC-1": 2, "SRV-2": 1})

    def test_a_host_whose_only_hit_is_benign_elsewhere_is_left_out(self):
        self.findings(self.a, [("Mimikatz", "critical", at(1), "one")]), self.findings(self.b, [("Mimikatz", "critical", at(1), "one")])
        main.save_analyst(self.a, {"marks": {"n:0": {"node": "n", "row_id": 0, "verdict": "benign", "tags": [], "note": "", "db": main.db_stamp(self.a)}}, "promoted": []})
        d = spread.findings(self.iid)
        self.assertEqual((d["groups"], sum(d["by_level"].values()), d["by_source"]), ([], 0, {}))

    def test_one_unreadable_collection_does_not_hide_the_others(self):
        self.small()
        con = self.con(self.c)
        con.execute("ALTER TABLE findings RENAME rule_title TO broken")
        con.close()
        d = spread.findings(self.iid)
        self.assertEqual((len(d["failed"]), [g["title"] for g in d["groups"]]), (1, ["Mimikatz", "Logon"]))

    def test_unknown_investigation(self):
        with self.assertRaises(HTTPException) as e:
            spread.findings("0" * 12)
        self.assertEqual(e.exception.status_code, 404)


class Search(test_combined.Base):
    def count(self, cid, table):
        con = self.con(cid)
        con.execute("DROP TABLE IF EXISTS nodes")
        con.execute('CREATE TABLE nodes(id VARCHAR, "table" VARCHAR, label VARCHAR, count BIGINT, "group" VARCHAR, hide VARCHAR, status VARCHAR, note VARCHAR)')
        for node, label in table.items():
            con.execute(f"INSERT INTO nodes SELECT ?, ?, ?, count(*), 'g', '[]', 'ok', '' FROM p_{node}", [node, "p_" + node, label])
        con.close()

    def setUp(self):
        super().setUp()
        self.timeline(self.a, [(at(5), "ran C:\\Tools\\mimikatz.exe"), (at(3), "logon CORP\\john.doe from 10.0.0.1"),
                               (at(4), "logon john.doe2 from 10.0.0.12"), (at(1), "100% sure_thing"), (at(2), "100 sureXthing")])
        con = self.con(self.a)
        con.execute("CREATE TABLE p_j(row_id BIGINT, n BIGINT, data VARCHAR, list VARCHAR[])")
        con.execute("INSERT INTO p_j VALUES(7, 1, ?, ['a', 'B Mimikatz'])", [json.dumps({"path": "C:\\Tools\\mimikatz.exe"})])
        con.execute("CREATE VIEW p_v AS SELECT * FROM p_n")
        con.close()
        self.count(self.a, {"n": "Things", "j": "Records", "v": "Things again"})

    def hits(self, q, match=""):
        d = spread.search(self.a, q, match)
        return {h["node"]: h["rows"] for h in d["hits"]}

    def test_text_is_found_in_every_artifact_once(self):
        self.assertEqual(self.hits("MIMIKATZ"), {"n": 1, "j": 1})  # the view only shows rows of p_n again
        self.assertEqual(self.hits("C:\\Tools\\mimikatz.exe"), {"n": 1, "j": 1})  # JSON doubles the backslash
        self.assertEqual(self.hits("nothing like it"), {})

    def test_time_and_earliest_row(self):
        d = spread.search(self.a, "john.doe")
        self.assertEqual([(h["rows"], h["first"], h["last"], h["row"], h["text"]) for h in d["hits"]],
                         [(2, at(3), at(4), 1, "logon CORP\\john.doe from 10.0.0.1")])
        self.assertEqual([(h["first"], h["row"]) for h in spread.search(self.a, "B Mimikatz")["hits"]], [(None, 7)])  # no time

    def test_an_address_counts_as_a_whole_by_itself(self):
        self.assertEqual((self.hits("10.0.0.1"), self.hits("10.0.0.1", "part")), ({"n": 1}, {"n": 2}))
        self.assertEqual((self.hits("john.doe"), self.hits("john.doe", "whole")), ({"n": 2}, {"n": 1}))
        d = spread.search(self.a, " 10.0.0.1:443 ")
        self.assertEqual((d["value"], d["whole"], len(d["hits"])), ("10.0.0.1", True, 1))

    def test_signs_with_a_meaning_in_sql_are_plain_text(self):
        self.assertEqual(self.hits("100% sure_thing"), {"n": 1})
        self.assertEqual((self.hits("' OR 1=1 --"), self.hits("%%%"), self.hits("!!!")), ({}, {}, {}))

    def test_the_artifact_page_shows_the_same_rows(self):
        for q, whole in (("mimikatz", False), ("C:\\Tools\\mimikatz.exe", False), ("john.doe", False), ("john.doe", True), ("10.0.0.1", True)):
            for h in spread.search(self.a, q, "whole" if whole else "part")["hits"]:
                self.assertEqual(main.rows(self.a, h["node"], ioc=q, part=int(not whole))["total"], h["rows"], (q, h["node"]))

    def test_refused(self):
        for q, match in (("ab", ""), ("  a  ", ""), ("x" * 1001, ""), ("abc", "other")):
            with self.assertRaises(HTTPException) as e:
                spread.search(self.a, q, match)
            self.assertEqual(e.exception.status_code, 400)
        with self.assertRaises(HTTPException) as e:
            spread.search("0" * 12, "abc")
        self.assertEqual(e.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
