"""Chronicle lanes: which stage of an attack a finding belongs to.

A finding's `mitre` text carries technique ids (`T1059.001`) and/or tactic names (Hayabusa short forms such as
`Exec`, `Persis`, `LatMov`, or Sigma tags such as `attack.lateral_movement`). Each finding goes to one lane, so each
hit is drawn once: the main tactic of its first technique id (the table below), else its first tactic name, else
"Other findings". Tactic names alone are not used first because tools list them in no particular order.
"""
import re

LANES = [  # (id, label) in kill-chain order
    ("prep", "Recon & preparation"),
    ("initial", "Initial access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privesc", "Privilege escalation"),
    ("evasion", "Defense evasion"),
    ("credential", "Credential access"),
    ("discovery", "Discovery"),
    ("lateral", "Lateral movement"),
    ("collection", "Collection"),
    ("c2", "Command and control"),
    ("exfil", "Exfiltration"),
    ("impact", "Impact"),
    ("other", "Other findings"),
]

TOKENS = {
    "recon": "prep", "reconnaissance": "prep", "resdev": "prep", "resource_development": "prep",
    "initaccess": "initial", "initial_access": "initial",
    "exec": "execution", "execution": "execution",
    "persis": "persistence", "persistence": "persistence",
    "privesc": "privesc", "privilege_escalation": "privesc",
    "evas": "evasion", "stealth": "evasion", "defimpair": "evasion", "defense_evasion": "evasion",
    "defense_impairment": "evasion",
    "credaccess": "credential", "credential_access": "credential",
    "disc": "discovery", "discovery": "discovery",
    "latmov": "lateral", "lateral_movement": "lateral",
    "collect": "collection", "collection": "collection",
    "c2": "c2", "command_and_control": "c2",
    "exfil": "exfil", "exfiltration": "exfil",
    "impact": "impact",
}

_T = {
    "prep": "1583 1584 1585 1586 1587 1588 1608 1595 1592 1589 1590 1591 1593 1594 1596 1597 1598",
    "initial": "1189 1190 1133 1200 1566 1091 1195 1199 1078",
    "execution": "1059 1203 1047 1053 1106 1129 1204 1569 1559 1072 1609 1610",
    "persistence": "1098 1197 1547 1037 1136 1543 1546 1574 1137 1505 1542 1176",
    "privesc": "1548 1134 1068",
    "evasion": "1027 1036 1055 1070 1112 1140 1202 1218 1220 1222 1480 1497 1553 1562 1564 1006 1014 1127 1211 "
               "1207 1216 1620",
    "credential": "1003 1110 1555 1552 1558 1556 1557 1212 1040 1056 1539 1606 1649",
    "discovery": "1007 1010 1012 1016 1018 1033 1046 1049 1057 1069 1082 1083 1087 1120 1124 1135 1201 1217 "
                 "1482 1518 1615 1614",
    "lateral": "1021 1570 1210 1534 1550 1563 1080",
    "collection": "1005 1039 1074 1113 1114 1115 1119 1123 1125 1185 1213 1560",
    "c2": "1071 1090 1095 1102 1105 1132 1219 1568 1571 1572 1573 1001 1008 1104",
    "exfil": "1020 1030 1041 1048 1567 1029 1011 1052",
    "impact": "1485 1486 1489 1490 1491 1496 1499 1529 1531 1561 1565",
}
TECHNIQUES = {f"T{t}": lane for lane, ids in _T.items() for t in ids.split()}

_WORD = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
_TECH = re.compile(r"(?i)\bT\d{4}")


def lanes_of(mitre: str) -> list:
    return [lane_of(mitre)]


def lane_of(mitre: str) -> str:
    return _all_lanes(mitre)[0]


def _all_lanes(mitre: str) -> list:
    out = []
    for t in _TECH.findall(mitre or ""):
        lane = TECHNIQUES.get(t.upper())
        if lane and lane not in out:
            out.append(lane)
    text = (mitre or "").replace("attack.", " ").replace("-", "_")
    for w in _WORD.findall(text):
        lane = TOKENS.get(w.lower())
        if lane and lane not in out:
            out.append(lane)
    return out or ["other"]
