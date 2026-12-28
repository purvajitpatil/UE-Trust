"""Events, classes and time constants shared by every component.

Telemetry is a stream of control-plane events, one record per event:
ts (Unix seconds), supi, event, cell, source, and optionally cause and label.
The same record comes from AMF and SMF notifications, from the testbed's
telemetry CSV, from the free5GC log and from the generator.
"""

WINDOW_S = 5          # tumbling window from the project notes
PAIR_S = 60           # two events further apart than this are not compared
SHORT_S = 30
LONG_S = 300          # how far back a score looks
HORIZON_S = LONG_S + PAIR_S     # events needed for one score

EVENTS = [
    "REG_REQ", "REG_ACCEPT", "REG_REJECT", "DEREG_REQ",
    "AUTH_INIT", "AUTH_SUCC", "AUTH_FAIL",
    "PDU_EST", "PDU_REL",
    "CM_CONNECTED", "CM_IDLE",
    "HO_INIT", "HO_COMP", "LOC_UPDATE",
]
CODE = {e: i for i, e in enumerate(EVENTS)}

# What an NWDAF can learn by subscribing to the testbed's patched AMF and SMF.
# There is no notification for a failed authentication, a registration request
# or a handover.
SUBSCRIPTION_EVENTS = {"REG_ACCEPT", "DEREG_REQ", "PDU_EST", "PDU_REL",
                       "CM_CONNECTED", "CM_IDLE", "LOC_UPDATE"}

NORMAL = "normal"
CLASSES = [NORMAL, "reg_flood", "brute_force", "impossible_travel", "ping_pong", "spoofing"]
# Generated for testing only and never shown to a model during training.
UNSEEN = ["imsi_catching"]
SOURCES = ("synthetic", "testbed")
