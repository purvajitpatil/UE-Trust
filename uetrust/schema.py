"""The telemetry record shared by every component.

One record describes one subscriber (SUPI) during one time window. Every
counter can be collected from a free5GC + UERANSIM testbed: see collector.py
for the exact log line or interface counter behind each one.
"""

WINDOW_S = 10

# Counted from the AMF and SMF logs.
CONTROL = [
    "reg_requests",          # registration requests carrying this SUCI
    "reg_accepts",           # registrations the AMF accepted
    "reg_rejects",           # registrations the AMF rejected
    "auth_requests",         # authentication challenges sent
    "auth_sync_failures",    # UE answered "synch failure"
    "auth_mac_failures",     # UE answered "MAC failure"
    "auth_res_failures",     # UE answered with a wrong RES*
    "auth_resync_rejects",   # home network refused the resynchronisation token
    "auth_rejects",          # AMF sent Authentication Reject
    "deregistrations",       # UE asked to leave
    "implicit_deregs",       # a new context for this SUPI displaced a live one
    "contexts_opened",       # NGAP UE contexts opened for this SUPI
    "gnb_count",             # distinct gNBs this SUPI appeared on
    "pdu_requests",          # PDU sessions created at the SMF
]
# Read from the UE tunnel interface.
USER = ["ul_bytes", "dl_bytes", "ul_packets", "dl_packets"]

COUNTERS = CONTROL + USER
KEYS = ["ts", "supi"]
META = ["source", "label", "profile", "episode"]

NORMAL, SPOOFING, BRUTE_FORCE = "normal", "spoofing", "brute_force"
CLASSES = [NORMAL, SPOOFING, BRUTE_FORCE]
# Generated for testing only and never shown to a model during training.
UNSEEN = ["signalling_storm", "data_flood"]
