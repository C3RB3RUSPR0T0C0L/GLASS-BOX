from __future__ import annotations

AUTHORIZATION_PHRASE = "I-AUTHORIZE-THIS-LAB"
DEFAULT_PORT = 8765
MAX_EVENT_BYTES = 64 * 1024
PROGRAM = "glassbox"

TECHNIQUES = {
    "T1124": "System Time Discovery",
    "T1082": "System Information Discovery",
    "T1033": "System Owner/User Discovery",
    "T1016": "System Network Configuration Discovery",
    "T1057": "Process Discovery",
    "T1083": "File and Directory Discovery",
    "T1518": "Software Discovery",
    "T1059.006": "Python",
    "T1105": "Ingress Tool Transfer (canary simulation)",
    "T1005": "Data from Local System (canary only)",
    "T1074.001": "Local Data Staging (lab manifest)",
    "T1071.001": "Web Protocols (signed heartbeat)",
    "T1046": "Network Service Discovery (loopback only)",
    "T1070.004": "File Deletion (cleanup)",
}

PALETTE = {
    "cyan": "#57D7FF",
    "blue": "#5F87FF",
    "green": "#5CFF9D",
    "amber": "#FFD166",
    "red": "#FF5C77",
    "purple": "#C792EA",
    "orange": "#FF9F43",
    "muted": "#778899",
    "panel": "#18222E",
}
