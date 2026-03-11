# config.py - CamHunter Pro constants and configuration

# ─── Port Groups ──────────────────────────────────────────────────────────────

CAMERA_PORTS = [
    80, 443, 554, 8080, 8443, 8554, 8000, 8008, 8090,
    5000, 5543, 5544, 37777, 37778, 34567, 34599,
    9000, 9001, 6666, 8888, 7000, 7001, 7080,
    1935, 3702, 49152, 60000, 8899,10554,8100 ]

RTSP_PORTS = [554, 8554, 5543, 5544, 8000, 37777, 5000, 8899, 10554, 8100]
HTTP_PORTS  = [80, 443, 8080, 8443, 8888, 9000, 8008, 7080, 8090]
ONVIF_PORTS = [3702, 80, 8080]

# ─── Detection Keywords ───────────────────────────────────────────────────────

CAMERA_KEYWORDS = [
    "camera", "cam", "webcam", "ipcam", "ip cam", "ip camera", "ipcamera",
    "ip_camera", "netcam", "videoserver", "videostream",
    "rtsp", "onvif", "mjpeg", "mpeg4", "h264", "h265", "hevc",
    "snapshot", "livestream", "live stream", "ptz",
    "surveillance", "nvr", "dvr", "cctv", "security camera", "spy cam",
    "hidden cam", "monitor", "motion detect",
    "hikvision", "dahua", "axis", "foscam", "reolink", "amcrest",
    "vivotek", "hanwha", "bosch", "pelco", "geovision", "uniview",
    "wisenet", "lorex", "zmodo", "wansview", "tapo", "eufy", "arlo",
    "wyze", "nest cam", "ring",
]

CAMERA_PROBE_PATHS = [
    "/", "/index.htm", "/index.html", "/login.html", "/login.asp",
    "/cgi-bin/viewer/video.jpg", "/snapshot.cgi", "/onvif/device_service",
    "/ISAPI/System/deviceInfo", "/cgi-bin/api.cgi",
    "/live", "/stream", "/video", "/cam", "/mjpg/video.mjpg",
    "/doc/page/login.asp", "/login/login.htm",
]

# ─── MAC Vendor OUI Database ──────────────────────────────────────────────────

CAMERA_VENDORS = {
    "Hikvision": [
        "34:EA:34", "44:19:B6", "54:C4:15", "8C:E7:48", "BC:AD:28",
        "C0:56:E3", "D0:27:88", "E8:62:00", "A0:C0:C7", "28:57:BE",
        "24:28:FD", "70:5D:CC", "18:68:CB", "4C:BD:8F",
    ],
    "Dahua": [
        "3C:EF:8C", "4C:11:BF", "90:02:A9", "9C:A5:25", "E0:50:8B",
        "B4:A3:82", "48:0B:BB", "08:ED:ED", "34:BD:C8",
    ],
    "Axis":           ["00:40:8C", "AC:CC:8E", "B8:A4:4F", "00:50:5A"],
    "Foscam":         ["C4:D9:87", "6A:83:E7", "9E:B6:D0"],
    "Reolink":        ["EC:71:DB", "18:1D:EA", "C4:00:22"],
    "Amcrest":        ["9C:8E:CD", "2C:AA:8E"],
    "Vivotek":        ["00:02:D1"],
    "Hanwha/Wisenet": ["00:09:18", "34:2B:EF"],
    "Uniview":        ["E4:24:6C", "00:E0:4C"],
    "TP-Link/Tapo":   ["50:D4:F7", "98:DA:C4", "60:32:B1", "B0:BE:76", "3C:84:6A"],
    "Grandstream":    ["00:0B:82", "00:1F:F4"],
    "Wyze":           ["2C:AA:8E", "D0:3F:27"],
    "Arlo":           ["20:6D:31", "4A:B1:97"],
    "Eufy/Anker":     ["F4:42:8F", "E0:1A:EA"],
    "Nest/Google":    ["18:B4:30", "64:16:66", "D8:6C:63"],
    "Ring/Amazon":    ["FC:A6:67", "B4:2A:0E"],
     "Intelbras": [
    "00:04:4B",  # OUI registrado Intelbras
    "00:12:FB",  # OUI registrado Intelbras
    "A0:BD:1D",  # Chip HiSilicon usado em câmeras VIP
    "C8:D3:A3",  # Módulos OEM comuns na linha Mibo
    "FC:BC:54",  # Presente em modelos iM4 e VIP 1220
],
    "Lorex":          ["00:1A:07"],
    "Zmodo":          ["00:E0:66", "E8:40:F2"],
    "Wansview":       ["38:F2:3E"],
}

# ─── Default Credentials ──────────────────────────────────────────────────────

DEFAULT_CREDENTIALS = [
    ("admin",  "admin"),
    ("admin",  ""),
    ("admin",  "12345"),
    ("admin",  "123456"),
    ("admin",  "password"),
    ("root",   "root"),
    ("root",   ""),
    ("user",   "user"),
    ("guest",  "guest"),
    ("admin",  "1234"),
    ("admin",  "admin123"),
    ("admin",  "888888"),
    ("admin",  "666666"),
]

# ─── Scoring ──────────────────────────────────────────────────────────────────

SCORE_RTSP_CONFIRMED  = 4
SCORE_RTSP_PORT_OPEN  = 2
SCORE_HTTP_KEYWORDS   = 2
SCORE_KNOWN_VENDOR    = 3
SCORE_HTTP_PORT_OPEN  = 1
SCORE_ONVIF_CONFIRMED = 4
SCORE_CAMERA_PATH     = 2
SCORE_WEAK_AUTH       = 1

THRESHOLD_HIGH   = 6
THRESHOLD_MEDIUM = 3

# ─── Colors ───────────────────────────────────────────────────────────────────

COLOR_HIGH   = "RED"
COLOR_MEDIUM = "YELLOW"
COLOR_LOW    = "GREEN"
COLOR_INFO   = "CYAN"
COLOR_HEADER = "MAGENTA"
COLOR_RESET  = "RESET"

# ─── Timeouts (seconds) ───────────────────────────────────────────────────────

PORT_TIMEOUT  = 1.0
HTTP_TIMEOUT  = 3.0
RTSP_TIMEOUT  = 2.0
ARP_TIMEOUT   = 3
AUTH_TIMEOUT  = 3.0

# ─── Threading ────────────────────────────────────────────────────────────────

MAX_THREADS     = 50
ANALYZE_THREADS = 20

# ─── Output ───────────────────────────────────────────────────────────────────

OUTPUT_DIR   = "."
APP_VERSION  = "2.0"
