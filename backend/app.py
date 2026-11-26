"""
CyberShield - Flask Backend API Server
Exposes network monitoring and file scanning endpoints
"""
from flask import Flask, jsonify, request
import queue
import logging
from datetime import datetime
import os

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# Import scanner modules (lazy to avoid circular imports in tests)
_net_monitor = None
_file_scanner = None
_event_queue = queue.Queue()
_defender_service = None
_quarantine_store = None


def get_defender_service():
    global _defender_service
    if _defender_service is None:
        from .antivirus import DefenderService
        _defender_service = DefenderService()
    return _defender_service


def get_quarantine_store():
    global _quarantine_store
    if _quarantine_store is None:
        from .quarantine import QuarantineStore
        _quarantine_store = QuarantineStore()
    return _quarantine_store


def get_network_monitor():
    global _net_monitor
    if _net_monitor is None:
        from .network_monitor import NetworkMonitor
        _net_monitor = NetworkMonitor()
        _net_monitor.register_callback(lambda evt: _event_queue.put(evt))
    return _net_monitor


def get_file_scanner():
    global _file_scanner
    if _file_scanner is None:
        from .file_scanner import FileScanner
        _file_scanner = FileScanner()
    return _file_scanner


@app.route('/api/health', methods=['GET'])
def health():
    return jsonify({"status": "ok", "service": "CyberShield"})


@app.route('/api/protection/status', methods=['GET'])
def protection_status():
    try:
        return jsonify(get_defender_service().status())
    except Exception as error:
        return jsonify({"available": False, "realtime_protected": False, "error": str(error)}), 503


@app.route('/api/protection/update', methods=['POST'])
def protection_update():
    try:
        return jsonify(get_defender_service().update_signatures())
    except Exception as error:
        return jsonify({"error": str(error)}), 503


@app.route('/api/protection/scan', methods=['POST'])
def protection_scan():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "A JSON object is required."}), 400
    mode = data.get('mode', 'custom')
    if mode not in ('custom', 'quick', 'full'):
        return jsonify({"error": "mode must be custom, quick, or full."}), 400
    if mode == 'full':
        path = os.environ.get('SystemDrive', 'C:') + os.sep
        targets = [path]
    elif mode == 'quick':
        appdata = os.environ.get('APPDATA', '')
        localappdata = os.environ.get('LOCALAPPDATA', '')
        userprofile = os.environ.get('USERPROFILE', '')
        targets = [
            os.environ.get('TEMP', '') or (os.path.join(localappdata, 'Temp') if localappdata else ''),
            os.path.join(appdata, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup') if appdata else '',
            os.path.join(userprofile, 'Downloads') if userprofile else '',
            os.path.join(os.environ.get('SystemDrive', 'C:') + os.sep, 'Users', 'Public', 'Downloads'),
        ]
        targets = list(dict.fromkeys(path for path in targets if path and os.path.isabs(path) and os.path.isdir(path)))
    else:
        raw_path = data.get('path', '')
        if not isinstance(raw_path, str):
            return jsonify({"error": "path must be a string."}), 400
        path = raw_path.strip()
        if not path:
            return jsonify({"error": "path parameter required"}), 400
        targets = [path]

    if not targets:
        return jsonify({"error": "No available scan targets were found."}), 404
    try:
        defender = get_defender_service()
        scans = [defender.scan_path(path, remediate=False) for path in targets]
        results = [item for scan in scans for item in scan['results']]
        return jsonify({
            "engine": "Microsoft Defender Antivirus",
            "mode": mode,
            "remediation": "disabled_pending_user_confirmation",
            "targets": [scan['path'] for scan in scans],
            "results": results,
            "detection_details_available": all(scan['detection_details_available'] for scan in scans),
            # Exit code 2 can mean an unresolved detection or a scan error.
            # Even when the output names a file, keep the run visibly reviewable.
            "scan_status": "review_required" if any(
                scan['scan_exit_code'] == 2 or not scan['detection_details_available'] for scan in scans
            ) else "complete",
            "engine_output": [line for scan in scans for line in scan.get('engine_output', [])],
        })
    except FileNotFoundError as error:
        return jsonify({"error": str(error)}), 404
    except Exception as error:
        logger.exception("Microsoft Defender scan failed")
        return jsonify({"error": str(error)}), 503


@app.route('/api/protection/quarantine', methods=['GET', 'POST'])
def protection_quarantine():
    try:
        store = get_quarantine_store()
        if request.method == 'GET':
            return jsonify({"items": store.list_items()})
        data = request.get_json(silent=True) or {}
        if not isinstance(data, dict):
            return jsonify({"error": "A JSON object is required."}), 400
        if data.get('confirmed') is not True:
            return jsonify({"error": "Explicit user confirmation is required."}), 400
        raw_path = data.get('path', '')
        if not isinstance(raw_path, str):
            return jsonify({"error": "path must be a string."}), 400
        path = raw_path.strip()
        if not path:
            return jsonify({"error": "path parameter required"}), 400
        item = store.quarantine_file(path, data.get('metadata') or {})
        return jsonify({"status": "quarantined", "item": item})
    except FileNotFoundError as error:
        return jsonify({"error": str(error)}), 404
    except Exception as error:
        logger.exception("Quarantine operation failed")
        return jsonify({"error": str(error)}), 400


@app.route('/api/protection/quarantine/<item_id>/restore', methods=['POST'])
def protection_restore(item_id):
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "A JSON object is required."}), 400
    if data.get('confirmed') is not True:
        return jsonify({"error": "Explicit user confirmation is required."}), 400
    try:
        return jsonify({"status": "restored", **get_quarantine_store().restore(item_id)})
    except FileNotFoundError as error:
        return jsonify({"error": str(error)}), 404
    except Exception as error:
        logger.exception("Quarantine restore failed")
        return jsonify({"error": str(error)}), 400


@app.route('/api/network/start', methods=['POST'])
def start_network_monitor():
    """Start packet capture on specified interface (or default)."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "A JSON object is required."}), 400
    interface = data.get('interface')
    monitor = get_network_monitor()
    if not getattr(monitor, '_running', False):
        monitor.start(interface=interface)
    return jsonify({"status": "started", "interface": interface})


@app.route('/api/network/stop', methods=['POST'])
def stop_network_monitor():
    monitor = get_network_monitor()
    monitor.stop()
    return jsonify({"status": "stopped"})


@app.route('/api/network/stats', methods=['GET'])
def network_stats():
    monitor = get_network_monitor()
    stats = monitor.get_stats()
    recent_events = [e.__dict__ for e in monitor.get_events(limit=20)]
    # Convert enums to strings
    for evt in recent_events:
        if 'threat_level' in evt:
            evt['threat_level'] = evt['threat_level'].value if hasattr(evt['threat_level'], 'value') else str(evt['threat_level'])
        if 'timestamp' in evt:
            evt['timestamp'] = datetime.fromtimestamp(evt['timestamp']).isoformat()
    return jsonify({
        "stats": stats,
        "recent_events": recent_events,
        "monitoring": getattr(monitor, '_running', False),
    })


@app.route('/api/network/events', methods=['GET'])
def network_events():
    limit = int(request.args.get('limit', 50))
    monitor = get_network_monitor()
    events = []
    for e in monitor.get_events(limit):
        d = e.__dict__.copy()
        if 'threat_level' in d:
            d['threat_level'] = d['threat_level'].value if hasattr(d['threat_level'], 'value') else str(d['threat_level'])
        d['timestamp'] = datetime.fromtimestamp(d['timestamp']).isoformat()
        events.append(d)
    return jsonify(events)


@app.route('/api/files/scan', methods=['POST'])
def scan_files():
    """Scan a directory or single file for threats."""
    data = request.json or {}
    path = data.get('path', '')
    recursive = data.get('recursive', True)
    scanner = get_file_scanner()

    if not path:
        return jsonify({"error": "path parameter required"}), 400

    if os.path.isfile(path):
        threat = scanner.scan_file(path)
        result = [threat] if threat else []
    elif os.path.isdir(path):
        result = scanner.scan_directory(path, recursive=recursive)
    else:
        return jsonify({"error": "Path does not exist"}), 404

    return jsonify({
        "path": path,
        "results": [{"file_path": r.file_path, "threat_level": r.threat_level.value,
                     "threats": r.threats, "size_bytes": r.size_bytes} for r in result],
    })


@app.route('/api/files/quick-scan', methods=['POST'])
def quick_scan():
    """Quick scan of common high-risk directories."""
    scanner = get_file_scanner()
    results = scanner.quick_scan()
    summary = scanner.get_summary()
    return jsonify({
        "summary": summary,
        "results": [{"file_path": r.file_path, "threat_level": r.threat_level.value,
                     "threats": r.threats} for r in results],
    })


@app.route('/api/files/history', methods=['GET'])
def file_history():
    scanner = get_file_scanner()
    return jsonify(scanner.scan_results)


if __name__ == '__main__':
    logger.info("Starting CyberShield backend on http://127.0.0.1:5000")
    app.run(host='127.0.0.1', port=5000, debug=False)
