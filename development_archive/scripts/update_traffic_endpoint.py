from pathlib import Path

path = Path("main.py")
content = path.read_text(encoding="utf-8-sig")

old = '''@app.get("/traffic")
def traffic_endpoint():
    """Return stored traffic records and current capture totals."""

    records = get_traffic()

    return {
        "total": len(records),
        "traffic": records,
        "stats": load_traffic_stats(),
    }'''

new = '''@app.get("/traffic")
def traffic_endpoint():
    """Return recent packet metadata and current capture totals."""

    records = get_recent_packets(100)

    return {
        "total": len(records),
        "traffic": records,
        "stats": load_traffic_stats(),
    }'''

if old not in content:
    raise SystemExit("STOP: The expected endpoint was not found. main.py was not changed by this script.")

path.write_text(content.replace(old, new, 1), encoding="utf-8")
print("Updated /traffic endpoint successfully.")
