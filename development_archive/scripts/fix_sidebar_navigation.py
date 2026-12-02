from pathlib import Path

path = Path("dashboard/index.html")
html = path.read_text(encoding="utf-8")

old = """    try {
        await setupSidebarNavigation();
loadAlerts();
    } finally {"""

new = """    try {
        await loadAlerts();
    } finally {"""

if old not in html:
    raise SystemExit("Expected refreshDashboard code not found. No changes made.")

if "setupSidebarNavigation();\nloadAlerts();\nsetInterval(loadAlerts, 15000);" in html:
    raise SystemExit("Navigation startup already appears to be fixed. No changes made.")

html = html.replace(old, new, 1)

old_startup = """loadAlerts();
setInterval(loadAlerts, 15000);
loadTraffic();"""

new_startup = """setupSidebarNavigation();
loadAlerts();
setInterval(loadAlerts, 15000);
loadTraffic();"""

if old_startup not in html:
    raise SystemExit("Expected page startup code not found. No changes made.")

html = html.replace(old_startup, new_startup, 1)

path.write_text(html, encoding="utf-8")
print("SUCCESS: Sidebar navigation now initializes on page load.")
