from pathlib import Path

path = Path("dashboard/index.html")
html = path.read_text(encoding="utf-8")

old_nav = """    <div class="nav-label">MONITORING</div>
    <div class="nav-item active">[+] &nbsp; Security Overview</div>
    <div class="nav-item">[>] &nbsp; Network Traffic</div>
    <div class="nav-item">[!] &nbsp; Security Alerts</div>"""

new_nav = """    <div class="nav-label">MONITORING</div>
    <div class="nav-item active" role="button" tabindex="0"
         data-target="overviewSection">[+] &nbsp; Security Overview</div>
    <div class="nav-item" role="button" tabindex="0"
         data-target="trafficSection">[>] &nbsp; Network Traffic</div>
    <div class="nav-item" role="button" tabindex="0"
         data-target="alertsSection">[!] &nbsp; Security Alerts</div>"""

if 'data-target="trafficSection"' in html:
    raise SystemExit("Navigation already appears to be installed; no changes made.")

if old_nav not in html:
    raise SystemExit("Could not find the expected sidebar markup; no changes made.")

if '<section class="grid">' not in html:
    raise SystemExit("Could not find the overview section; no changes made.")

html = html.replace(old_nav, new_nav, 1)
html = html.replace(
    '<section class="grid">',
    '<section class="grid" id="overviewSection">',
    1
)

navigation_js = r"""
function setupSidebarNavigation() {
    const items = document.querySelectorAll(".nav-item[data-target]");

    function navigate(item) {
        const target = document.getElementById(item.dataset.target);
        if (!target) return;

        items.forEach(nav => nav.classList.toggle("active", nav === item));
        target.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    items.forEach(item => {
        item.addEventListener("click", () => navigate(item));
        item.addEventListener("keydown", event => {
            if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                navigate(item);
            }
        });
    });
}

"""

marker = 'function safeText(value, fallback = "-") {'
if marker not in html:
    raise SystemExit("Could not find the JavaScript insertion point; no changes made.")

html = html.replace(marker, navigation_js + marker, 1)

startup = "loadAlerts();"
if startup not in html:
    raise SystemExit("Could not find dashboard startup code; no changes made.")

html = html.replace(startup, "setupSidebarNavigation();\n" + startup, 1)

path.write_text(html, encoding="utf-8")
print("SUCCESS: Sidebar navigation installed.")
print("Backup: dashboard/index_backup_before_navigation.html")
