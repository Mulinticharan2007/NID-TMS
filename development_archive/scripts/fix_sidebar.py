from pathlib import Path
import re
import shutil

file = Path("dashboard/index.html")

if not file.exists():
    raise SystemExit("ERROR: dashboard/index.html not found. Run this from the NID-TMS project folder.")

html = file.read_text(encoding="utf-8-sig")

required = ["overviewSection", "trafficSection", "alertsSection"]
missing = [name for name in required if not re.search(r'\bid=["\']' + name + r'["\']', html)]

if missing:
    raise SystemExit("Stopped safely. Missing section IDs: " + ", ".join(missing))

pattern = re.compile(r'<div\b(?=[^>]*\bclass=["\'][^"\']*\bnav-item\b[^"\']*["\'])(?=[^>]*\bdata-target=["\']([^"\']+)["\'])[^>]*>', re.I)

def fix_item(match):
    tag = match.group(0)
    target = match.group(1)

    if target not in required:
        return tag

    tag = re.sub(r'\s+onclick=["\'][^"\']*["\']', '', tag, flags=re.I)
    handler = (
        ' onclick="document.querySelectorAll(\'.nav-item[data-target]\').'
        'forEach(n=>n.classList.toggle(\'active\',n===this));'
        'document.getElementById(this.dataset.target)?.scrollIntoView('
        '{behavior:\'smooth\',block:\'start\'})"'
    )

    if re.search(r'\bstyle=', tag, re.I):
        tag = re.sub(
            r'\bstyle=(["\'])(.*?)\1',
            lambda m: 'style=' + m.group(1) + m.group(2) + ';cursor:pointer' + m.group(1),
            tag,
            count=1,
            flags=re.I
        )
    else:
        handler += ' style="cursor:pointer"'

    return tag[:-1] + handler + '>'

updated, count = pattern.subn(fix_item, html)

if count != 3:
    raise SystemExit(f"Stopped safely: expected 3 sidebar items, found {count}. No changes saved.")

backup = file.with_name("index_backup_sidebar_direct_click.html")
if not backup.exists():
    shutil.copy2(file, backup)

file.write_text(updated, encoding="utf-8")
print("SUCCESS: Sidebar navigation updated.")
print("Backup:", backup)
print("Updated navigation items:", count)
print("Next: refresh http://127.0.0.1:8001/ with Ctrl+F5")
