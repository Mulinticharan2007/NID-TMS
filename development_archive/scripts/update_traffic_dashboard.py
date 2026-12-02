from pathlib import Path

path = Path("dashboard/index.html")
html = path.read_text(encoding="utf-8")

traffic_html = """
    <section class="panel" id="trafficSection">
        <div class="panel-head">
            <div>
                <div class="panel-title">Live Network Traffic</div>
                <div class="panel-sub">
                    Recent packet metadata from the local traffic database
                </div>
            </div>
            <div class="filters">
                <input id="trafficSearch" type="search"
                    placeholder="Search IP or port..."
                    aria-label="Search network traffic"
                    oninput="renderTraffic()">
                <select id="protocolFilter" aria-label="Filter protocol"
                    onchange="renderTraffic()">
                    <option value="ALL">All protocols</option>
                    <option value="TCP">TCP</option>
                    <option value="UDP">UDP</option>
                    <option value="ICMP">ICMP</option>
                </select>
                <button onclick="loadTraffic()">Refresh Traffic</button>
            </div>
        </div>

        <div class="bottom-grid">
            <div class="panel mini-panel">
                <div class="panel-title">Packets Captured</div>
                <div class="card-value blue" id="trafficTotal">-</div>
            </div>
            <div class="panel mini-panel">
                <div class="panel-title">TCP Packets</div>
                <div class="card-value blue" id="trafficTCP">-</div>
            </div>
            <div class="panel mini-panel">
                <div class="panel-title">UDP Packets</div>
                <div class="card-value green" id="trafficUDP">-</div>
            </div>
            <div class="panel mini-panel">
                <div class="panel-title">ICMP Packets</div>
                <div class="card-value orange" id="trafficICMP">-</div>
            </div>
        </div>

        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>TIME</th>
                        <th>SOURCE IP</th>
                        <th>DESTINATION IP</th>
                        <th>PROTOCOL</th>
                        <th>SOURCE PORT</th>
                        <th>DESTINATION PORT</th>
                        <th>SIZE (BYTES)</th>
                    </tr>
                </thead>
                <tbody id="trafficTable">
                    <tr><td colspan="7" class="message">
                        Loading network traffic...
                    </td></tr>
                </tbody>
            </table>
        </div>
        <div class="table-footer">
            <span id="trafficCount">Waiting for traffic data...</span>
            <span id="trafficUpdated">Not refreshed yet</span>
        </div>
    </section>

"""

traffic_js = r"""
let allTraffic = [];

async function loadTraffic() {
    const table = document.getElementById("trafficTable");

    try {
        const response = await fetch("/traffic", {
            headers: { "Accept": "application/json" },
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Traffic API returned HTTP " + response.status);
        }

        const data = await response.json();
        allTraffic = Array.isArray(data.traffic) ? data.traffic : [];

        const stats = data.stats || {};
        document.getElementById("trafficTotal").textContent =
            safeText(stats.total_packets, data.total ?? 0);
        document.getElementById("trafficTCP").textContent =
            safeText(stats.tcp_packets, 0);
        document.getElementById("trafficUDP").textContent =
            safeText(stats.udp_packets, 0);
        document.getElementById("trafficICMP").textContent =
            safeText(stats.icmp_packets, 0);

        renderTraffic();
        document.getElementById("trafficUpdated").textContent =
            "Updated: " + new Date().toLocaleTimeString();
    } catch (error) {
        console.error("Unable to load traffic:", error);
        table.innerHTML = "";

        const row = document.createElement("tr");
        const cell = document.createElement("td");
        cell.colSpan = 7;
        cell.className = "message error";
        cell.textContent =
            "Cannot load traffic. Check that the server and /traffic API are running.";
        row.appendChild(cell);
        table.appendChild(row);

        document.getElementById("trafficCount").textContent =
            "Traffic data unavailable.";
    }
}

function renderTraffic() {
    const table = document.getElementById("trafficTable");
    const search = document.getElementById("trafficSearch")
        .value.trim().toLowerCase();
    const protocol = document.getElementById("protocolFilter").value;

    const filtered = allTraffic.filter(packet => {
        const packetProtocol = safeText(packet.protocol, "OTHER").toUpperCase();
        const matchesProtocol =
            protocol === "ALL" || packetProtocol === protocol;

        const searchable = [
            packet.timestamp,
            packet.source_ip,
            packet.destination_ip,
            packet.protocol,
            packet.source_port,
            packet.destination_port,
            packet.packet_size
        ].map(value => safeText(value)).join(" ").toLowerCase();

        return matchesProtocol && searchable.includes(search);
    });

    table.innerHTML = "";

    if (filtered.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");
        cell.colSpan = 7;
        cell.className = "message";
        cell.textContent = "No packets match your search or protocol filter.";
        row.appendChild(cell);
        table.appendChild(row);
    } else {
        filtered.forEach(packet => {
            const row = document.createElement("tr");
            [
                packet.timestamp,
                packet.source_ip,
                packet.destination_ip,
                packet.protocol,
                packet.source_port,
                packet.destination_port,
                packet.packet_size
            ].forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = safeText(value);
                row.appendChild(cell);
            });
            table.appendChild(row);
        });
    }

    document.getElementById("trafficCount").textContent =
        "Showing " + filtered.length + " of " + allTraffic.length +
        " recent packets";
}

"""

html_marker = '    <section class="panel" id="alertsSection">'
js_marker = 'function downloadCSV() {'
startup_marker = 'loadAlerts();\nsetInterval(loadAlerts, 15000);'

if 'id="trafficSection"' in html or 'async function loadTraffic()' in html:
    raise SystemExit("Traffic UI code already exists; no changes made.")

if html_marker not in html:
    raise SystemExit("Could not find alerts section; no changes made.")
if js_marker not in html:
    raise SystemExit("Could not find JavaScript insertion point; no changes made.")
if startup_marker not in html:
    raise SystemExit("Could not find dashboard startup lines; no changes made.")

backup = Path("dashboard/index_backup_before_traffic_ui.html")
if not backup.exists():
    backup.write_text(html, encoding="utf-8")

html = html.replace(html_marker, traffic_html + html_marker, 1)
html = html.replace(js_marker, traffic_js + js_marker, 1)
html = html.replace(
    startup_marker,
    startup_marker + '\nloadTraffic();\nsetInterval(loadTraffic, 5000);',
    1
)

path.write_text(html, encoding="utf-8")
print("SUCCESS: Live Network Traffic panel added.")
print("Backup: dashboard/index_backup_before_traffic_ui.html")
print("Refresh the dashboard with Ctrl+F5 to load the changes.")
