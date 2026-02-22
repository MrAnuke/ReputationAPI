document.addEventListener('DOMContentLoaded', () => {
    // --- Filters ---
    window.setFilter = (type) => {
        const url = new URL(window.location.href);
        url.searchParams.set('filter_type', type);
        url.searchParams.set('page', '1'); // Reset to first page when filtering
        window.location.href = url.toString();
    }

    // --- Modal ---
    const modal = document.getElementById('logModal');
    const modalBody = document.getElementById('modalBody');
    const modalLogId = document.getElementById('modalLogId');

    window.closeModal = () => {
        modal.classList.remove('active');
    }

    window.showLogDetails = async (logId) => {
        modal.classList.add('active');
        modalLogId.textContent = logId;
        modalBody.innerHTML = '<div style="text-align:center; padding: 20px;">Loading...</div>';

        try {
            const response = await fetch(`/ip/AdminPanel/api/log/${logId}`, {
                headers: { 'ngrok-skip-browser-warning': 'true' }
            });
            const data = await response.json();

            if (data.error) {
                modalBody.innerHTML = `<div class="error-message">${data.error}</div>`;
                return;
            }

            renderModalContent(data);

        } catch (error) {
            modalBody.innerHTML = `<div class="error-message">Failed to load data</div>`;
            console.error(error);
        }
    }

    // Close on click outside
    modal.addEventListener('click', (e) => {
        if (e.target === modal) closeModal();
    });

    // Close on Escape
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') closeModal();
    });

    function renderModalContent(data) {
        const d = data.response_data || {};

        let html = '';

        // Basic Info
        html += createSection('Basic Info', [
            ['Target', data.target],
            ['Resolved IP', data.resolved_ip || 'N/A'],
            ['Status', data.success ? '<span class="badge success-badge">Success</span>' : '<span class="badge failed-badge">Failed</span>'],
            ['Risk Score', data.risk_score ?? 'N/A'],
            ['Risk Level', data.risk_level ? `<span class="badge ${data.risk_level}">${data.risk_level}</span>` : 'N/A'],
            ['Timestamp', new Date(data.timestamp).toLocaleString()],
            ['Error', data.error_message ? `<span style="color:var(--danger)">${data.error_message}</span>` : null]
        ]);

        // Location
        if (d.location) {
            html += createSection('Location', [
                ['Country', d.location.country],
                ['City', d.location.city]
            ]);
        }

        // Network
        if (d.network) {
            html += createSection('Network', [
                ['ASN', d.network.asn],
                ['ISP', d.network.isp],
                ['Type', d.network.type]
            ]);
        }

        // Security
        if (d.security) {
            html += createSection('Security', [
                ['VPN', d.security.is_vpn ? 'Yes' : 'No'],
                ['Proxy', d.security.is_proxy ? 'Yes' : 'No'],
                ['Tor', d.security.is_tor ? 'Yes' : 'No'],
                ['Datacenter', d.security.is_datacenter ? 'Yes' : 'No'],
                ['Blacklists', (d.security.blacklists || []).join(', ') || 'Clean']
            ]);
        }

        // JSON
        html += `
            <div class="detail-section">
                <h3>Raw JSON</h3>
                <div class="json-box">${JSON.stringify(d, null, 2)}</div>
            </div>
        `;

        modalBody.innerHTML = html;
    }

    function createSection(title, rows) {
        // rows = [[label, value], ...]
        const validRows = rows.filter(r => r[1] !== null && r[1] !== undefined);
        if (validRows.length === 0) return '';

        let html = `<div class="detail-section"><h3>${title}</h3>`;
        validRows.forEach(([label, value]) => {
            html += `
                <div class="detail-row">
                    <span class="detail-label">${label}</span>
                    <span class="detail-value">${value}</span>
                </div>
            `;
        });
        html += `</div>`;
        return html;
    }

    // --- Actions ---
    window.clearLogs = async () => {
        if (!confirm('Are you sure you want to delete ALL logs?')) return;

        try {
            const res = await fetch('/ip/AdminPanel/api/clear-logs', {
                method: 'POST',
                headers: { 'ngrok-skip-browser-warning': 'true' }
            });
            if (res.ok) window.location.reload();
            else alert('Failed to clear logs');
        } catch (e) {
            console.error(e);
            alert('Error clearing logs');
        }
    }

    window.toggleEmergencyMode = async () => {
        const checkbox = document.getElementById('emergencyToggle');
        const statusText = document.getElementById('emergencyStatus');
        const group = document.getElementById('emergencyControl');

        const enabled = checkbox.checked;

        try {
            const res = await fetch('/ip/AdminPanel/api/emergency-mode', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'ngrok-skip-browser-warning': 'true'
                },
                body: JSON.stringify({ enabled })
            });
            const data = await res.json();

            if (data.success) {
                statusText.textContent = enabled ? 'ON' : 'OFF';
                if (enabled) group.classList.add('emergency-active');
                else group.classList.remove('emergency-active');
            } else {
                checkbox.checked = !enabled; // Revert
                alert('Failed to toggle emergency mode');
            }
        } catch (e) {
            console.error(e);
            checkbox.checked = !enabled;
            alert('Error toggling mode');
        }
    }


    // --- AJAX Pagination ---
    window.loadPage = async (page) => {
        const urlParams = new URLSearchParams(window.location.search);
        const filterType = urlParams.get('filter_type') || 'all';

        try {
            const res = await fetch(`/ip/AdminPanel/api/logs-table?filter_type=${filterType}&page=${page}`, {
                headers: { 'ngrok-skip-browser-warning': 'true' }
            });
            const data = await res.json();

            if (data.logs) {
                renderLogsTable(data.logs);
                updatePaginationControls(data.current_page, data.total_pages);

                // Update URL without reload
                const newUrl = new URL(window.location.href);
                newUrl.searchParams.set('page', data.current_page);
                window.history.pushState({ path: newUrl.toString() }, '', newUrl.toString());
            }
        } catch (e) {
            console.error('Pagination error:', e);
        }
    }

    function renderLogsTable(logs) {
        const tbody = document.getElementById('logsTableBody');
        if (!tbody) return;

        let html = '';
        logs.forEach(log => {
            const riskColor = log.risk_score > 70 ? 'var(--danger)' : (log.risk_score > 40 ? 'var(--warning)' : 'var(--success)');
            const scoreFormatted = log.risk_score != null ? Math.round(log.risk_score) : '-';

            html += `
                <tr class="${!log.success ? 'failed-row' : ''}" onclick="showLogDetails(${log.id})">
                    <td><span style="color:var(--text-muted)">#</span>${log.id}</td>
                    <td style="font-weight:500;">${log.target}</td>
                    <td style="font-family:monospace;">${log.resolved_ip}</td>
                    <td>
                        <span style="font-weight:700; color:${riskColor}">${scoreFormatted}</span>
                    </td>
                    <td>
                        ${log.risk_level ? `<span class="badge ${log.risk_level}">${log.risk_level}</span>` : '-'}
                    </td>
                    <td>
                        ${log.success ? '<i class="fa-solid fa-check-circle" style="color:var(--success)"></i>' : '<i class="fa-solid fa-circle-xmark" style="color:var(--danger)"></i>'}
                    </td>
                    <td style="color:var(--text-muted); font-size:0.85rem;">${log.timestamp}</td>
                </tr>
            `;
        });
        tbody.innerHTML = html;
    }

    function updatePaginationControls(current, total) {
        const prevBtn = document.getElementById('prevBtn');
        const nextBtn = document.getElementById('nextBtn');
        const currentDisplay = document.getElementById('currentPageDisplay');
        const totalDisplay = document.getElementById('totalPagesDisplay');

        if (currentDisplay) currentDisplay.textContent = current;
        if (totalDisplay) totalDisplay.textContent = total;

        if (prevBtn) {
            if (current <= 1) {
                prevBtn.classList.add('disabled');
                prevBtn.setAttribute('onclick', 'return false');
            } else {
                prevBtn.classList.remove('disabled');
                prevBtn.setAttribute('onclick', `loadPage(${current - 1})`);
            }
        }

        if (nextBtn) {
            if (current >= total) {
                nextBtn.classList.add('disabled');
                nextBtn.setAttribute('onclick', 'return false');
            } else {
                nextBtn.classList.remove('disabled');
                nextBtn.setAttribute('onclick', `loadPage(${current + 1})`);
            }
        }
    }
});
