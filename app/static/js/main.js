document.addEventListener('DOMContentLoaded', () => {
    const checkBtn = document.getElementById('checkBtn');
    const targetInput = document.getElementById('targetInput');
    const resultsSection = document.getElementById('results-section');
    const toggleJsonBtn = document.getElementById('toggleJsonBtn');
    const jsonOutput = document.getElementById('jsonOutput');

    // Enter key support
    targetInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') handleCheck();
    });

    checkBtn.addEventListener('click', handleCheck);

    toggleJsonBtn.addEventListener('click', () => {
        const pre = toggleJsonBtn.nextElementSibling;
        pre.classList.toggle('visible');
        toggleJsonBtn.textContent = pre.classList.contains('visible') ? 'Hide Raw JSON' : 'View Raw JSON';
    });

    let map;

    async function handleCheck() {
        const target = targetInput.value.trim();
        if (!target) return;

        setLoading(true);
        resultsSection.classList.add('hidden');

        try {
            console.log('Sending request for:', target);
            const response = await fetch('/api/check', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'ngrok-skip-browser-warning': 'true'
                },
                body: JSON.stringify({ target })
            });

            const data = await response.json();
            console.log('API Response:', response.status, data);

            if (response.ok) {
                resultsSection.classList.remove('hidden');
                try {
                    renderResults(data);
                } catch (renderError) {
                    console.error('Render Error:', renderError);
                    alert('UI Render Error: ' + renderError.message);
                }
            } else {
                alert('API Error: ' + (data.detail || 'Unknown error'));
            }
        } catch (error) {
            console.error('Network/Connection Error:', error);
            alert('Connection Failed: ' + error.message + '\nCheck browser console for details.');
        } finally {
            setLoading(false);
        }
    }

    function renderResults(data) {
        // Raw JSON
        jsonOutput.textContent = JSON.stringify(data, null, 2);

        // Map Implementation
        if (typeof L !== 'undefined' && data.location && typeof data.location.lat !== 'undefined' && typeof data.location.lon !== 'undefined') {
            const { lat, lon } = data.location;

            // Remove existing map if it exists
            if (map) {
                map.remove();
            }

            try {
                // Initialize Map
                map = L.map('map').setView([lat, lon], 12);

                // Add Dark Tiles (style.css handles the inversion)
                L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
                    attribution: '&copy; OpenStreetMap contributors'
                }).addTo(map);

                // Add Marker
                const marker = L.marker([lat, lon]).addTo(map);

                // Popup info
                const isp = data.network ? data.network.isp : 'Unknown ISP';
                marker.bindPopup(`
                    <div style="color: #333; font-weight: 500;">
                        ${data.location.city || 'Unknown City'}, ${data.location.country || ''}<br>
                        <span style="font-size: 11px; color: #666;">${isp}</span>
                    </div>
                `).openPopup();
            } catch (mapError) {
                console.error('Leaflet Map Error:', mapError);
            }
        } else if (typeof L === 'undefined') {
            console.warn('Leaflet (L) is not defined. Map will not be rendered.');
            const mapEl = document.getElementById('map');
            if (mapEl) mapEl.innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:100%;color:var(--text-muted);">Map service unavailable (Check CSP)</div>';
        }

        // Risk Score
        const score = data.risk_score != null ? data.risk_score : 0;
        const level = data.risk_level || 'unknown';
        updateScoreRing(score, level);

        // Basic Info
        updateElement('resIp', data.resolved_ip || data.input);

        // Location
        let locString = 'Unknown';
        let flag = '';
        if (data.location) {
            const parts = [data.location.city, data.location.country].filter(Boolean);
            locString = parts.join(', ') || 'Unknown';
            if (data.location.country) {
                // Simple flag emoji generator based on country code
                flag = getFlagEmoji(data.location.country);
            }
        }
        updateElement('resLocation', locString);
        updateElement('resFlag', flag);

        // Network
        const network = data.network || {};
        updateElement('resIsp', network.isp || 'N/A');
        updateElement('resAsn', network.asn || 'N/A');
        updateElement('resType', network.type || 'unknown');

        // Security Factors
        const sec = data.security || {};
        updateSecurityItem('secVpn', sec.is_vpn);
        updateSecurityItem('secProxy', sec.is_proxy);
        updateSecurityItem('secTor', sec.is_tor);
        updateSecurityItem('secDatacenter', sec.is_datacenter);

        // Risk Factors List
        const factorsContainer = document.getElementById('riskFactors');
        factorsContainer.innerHTML = '';
        if (data.risk_factors && data.risk_factors.length > 0) {
            data.risk_factors.forEach(factor => {
                const div = document.createElement('div');
                div.className = 'risk-factor';
                // Add severity class if available
                if (factor.severity === 'high') div.classList.add('danger');
                else if (factor.severity === 'medium') div.classList.add('warning');

                div.innerHTML = `
                    <span>${factor.description || factor.code}</span>
                    <span style="font-weight:600">+${factor.weight}</span>
                `;
                factorsContainer.appendChild(div);
            });
        } else {
            factorsContainer.innerHTML = '<div class="risk-factor"><span>No specific risk factors found</span></div>';
        }

        // Blacklists
        const blContainer = document.getElementById('blacklistsContainer');
        blContainer.innerHTML = '';
        if (sec.blacklists && sec.blacklists.length > 0) {
            sec.blacklists.forEach(bl => {
                const span = document.createElement('span');
                span.className = 'tag danger';
                span.textContent = bl;
                blContainer.appendChild(span);
            });
        } else {
            blContainer.innerHTML = '<span class="tag safe">Clean</span>';
        }
    }

    function updateScoreRing(score, level) {
        const ring = document.getElementById('scoreRingProgress');
        const scoreEl = document.getElementById('riskScore');
        const levelEl = document.getElementById('riskLevel');

        // Update Text
        scoreEl.textContent = score;
        levelEl.textContent = level.toUpperCase();

        // Color Logic
        let color = '#10b981'; // safe
        if (score >= 70) color = '#ef4444'; // high
        else if (score >= 40) color = '#f59e0b'; // suspicious
        else if (score >= 15) color = '#fbbf24'; // low

        ring.style.stroke = color;
        levelEl.style.color = color;

        // Progress Math (r=54 -> circum=339.292)
        const circumference = 339.292;
        const offset = circumference - (score / 100) * circumference;
        ring.style.strokeDashoffset = offset;
    }

    function updateSecurityItem(id, isDetected) {
        const el = document.getElementById(id);
        const statusSpan = el.querySelector('.status');

        if (isDetected) {
            el.classList.add('detected');
            statusSpan.textContent = 'DETECTED';
        } else {
            el.classList.remove('detected');
            statusSpan.textContent = 'No';
        }
    }

    function updateElement(id, text) {
        const el = document.getElementById(id);
        if (el) el.textContent = text;
    }

    function setLoading(isLoading) {
        const btn = document.getElementById('checkBtn');
        const icon = btn.querySelector('i');

        if (isLoading) {
            btn.disabled = true;
            icon.className = 'fa-solid fa-circle-notch fa-spin';
        } else {
            btn.disabled = false;
            icon.className = 'fa-solid fa-arrow-right';
        }
    }

    function getFlagEmoji(countryCode) {
        if (!countryCode) return '';
        const codePoints = countryCode
            .toUpperCase()
            .split('')
            .map(char => 127397 + char.charCodeAt());
        return String.fromCodePoint(...codePoints);
    }
});
