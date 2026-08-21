// WebSecure Frontend Controller

document.addEventListener('DOMContentLoaded', () => {
    // Global State variables
    let severityChartObj = null;
    let trendChartObj = null;
    let activeScanInterval = null;
    let currentActiveScanId = null;

    // Elements cache
    const elTotalScans = document.getElementById('stat-total-scans');
    const elTotalVulns = document.getElementById('stat-total-vulns');
    const elAvgRisk = document.getElementById('stat-avg-risk');
    const elRecentScansBody = document.getElementById('recent-scans-tbody');
    
    const configForm = document.getElementById('scan-config-form');
    
    // Active Monitor Elements
    const monStatusBadge = document.getElementById('scan-status-badge');
    const monCrawledCount = document.getElementById('monitor-crawled-count');
    const monVulnsCount = document.getElementById('monitor-vulns-count');
    const monRiskScore = document.getElementById('monitor-risk-score');
    const monSpinner = document.getElementById('monitor-spinner');
    const monTargetUrl = document.getElementById('monitor-target-url');
    const monScanId = document.getElementById('monitor-scan-id');
    const monStartTime = document.getElementById('monitor-start-time');
    const monConsole = document.getElementById('monitor-console');
    
    // Selectors
    const resultsSelector = document.getElementById('results-scan-selector');
    const reportsSelector = document.getElementById('reports-scan-selector');
    const vulnsBody = document.getElementById('vulns-tbody');
    const reportButtons = document.querySelectorAll('.report-dl-btn');

    // 1. Initialize Chart.js structures
    function initCharts() {
        const severityCtx = document.getElementById('severityChart').getContext('2d');
        severityChartObj = new Chart(severityCtx, {
            type: 'doughnut',
            data: {
                labels: ['Critical', 'High', 'Medium', 'Low'],
                datasets: [{
                    data: [0, 0, 0, 0],
                    backgroundColor: ['#EF4444', '#F97316', '#EAB308', '#3B82F6'],
                    borderWidth: 1,
                    borderColor: 'rgba(255, 255, 255, 0.1)'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { color: '#F3F4F6', font: { family: 'Inter' } }
                    }
                }
            }
        });

        const trendCtx = document.getElementById('trendChart').getContext('2d');
        trendChartObj = new Chart(trendCtx, {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: 'Risk Rating',
                    data: [],
                    borderColor: '#06B6D4',
                    backgroundColor: 'rgba(6, 182, 212, 0.1)',
                    borderWidth: 2,
                    fill: true,
                    tension: 0.3
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: {
                        min: 0,
                        max: 10,
                        grid: { color: 'rgba(255, 255, 255, 0.05)' },
                        ticks: { color: '#9CA3AF' }
                    },
                    x: {
                        grid: { display: false },
                        ticks: { color: '#9CA3AF' }
                    }
                },
                plugins: {
                    legend: { display: false }
                }
            }
        });
    }

    // 2. Fetch and render global Dashboard Stats
    async function loadDashboardStats() {
        try {
            const response = await fetch('/api/analytics');
            const data = await response.json();
            
            elTotalScans.textContent = data.total_scans;
            
            // Total Vulns
            const sevs = data.severity_distribution;
            const totalV = sevs.critical + sevs.high + sevs.medium + sevs.low;
            elTotalVulns.textContent = totalV;
            
            // Average Risk calculation
            let avgRisk = 0.0;
            if (data.scan_history && data.scan_history.length > 0) {
                const totalScore = data.scan_history.reduce((acc, curr) => acc + curr.risk_score, 0);
                avgRisk = totalScore / data.scan_history.length;
            }
            elAvgRisk.textContent = avgRisk.toFixed(1);

            // Update Doughnut Chart
            severityChartObj.data.datasets[0].data = [
                sevs.critical,
                sevs.high,
                sevs.medium,
                sevs.low
            ];
            severityChartObj.update();

            // Update Line Chart
            if (data.scan_history && data.scan_history.length > 0) {
                trendChartObj.data.labels = data.scan_history.map(item => `Scan #${item.scan_id}`);
                trendChartObj.data.datasets[0].data = data.scan_history.map(item => item.risk_score);
                trendChartObj.update();
            }
        } catch (err) {
            console.error('Error fetching dashboard stats:', err);
        }
    }

    // 3. Load Scans List
    async function loadScansList() {
        try {
            const response = await fetch('/api/scans');
            const scans = await response.json();
            
            // Populate table on dashboard
            elRecentScansBody.innerHTML = '';
            if (scans.length === 0) {
                elRecentScansBody.innerHTML = `<tr><td colspan="7" class="text-center text-muted py-4">No recent scans discovered. Go to "Configure Scan" to launch.</td></tr>`;
            } else {
                scans.slice(0, 5).forEach(s => {
                    const dateStr = s.start_time ? s.start_time.split('T')[0] : 'N/A';
                    const score = s.analytics ? s.analytics.risk_score.toFixed(1) : '0.0';
                    const vulns = s.analytics ? s.analytics.total_vulns : '0';
                    
                    let statusClass = 'bg-pending';
                    if (s.status === 'completed') statusClass = 'bg-completed';
                    if (s.status === 'running') statusClass = 'bg-running';
                    if (s.status === 'failed') statusClass = 'bg-failed';
                    
                    const row = document.createElement('tr');
                    row.innerHTML = `
                        <td>#${s.id}</td>
                        <td class="font-monospace text-truncate" style="max-width: 250px;">${s.target_url}</td>
                        <td>${dateStr}</td>
                        <td><span class="badge-status ${statusClass}">${s.status}</span></td>
                        <td><span class="fw-semibold text-coral">${vulns}</span></td>
                        <td><span class="fw-bold text-cyan">${score} / 10.0</span></td>
                        <td>
                            <button class="btn btn-sm btn-cyan view-scan-btn" data-scan-id="${s.id}">
                                <i class="fa-solid fa-eye me-1"></i>View
                            </button>
                        </td>
                    `;
                    elRecentScansBody.appendChild(row);
                });
            }

            // Populate Dropdowns in other tabs
            const prevResultsVal = resultsSelector.value;
            const prevReportsVal = reportsSelector.value;
            
            resultsSelector.innerHTML = '<option value="">-- Select Scan Session --</option>';
            reportsSelector.innerHTML = '<option value="">-- Select Scan Session --</option>';
            
            scans.forEach(s => {
                const dateStr = s.start_time ? s.start_time.replace('T', ' ').substring(0, 16) : 'N/A';
                const label = `#${s.id} - ${s.target_url} (${dateStr})`;
                
                const opt1 = new Option(label, s.id);
                const opt2 = new Option(label, s.id);
                
                resultsSelector.add(opt1);
                reportsSelector.add(opt2);
            });
            
            if (prevResultsVal) resultsSelector.value = prevResultsVal;
            if (prevReportsVal) reportsSelector.value = prevReportsVal;

            // Setup view click actions
            document.querySelectorAll('.view-scan-btn').forEach(btn => {
                btn.addEventListener('click', (e) => {
                    const scanId = e.currentTarget.getAttribute('data-scan-id');
                    resultsSelector.value = scanId;
                    // Trigger change event programmatically
                    resultsSelector.dispatchEvent(new Event('change'));
                    // Switch tab to Results Explorer
                    const triggerEl = document.querySelector('#results-tab');
                    let tabInstance = bootstrap.Tab.getInstance(triggerEl);
                    if (!tabInstance) {
                        tabInstance = new bootstrap.Tab(triggerEl);
                    }
                    tabInstance.show();
                });
            });

        } catch (err) {
            console.error('Error fetching scans list:', err);
        }
    }

    // 4. Launch new Scan
    configForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const targetUrl = document.getElementById('target_url').value;
        const maxDepth = document.getElementById('max_depth').value;
        const timeout = document.getElementById('timeout').value;
        const excludedStr = document.getElementById('excluded_paths').value;
        
        const excludedPaths = excludedStr.split(',').map(p => p.trim()).filter(p => p.length > 0);
        
        const modules = {
            sql_injection: document.getElementById('mod_sqli').checked,
            xss: document.getElementById('mod_xss').checked,
            csrf: document.getElementById('mod_csrf').checked,
            headers: document.getElementById('mod_headers').checked,
            sensitive_data: document.getElementById('mod_sensitive').checked
        };
        
        const payload = {
            target_url: targetUrl,
            max_depth: maxDepth,
            timeout: timeout,
            excluded_paths: excludedPaths,
            modules_enabled: modules
        };

        try {
            const response = await fetch('/api/scan/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const data = await response.json();
            
            if (data.error) {
                alert(`Error: ${data.error}`);
                return;
            }
            
            // Scan initiated, switch to Active Monitor
            currentActiveScanId = data.scan_id;
            
            monScanId.textContent = `#${data.scan_id}`;
            monTargetUrl.textContent = targetUrl;
            monStartTime.textContent = new Date().toLocaleString();
            
            monCrawledCount.textContent = '0';
            monVulnsCount.textContent = '0';
            monRiskScore.textContent = '0.0';
            
            monStatusBadge.textContent = 'PENDING';
            monStatusBadge.className = 'badge-status bg-pending';
            
            monSpinner.classList.remove('d-none');
            monConsole.innerHTML = `<div class="console-line"><span class="console-time">[${new Date().toLocaleTimeString()}]</span> <span class="console-success">> Scan #${data.scan_id} queued in background thread. Starting crawlers...</span></div>`;
            
            // Switch tabs
            const tabTrigger = document.querySelector('#monitor-tab');
            const tab = new bootstrap.Tab(tabTrigger);
            tab.show();
            
            // Start polling progress
            startPollingActiveScan(data.scan_id);
            
        } catch (err) {
            console.error('Error starting scan:', err);
            alert('Failed to initiate vulnerability scan.');
        }
    });

    // 5. Polling Active Scan Status
    function startPollingActiveScan(scanId) {
        if (activeScanInterval) clearInterval(activeScanInterval);
        
        // Log cache to prevent console repetition
        let lastCrawledCount = 0;
        let lastVulnCount = 0;
        
        activeScanInterval = setInterval(async () => {
            try {
                const response = await fetch(`/api/scan/status/${scanId}`);
                const status = await response.json();
                
                monCrawledCount.textContent = status.urls_crawled_count;
                monVulnsCount.textContent = status.vulnerabilities_found_count;
                monRiskScore.textContent = status.risk_score.toFixed(1);
                
                // Update badge class
                let badgeClass = 'bg-pending';
                if (status.status === 'completed') badgeClass = 'bg-completed';
                if (status.status === 'running') badgeClass = 'bg-running';
                if (status.status === 'failed') badgeClass = 'bg-failed';
                
                monStatusBadge.textContent = status.status.toUpperCase();
                monStatusBadge.className = `badge-status ${badgeClass}`;
                
                // Console additions
                const now = new Date().toLocaleTimeString();
                
                if (status.status === 'running' && monStatusBadge.textContent === 'PENDING') {
                    appendConsole(now, 'Scanner thread transition to executing active modules.', 'warning');
                }
                
                if (status.urls_crawled_count > lastCrawledCount) {
                    appendConsole(now, `Crawler discovered new URL endpoints. Total parsed: ${status.urls_crawled_count}`, 'success');
                    lastCrawledCount = status.urls_crawled_count;
                }
                
                if (status.vulnerabilities_found_count > lastVulnCount) {
                    appendConsole(now, `[!] threat detection module flagged parameter risks! Total vulns: ${status.vulnerabilities_found_count}`, 'error');
                    lastVulnCount = status.vulnerabilities_found_count;
                }
                
                if (status.status === 'completed' || status.status === 'failed') {
                    // Stop polling
                    clearInterval(activeScanInterval);
                    monSpinner.classList.add('d-none');
                    
                    if (status.status === 'completed') {
                        appendConsole(now, `Scanning assessment finished successfully. Composite risk rating calculated at ${status.risk_score.toFixed(1)} / 10.0`, 'success');
                    } else {
                        appendConsole(now, `Vulnerability assessment execution failed. Please verify target server availability.`, 'error');
                    }
                    
                    // Reload all global lists and states
                    loadDashboardStats();
                    loadScansList();
                }
            } catch (err) {
                console.error('Error polling status:', err);
                clearInterval(activeScanInterval);
            }
        }, 2000);
    }

    function appendConsole(timeStr, message, type) {
        const line = document.createElement('div');
        line.className = 'console-line';
        
        let typeClass = '';
        if (type === 'success') typeClass = 'console-success';
        if (type === 'error') typeClass = 'console-error';
        if (type === 'warning') typeClass = 'console-warning';
        
        line.innerHTML = `
            <span class="console-time">[${timeStr}]</span>
            <span class="${typeClass}">> ${message}</span>
        `;
        monConsole.appendChild(line);
        // Scroll to bottom
        monConsole.scrollTop = monConsole.scrollHeight;
    }

    // 6. Results Explorer - Load selected scan findings
    resultsSelector.addEventListener('change', async () => {
        const scanId = resultsSelector.value;
        vulnsBody.innerHTML = '';
        
        if (!scanId) {
            vulnsBody.innerHTML = `<tr><td colspan="5" class="text-center text-muted py-5">Please select a completed scan session from the selector menu.</td></tr>`;
            return;
        }
        
        vulnsBody.innerHTML = `<tr><td colspan="5" class="text-center py-5"><div class="spinner-border text-cyan" role="status"></div></td></tr>`;
        
        try {
            const response = await fetch(`/api/scan/results/${scanId}`);
            const data = await response.json();
            
            vulnsBody.innerHTML = '';
            
            if (data.vulnerabilities.length === 0) {
                vulnsBody.innerHTML = `<tr><td colspan="5" class="text-center text-muted py-5"><i class="fa-solid fa-face-smile text-cyan fa-2x mb-2 d-block"></i>No vulnerabilities detected in this scan session. Good job!</td></tr>`;
                return;
            }
            
            data.vulnerabilities.forEach((v, index) => {
                let badgeClass = 'bg-info';
                if (v.severity === 'Critical') badgeClass = 'bg-critical';
                if (v.severity === 'High') badgeClass = 'bg-high';
                if (v.severity === 'Medium') badgeClass = 'bg-medium';
                if (v.severity === 'Low') badgeClass = 'bg-low';
                
                const rowId = `vuln-row-${index}`;
                const detailId = `vuln-detail-${index}`;
                
                // Header row
                const tr = document.createElement('tr');
                tr.id = rowId;
                tr.innerHTML = `
                    <td>
                        <i class="fa-solid fa-chevron-right text-muted btn-exp" id="exp-icon-${index}" data-target="#${detailId}"></i>
                    </td>
                    <td class="fw-semibold">${v.vuln_type}</td>
                    <td class="font-monospace text-truncate" style="max-width: 400px;" title="${v.url}">${v.url}</td>
                    <td class="font-monospace">${v.parameter ? v.parameter : '<span class="text-muted">N/A</span>'}</td>
                    <td><span class="badge-sev ${badgeClass}">${v.severity}</span></td>
                `;
                vulnsBody.appendChild(tr);
                
                // Detail subrow (collapsible)
                const detailTr = document.createElement('tr');
                detailTr.id = detailId;
                detailTr.className = 'd-none vuln-detail-row';
                detailTr.innerHTML = `
                    <td colspan="5">
                        <div class="detail-card glass-panel m-2">
                            <div class="mb-3">
                                <strong><i class="fa-solid fa-magnifying-glass-chart text-cyan me-1"></i>Vulnerability Evidence:</strong>
                                <pre class="pre-box">${v.evidence ? escapeHtml(v.evidence) : 'No explicit raw response proof logged.'}</pre>
                            </div>
                            <div>
                                <strong><i class="fa-solid fa-screwdriver-wrench text-cyan me-1"></i>Remediation Guidance:</strong>
                                <p class="text-muted mb-0 mt-1">${v.remediation}</p>
                            </div>
                        </div>
                    </td>
                `;
                vulnsBody.appendChild(detailTr);
                
                // Setup expand actions
                const expIcon = document.getElementById(`exp-icon-${index}`);
                tr.addEventListener('click', (e) => {
                    // Prevent toggle if clicking on text selection
                    if (window.getSelection().toString() !== '') return;
                    
                    const isHidden = detailTr.classList.contains('d-none');
                    if (isHidden) {
                        detailTr.classList.remove('d-none');
                        expIcon.classList.add('rotated');
                    } else {
                        detailTr.classList.add('d-none');
                        expIcon.classList.remove('rotated');
                    }
                });
            });
            
        } catch (err) {
            console.error('Error loading scan findings:', err);
            vulnsBody.innerHTML = `<tr><td colspan="5" class="text-center text-danger py-5">Failed to load scan findings from API.</td></tr>`;
        }
    });

    function escapeHtml(text) {
        return text
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }

    // 7. Reports Center - Enable buttons on selection
    reportsSelector.addEventListener('change', () => {
        const scanId = reportsSelector.value;
        
        if (scanId) {
            reportButtons.forEach(btn => btn.removeAttribute('disabled'));
        } else {
            reportButtons.forEach(btn => btn.setAttribute('disabled', 'true'));
        }
    });

    // Download click handler
    document.querySelectorAll('.report-dl-btn').forEach(btn => {
        btn.addEventListener('click', (e) => {
            const format = e.currentTarget.getAttribute('data-format');
            const scanId = reportsSelector.value;
            if (!scanId) return;
            
            // Redirect window to download trigger endpoint
            window.location.href = `/api/scan/${scanId}/report/${format}`;
        });
    });

    // Bootstrapping
    initCharts();
    loadDashboardStats();
    loadScansList();
});
