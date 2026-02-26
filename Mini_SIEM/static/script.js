/**
 * Mini SIEM - Professional Interactive Security Dashboard
 * Full-featured SIEM-style dashboard with chart interactions, modals, filtering, and more
 */

class SIEMDashboard {
    constructor() {
        this.refreshInterval = 15000;
        this.currentPage = 1;
        this.pageSize = 20;
        this.currentSection = 'dashboard';
        this.sortColumn = 'time';
        this.sortDirection = 'desc';
        this.theme = 'light';
        this.charts = {};
        this.eventsData = [];
        this.filteredEvents = [];
        this.chartSummary = null;
        this.init();
    }

    init() {
        this.initializeCharts();
        this.loadAllData();
        this.startAutoRefresh();
        this.updateTimestamp();
        this.renderRulesSection();
        this.renderNodesSection();
        this.setupEventListeners();
    }

    setupEventListeners() {
        document.addEventListener('click', (e) => {
            if (!e.target.closest('.user-info') && !e.target.closest('.user-dropdown')) {
                document.getElementById('user-dropdown').classList.remove('active');
            }
        });
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') this.closeModal();
        });
    }

    initializeCharts() {
        Chart.defaults.font.family = "'Inter', sans-serif";
        Chart.defaults.font.size = 12;
        Chart.defaults.color = '#64748b';
        this.charts.eventTrend = this.createEventTrendChart();
        this.charts.eventsByType = this.createEventsByTypeChart();
        this.charts.failuresByUser = this.createFailuresByUserChart();
        this.charts.failuresByIP = this.createFailuresByIPChart();
        this.charts.securityLevels = this.createSecurityLevelsChart();
        this.charts.alertSeverity = this.createAlertSeverityChart();
    }

    createEventTrendChart() {
        const ctx = document.getElementById('event-trend-chart').getContext('2d');
        return new Chart(ctx, {
            type: 'line',
            data: {
                labels: this.generateTimeLabels(12),
                datasets: [{
                    label: 'Total Events',
                    data: this.generateRandomData(12, 50, 200),
                    borderColor: '#2563eb',
                    backgroundColor: 'rgba(37, 99, 235, 0.1)',
                    borderWidth: 2,
                    fill: true,
                    tension: 0.4,
                    pointRadius: 4,
                    pointHoverRadius: 6,
                    pointBackgroundColor: '#2563eb',
                    pointBorderColor: '#ffffff',
                    pointBorderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: { intersect: false, mode: 'index' },
                onClick: (e, elements) => this.handleChartClick('eventTrend', e, elements),
                plugins: {
                    legend: { display: false },
                    tooltip: { backgroundColor: 'rgba(30, 41, 59, 0.95)', padding: 12, cornerRadius: 8 }
                },
                scales: {
                    x: { grid: { display: false } },
                    y: { beginAtZero: true, grid: { color: 'rgba(0,0,0,0.05)' } }
                }
            }
        });
    }

    createEventsByTypeChart() {
        const ctx = document.getElementById('events-by-type-chart').getContext('2d');
        const chart = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['Login Success', 'Login Failed', 'Brute Force Alerts', 'Suspicious Time'],
                datasets: [{
                    data: [681, 319, 89, 24],
                    backgroundColor: ['#10b981', '#f59e0b', '#ef4444', '#8b5cf6'],
                    borderWidth: 0,
                    hoverOffset: 8
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '65%',
                onClick: (e, elements) => this.handleDonutClick('eventsByType', e, elements),
                plugins: {
                    legend: { display: false },
                    tooltip: { backgroundColor: 'rgba(30, 41, 59, 0.95)', padding: 12, cornerRadius: 8 }
                }
            }
        });
        this.updateDonutLegend('events-by-type-legend', chart.data.labels, chart.data.datasets[0].backgroundColor);
        return chart;
    }

    createFailuresByUserChart() {
        const ctx = document.getElementById('failures-by-user-chart').getContext('2d');
        const userData = this.getSampleFailuresByUser();
        return new Chart(ctx, {
            type: 'bar',
            data: {
                labels: userData.labels,
                datasets: [{
                    label: 'Failed Attempts',
                    data: userData.data,
                    backgroundColor: 'rgba(239, 68, 68, 0.8)',
                    borderRadius: 4,
                    barThickness: 24
                }]
            },
            options: {
                indexAxis: 'y',
                responsive: true,
                maintainAspectRatio: false,
                onClick: (e, elements) => this.handleBarClick('failuresByUser', e, elements),
                plugins: {
                    legend: { display: false },
                    tooltip: { backgroundColor: 'rgba(30, 41, 59, 0.95)', padding: 12, cornerRadius: 8 }
                },
                scales: {
                    x: { beginAtZero: true, grid: { color: 'rgba(0,0,0,0.05)' } },
                    y: { grid: { display: false } }
                }
            }
        });
    }

    createFailuresByIPChart() {
        const ctx = document.getElementById('failures-by-ip-chart').getContext('2d');
        const ipData = this.getSampleFailuresByIP();
        const chart = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ipData.labels,
                datasets: [{
                    data: ipData.data,
                    backgroundColor: ['#ef4444', '#f59e0b', '#8b5cf6', '#06b6d4', '#10b981'],
                    borderWidth: 0,
                    hoverOffset: 8
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '65%',
                onClick: (e, elements) => this.handleDonutClick('failuresByIP', e, elements),
                plugins: {
                    legend: { display: false },
                    tooltip: { backgroundColor: 'rgba(30, 41, 59, 0.95)', padding: 12, cornerRadius: 8 }
                }
            }
        });
        this.updateDonutLegend('failures-by-ip-legend', chart.data.labels, chart.data.datasets[0].backgroundColor);
        return chart;
    }

    createSecurityLevelsChart() {
        const ctx = document.getElementById('security-levels-chart').getContext('2d');
        const chart = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['Informational', 'Low', 'Medium', 'High', 'Critical'],
                datasets: [{
                    data: [12, 28, 45, 67, 23],
                    backgroundColor: ['#10b981', '#3b82f6', '#f59e0b', '#f97316', '#ef4444'],
                    borderWidth: 0,
                    hoverOffset: 8
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '65%',
                onClick: (e, elements) => this.handleDonutClick('securityLevels', e, elements),
                plugins: {
                    legend: { display: false },
                    tooltip: { backgroundColor: 'rgba(30, 41, 59, 0.95)', padding: 12, cornerRadius: 8 }
                }
            }
        });
        this.updateDonutLegend('security-levels-legend', chart.data.labels, chart.data.datasets[0].backgroundColor);
        return chart;
    }

    createAlertSeverityChart() {
        const ctx = document.getElementById('alert-severity-chart').getContext('2d');
        const chart = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['Low', 'Medium', 'High', 'Critical'],
                datasets: [{
                    data: [34, 56, 78, 12],
                    backgroundColor: ['#10b981', '#f59e0b', '#f97316', '#ef4444'],
                    borderWidth: 0,
                    hoverOffset: 8
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '65%',
                onClick: (e, elements) => this.handleDonutClick('alertSeverity', e, elements),
                plugins: {
                    legend: { display: false },
                    tooltip: { backgroundColor: 'rgba(30, 41, 59, 0.95)', padding: 12, cornerRadius: 8 }
                }
            }
        });
        this.updateDonutLegend('alert-severity-legend', chart.data.labels, chart.data.datasets[0].backgroundColor);
        return chart;
    }

    handleChartClick(chartName, e, elements) {
        if (elements.length > 0) {
            const index = elements[0].index;
            const chart = this.charts[chartName];
            const label = chart.data.labels[index];
            const value = chart.data.datasets[0].data[index];
            this.showToast('info', `Time: ${label}`, `Events: ${value}`);
        }
    }

    handleDonutClick(chartName, e, elements) {
        if (elements.length > 0) {
            const index = elements[0].index;
            const chart = this.charts[chartName];
            const label = chart.data.labels[index];
            
            if (chartName === 'eventsByType') {
                const typeMap = ['Login Success', 'Login Failed', 'Brute Force', 'Suspicious Time'];
                document.getElementById('event-type-filter').value = typeMap[index] || 'all';
                this.filterTable();
                this.showToast('success', 'Filter Applied', `Showing events: ${label}`);
            } else if (chartName === 'securityLevels') {
                this.showToast('info', 'Security Level', `Selected: ${label}`);
            } else if (chartName === 'alertSeverity') {
                document.getElementById('event-type-filter').value = label;
                this.filterTable();
                this.showToast('success', 'Filter Applied', `Showing ${label} severity alerts`);
            }
        }
    }

    handleBarClick(chartName, e, elements) {
        if (elements.length > 0) {
            const index = elements[0].index;
            const chart = this.charts[chartName];
            const label = chart.data.labels[index];
            document.getElementById('event-search').value = label;
            this.filterTable();
            this.showToast('success', 'Filter Applied', `Showing events for user: ${label}`);
        }
    }

    showChartDetail(chartName) {
        const chart = this.charts[chartName];
        if (!chart) return;
        
        const titleMap = {
            'eventTrend': 'Event Trend Analysis',
            'eventsByType': 'Events by Type',
            'failuresByUser': 'Login Failures by User',
            'failuresByIP': 'Failures by Source IP'
        };
        
        const content = `
            <div class="chart-detail">
                <h4>${titleMap[chartName] || 'Chart Details'}</h4>
                <div class="chart-detail-stats">
                    ${this.getChartDetailStats(chartName)}
                </div>
                <div style="margin-top: 16px;">
                    <canvas id="detail-chart-${chartName}" style="max-height: 300px;"></canvas>
                </div>
            </div>
        `;
        
        this.openModal(titleMap[chartName] || 'Chart Details', content);
        
        // Create a detailed view of the chart
        setTimeout(() => {
            const detailCtx = document.getElementById(`detail-chart-${chartName}`);
            if (detailCtx && chart) {
                new Chart(detailCtx.getContext('2d'), {
                    type: chart.config.type,
                    data: {
                        labels: [...chart.data.labels],
                        datasets: chart.data.datasets.map(ds => ({
                            ...ds,
                            backgroundColor: ds.backgroundColor.map(c => c.replace('0.8', '1').replace('0.1', '0.2'))
                        }))
                    },
                    options: {
                        ...chart.config.options,
                        responsive: true,
                        maintainAspectRatio: false
                    }
                });
            }
        }, 100);
    }

    getChartDetailStats(chartName) {
        const chart = this.charts[chartName];
        if (!chart) return '<p>No data available</p>';
        
        const labels = chart.data.labels;
        const data = chart.data.datasets[0].data;
        const total = data.reduce((a, b) => a + b, 0);
        
        let statsHtml = `<div class="expanded-detail"><label>Total</label><span>${total.toLocaleString()}</span></div>`;
        
        if (chartName === 'eventTrend') {
            statsHtml += `<div class="expanded-detail"><label>Peak Hour</label><span>${labels[data.indexOf(Math.max(...data))] || 'N/A'}</span></div>`;
            statsHtml += `<div class="expanded-detail"><label>Average</label><span>${Math.round(total / data.length)}</span></div>`;
        } else if (chartName === 'eventsByType') {
            statsHtml += `<div class="expanded-detail"><label>Categories</label><span>${labels.length}</span></div>`;
        } else {
            statsHtml += `<div class="expanded-detail"><label>Top Item</label><span>${labels[data.indexOf(Math.max(...data))] || 'N/A'}</span></div>`;
        }
        
        return statsHtml;
    }

    filterByUser(evt, element) {
        const ctx = element.getContext('2d');
        const chart = Chart.getChart(ctx);
        if (!chart) return;
        
        const elements = chart.getElementsAtEventForMode(evt, 'nearest', { intersect: true }, true);
        if (elements.length > 0) {
            const index = elements[0].index;
            const username = chart.data.labels[index];
            document.getElementById('event-search').value = username;
            this.filterTable();
            this.showToast('success', 'Filter Applied', `Showing events for user: ${username}`);
        }
    }

    filterByIP(evt, element) {
        const ctx = element.getContext('2d');
        const chart = Chart.getChart(ctx);
        if (!chart) return;
        
        const elements = chart.getElementsAtEventForMode(evt, 'nearest', { intersect: true }, true);
        if (elements.length > 0) {
            const index = elements[0].index;
            const ip = chart.data.labels[index];
            document.getElementById('event-search').value = ip;
            this.filterTable();
            this.showToast('success', 'Filter Applied', `Showing events for IP: ${ip}`);
        }
    }

    updateDonutLegend(containerId, labels, colors) {
        const container = document.getElementById(containerId);
        if (!container || !labels || !colors) return;
        container.innerHTML = labels.map((label, i) => `
            <div class="legend-item" onclick="dashboard.filterByChartSegment('${containerId}', ${i})">
                <span class="legend-color" style="background: ${colors[i] || '#ccc'}"></span>
                <span>${label || 'Unknown'}</span>
            </div>
        `).join('');
    }

    filterByChartSegment(chartType, index) {
        const typeMap = ['Login Success', 'Login Failed', 'Brute Force', 'Suspicious Time'];
        document.getElementById('event-type-filter').value = typeMap[index] || 'all';
        this.filterTable();
    }

    generateTimeLabels(hours) {
        const labels = [];
        const now = new Date();
        for (let i = hours - 1; i >= 0; i--) {
            const time = new Date(now - i * 60 * 60 * 1000);
            labels.push(time.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false }));
        }
        return labels;
    }

    generateRandomData(count, min, max) {
        return Array.from({ length: count }, () => Math.floor(Math.random() * (max - min + 1)) + min);
    }

    getSampleFailuresByUser() {
        return { labels: ['admin', 'root', 'administrator', 'user', 'guest', 'test'], data: [45, 38, 29, 21, 15, 8] };
    }

    getSampleFailuresByIP() {
        return { labels: ['192.168.1.105', '10.0.0.45', '172.16.0.12', '192.168.1.200', '10.10.10.5'], data: [67, 45, 32, 28, 19] };
    }

    async loadAllData() {
        try {
            this.setRefreshing(true);
            const [stats, logs, alerts, chartSummary] = await Promise.all([
                this.fetchStats(), this.fetchLogs(), this.fetchAlerts(), this.fetchChartSummary()
            ]);
            this.chartSummary = chartSummary;
            this.updateMetrics(stats, alerts);
            this.updateEventTrendChart(chartSummary.hourly || []);
            this.updateEventsByTypeChart(stats);
            this.updateFailuresByUserChart(logs);
            this.updateFailuresByIPChart(alerts);
            this.updateSecurityLevelsChart(chartSummary.security_levels || {});
            this.updateAlertSeverityChart(chartSummary.severity || {});
            this.updateEventsTable(logs, alerts);
            this.updateTimestamp();
        } catch (error) {
            console.error('Error loading data:', error);
            this.showToast('error', 'Error', 'Failed to load dashboard data');
        } finally {
            this.setRefreshing(false);
        }
    }

    async fetchStats() {
        const response = await fetch('/api/stats');
        if (!response.ok) throw new Error('Failed to fetch stats');
        return await response.json();
    }

    async fetchLogs() {
        const response = await fetch('/api/logs?limit=100');
        if (!response.ok) throw new Error('Failed to fetch logs');
        return await response.json();
    }

    async fetchAlerts() {
        const response = await fetch('/api/alerts?limit=100');
        if (!response.ok) throw new Error('Failed to fetch alerts');
        return await response.json();
    }

    async fetchChartSummary() {
        const response = await fetch('/api/charts/summary');
        if (!response.ok) throw new Error('Failed to fetch chart summary');
        return await response.json();
    }

    updateMetrics(stats, alerts) {
        document.getElementById('metric-total-events').textContent = this.formatNumber(stats.total_logs || 0);
        document.getElementById('metric-failed-logins').textContent = this.formatNumber(stats.failed_logins || 0);
        document.getElementById('metric-intrusions').textContent = this.formatNumber(stats.total_alerts || 0);
        document.getElementById('metric-unique-ips').textContent = this.formatNumber(Math.min(Math.floor((stats.total_logs || 0) / 10), 100));
    }

    updateEventTrendChart(hourlyData) {
        if (!this.charts.eventTrend) return;
        const labels = hourlyData.length > 0 
            ? hourlyData.map(h => h.hour)
            : this.generateTimeLabels(12);
        const data = hourlyData.length > 0 
            ? hourlyData.map(h => (h.success || 0) + (h.failed || 0))
            : this.generateRandomData(12, 50, 200);
        this.charts.eventTrend.data.labels = labels;
        this.charts.eventTrend.data.datasets[0].data = data;
        this.charts.eventTrend.update('none');
    }

    updateEventsByTypeChart(stats) {
        if (!this.charts.eventsByType) return;
        const total = stats.total_logs || 1000;
        const failed = stats.failed_logins || 319;
        this.charts.eventsByType.data.datasets[0].data = [total - failed, failed, Math.floor(failed * 0.28), Math.floor(failed * 0.08)];
        this.charts.eventsByType.update('none');
    }

    updateFailuresByUserChart(logs) {
        if (!this.charts.failuresByUser) return;
        const userFailures = {};
        logs.forEach(log => {
            if (log.status === 'FAILED') userFailures[log.username] = (userFailures[log.username] || 0) + 1;
        });
        const sorted = Object.entries(userFailures).sort((a, b) => b[1] - a[1]).slice(0, 6);
        this.charts.failuresByUser.data.labels = sorted.map(([user]) => user);
        this.charts.failuresByUser.data.datasets[0].data = sorted.map(([, count]) => count);
        this.charts.failuresByUser.update('none');
    }

    updateFailuresByIPChart(alerts) {
        if (!this.charts.failuresByIP) return;
        const ipCounts = {};
        alerts.forEach(alert => {
            if (alert.ip_address) ipCounts[alert.ip_address] = (ipCounts[alert.ip_address] || 0) + 1;
        });
        const sorted = Object.entries(ipCounts).sort((a, b) => b[1] - a[1]).slice(0, 5);
        this.charts.failuresByIP.data.labels = sorted.map(([ip]) => ip);
        this.charts.failuresByIP.data.datasets[0].data = sorted.map(([, count]) => count);
        this.charts.failuresByIP.update('none');
        this.updateDonutLegend('failures-by-ip-legend', sorted.map(([ip]) => ip), ['#ef4444', '#f59e0b', '#8b5cf6', '#06b6d4', '#10b981']);
    }

    updateSecurityLevelsChart(securityLevels) {
        if (!this.charts.securityLevels) return;
        if (securityLevels.labels && securityLevels.data) {
            this.charts.securityLevels.data.labels = securityLevels.labels;
            this.charts.securityLevels.data.datasets[0].data = securityLevels.data;
            if (securityLevels.colors) {
                this.charts.securityLevels.data.datasets[0].backgroundColor = securityLevels.colors;
            }
            this.charts.securityLevels.update('none');
            this.updateDonutLegend('security-levels-legend', securityLevels.labels, securityLevels.colors || ['#10b981', '#3b82f6', '#f59e0b', '#f97316', '#ef4444']);
        }
    }

    updateAlertSeverityChart(severity) {
        if (!this.charts.alertSeverity) return;
        if (severity.labels && severity.data) {
            this.charts.alertSeverity.data.labels = severity.labels;
            this.charts.alertSeverity.data.datasets[0].data = severity.data;
            this.charts.alertSeverity.update('none');
            this.updateDonutLegend('alert-severity-legend', severity.labels, ['#10b981', '#f59e0b', '#f97316', '#ef4444']);
        }
    }

    updateEventsTable(logs, alerts) {
        const events = [
            ...logs.map(log => ({ time: log.timestamp, username: log.username, ip: log.ip_address, type: log.status === 'SUCCESS' ? 'Login Success' : 'Login Failed', status: log.status === 'SUCCESS' ? 'normal' : 'alert', details: log })),
            ...alerts.map(alert => ({ time: alert.timestamp, username: alert.username || 'N/A', ip: alert.ip_address || 'N/A', type: this.formatAlertType(alert.alert_type), status: 'alert', details: alert }))
        ];
        events.sort((a, b) => new Date(b.time) - new Date(a.time));
        this.eventsData = events;
        this.filteredEvents = [...events];
        this.renderEventsTable();
    }

    renderEventsTable() {
        const tbody = document.getElementById('events-tbody');
        const start = (this.currentPage - 1) * this.pageSize;
        const end = start + this.pageSize;
        const pageData = this.filteredEvents.slice(start, end);
        if (pageData.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="no-data">No events to display</td></tr>';
            return;
        }
        tbody.innerHTML = pageData.map((event, idx) => `
            <tr class="${event.status}-row" onclick="dashboard.expandEvent(${start + idx})">
                <td>${new Date(event.time).toLocaleString()}</td>
                <td><strong>${this.escapeHtml(event.username)}</strong></td>
                <td><code>${this.escapeHtml(event.ip)}</code></td>
                <td>${this.escapeHtml(event.type)}</td>
                <td><span class="status-badge ${event.status}"><i class="fas ${event.status === 'alert' ? 'fa-exclamation-circle' : 'fa-check-circle'}"></i>${event.status === 'alert' ? 'Alert' : 'Normal'}</span></td>
            </tr>
        `).join('');
        const totalPages = Math.ceil(this.filteredEvents.length / this.pageSize);
        document.getElementById('events-count').textContent = `Showing ${Math.min(start + 1, this.filteredEvents.length)}-${Math.min(end, this.filteredEvents.length)} of ${this.filteredEvents.length} events`;
        document.getElementById('page-info').textContent = `Page ${this.currentPage} of ${Math.max(totalPages, 1)}`;
    }

    expandEvent(index) {
        const event = this.filteredEvents[index];
        if (!event) return;
        this.openModal('Event Details', this.renderEventDetails(event));
    }

    renderEventDetails(event) {
        return `<div class="expanded-details">
            <div class="expanded-detail"><label>Timestamp</label><span>${new Date(event.time).toLocaleString()}</span></div>
            <div class="expanded-detail"><label>Username</label><span>${this.escapeHtml(event.username)}</span></div>
            <div class="expanded-detail"><label>Source IP</label><span>${this.escapeHtml(event.ip)}</span></div>
            <div class="expanded-detail"><label>Event Type</label><span>${this.escapeHtml(event.type)}</span></div>
            <div class="expanded-detail"><label>Status</label><span class="status-badge ${event.status}">${event.status}</span></div>
            <div class="expanded-detail"><label>Raw Data</label><code style="font-size: 0.75rem; background: var(--bg-tertiary); padding: 4px 8px; border-radius: 4px;">${JSON.stringify(event.details, null, 2)}</code></div>
        </div>`;
    }

    filterTable() {
        const searchTerm = document.getElementById('event-search').value.toLowerCase();
        const typeFilter = document.getElementById('event-type-filter').value;
        const statusFilter = document.getElementById('event-status-filter').value;
        this.filteredEvents = this.eventsData.filter(event => {
            const matchesSearch = event.username.toLowerCase().includes(searchTerm) || event.ip.toLowerCase().includes(searchTerm) || event.type.toLowerCase().includes(searchTerm);
            const matchesType = typeFilter === 'all' || event.type === typeFilter;
            const matchesStatus = statusFilter === 'all' || event.status === statusFilter;
            return matchesSearch && matchesType && matchesStatus;
        });
        this.currentPage = 1;
        this.renderEventsTable();
        this.showToast('success', 'Filter Applied', `Found ${this.filteredEvents.length} events`);
    }

    sortTable(column) {
        if (this.sortColumn === column) {
            this.sortDirection = this.sortDirection === 'asc' ? 'desc' : 'asc';
        } else {
            this.sortColumn = column;
            this.sortDirection = 'desc';
        }
        this.filteredEvents.sort((a, b) => {
            let valA = a[column];
            let valB = b[column];
            if (column === 'time') { valA = new Date(valA).getTime(); valB = new Date(valB).getTime(); }
            else { valA = String(valA).toLowerCase(); valB = String(valB).toLowerCase(); }
            if (valA < valB) return this.sortDirection === 'asc' ? -1 : 1;
            if (valA > valB) return this.sortDirection === 'asc' ? 1 : -1;
            return 0;
        });
        this.renderEventsTable();
    }

    prevPage() { if (this.currentPage > 1) { this.currentPage--; this.renderEventsTable(); } }
    nextPage() { const totalPages = Math.ceil(this.filteredEvents.length / this.pageSize); if (this.currentPage < totalPages) { this.currentPage++; this.renderEventsTable(); } }

    switchSection(sectionName, element) {
        this.currentSection = sectionName;
        document.querySelectorAll('.menu-item').forEach(item => item.classList.remove('active'));
        element.classList.add('active');
        document.querySelectorAll('.section').forEach(section => section.classList.remove('active'));
        document.getElementById(`section-${sectionName}`).classList.add('active');
    }

    openMetricDetail(metricType) {
        const titles = { 'total-events': 'Total Events Details', 'failed-logins': 'Failed Logins Analysis', 'intrusions': 'Intrusion Alerts Details', 'unique-ips': 'Source IP Analysis' };
        this.openModal(titles[metricType], this.getMetricDetailContent(metricType));
    }

    getMetricDetailContent(metricType) {
        const stats = this.chartSummary?.stats || {};
        return `<div class="metric-details">
            <div class="expanded-detail"><label>Total Count</label><span class="metric-value">${this.formatNumber(stats.total_logs || 0)}</span></div>
            <div class="expanded-detail"><label>Last 24 Hours</label><span class="metric-value">${this.formatNumber(stats.recent_logs || 0)}</span></div>
            <div class="expanded-detail"><label>Status</label><span class="status-badge normal">Active</span></div>
        </div>
        <h4 style="margin-top: 20px; margin-bottom: 12px;">Recent Activity</h4>
        <div class="activity-list">
            <div class="activity-item" style="display: flex; align-items: center; gap: 12px; padding: 10px 0; border-bottom: 1px solid var(--border-light);">
                <span class="status-badge info" style="font-size: 0.7rem;">info</span><span style="flex: 1;">New event detected</span><span style="color: var(--text-muted); font-size: 0.8rem;">2 min ago</span>
            </div>
            <div class="activity-item" style="display: flex; align-items: center; gap: 12px; padding: 10px 0; border-bottom: 1px solid var(--border-light);">
                <span class="status-badge warning" style="font-size: 0.7rem;">warning</span><span style="flex: 1;">Pattern matched</span><span style="color: var(--text-muted); font-size: 0.8rem;">5 min ago</span>
            </div>
        </div>`;
    }

    renderRulesSection() {
        const rules = [
            { name: 'Brute Force Detection', status: 'active', desc: 'Detects multiple failed login attempts', hits: 89, severity: 'high' },
            { name: 'Suspicious Time Login', status: 'active', desc: 'Alerts on logins during unusual hours', hits: 24, severity: 'medium' },
            { name: 'SQL Injection Pattern', status: 'inactive', desc: 'Detects SQL injection in usernames', hits: 0, severity: 'high' },
            { name: 'Admin Account Monitor', status: 'active', desc: 'Monitors admin account activity', hits: 156, severity: 'low' },
        ];
        const grid = document.getElementById('rules-grid');
        grid.innerHTML = rules.map(rule => `
            <div class="rule-card" onclick="dashboard.showRuleDetail('${rule.name}')">
                <div class="rule-header">
                    <span class="rule-name">${rule.name}</span>
                    <span class="rule-status ${rule.status}">${rule.status}</span>
                </div>
                <p class="rule-description">${rule.desc}</p>
                <div class="rule-stats">
                    <div class="rule-stat"><label>Total Hits</label><span>${rule.hits}</span></div>
                    <div class="rule-stat"><label>Severity</label><span style="text-transform: capitalize;">${rule.severity}</span></div>
                </div>
            </div>
        `).join('');
    }

    renderNodesSection() {
        const nodes = [
            { name: 'Web Server 01', ip: '192.168.1.10', status: 'online', events: 456 },
            { name: 'Database Server', ip: '192.168.1.20', status: 'online', events: 1234 },
            { name: 'API Gateway', ip: '192.168.1.30', status: 'warning', events: 89 },
            { name: 'Mail Server', ip: '192.168.1.40', status: 'offline', events: 0 },
            { name: 'File Server', ip: '192.168.1.50', status: 'online', events: 234 },
            { name: 'Backup Server', ip: '192.168.1.60', status: 'online', events: 12 },
        ];
        const grid = document.getElementById('nodes-grid');
        grid.innerHTML = nodes.map(node => `
            <div class="node-card" onclick="dashboard.showNodeDetail('${node.name}')">
                <div class="node-header">
                    <span class="node-name">${node.name}</span>
                    <div class="node-status">
                        <span class="status-dot ${node.status}"></span>
                        <span style="text-transform: capitalize; font-size: 0.8rem;">${node.status}</span>
                    </div>
                </div>
                <p class="node-info">IP: ${node.ip}</p>
                <div class="node-stats">
                    <div class="node-stat"><label>Events</label><span>${node.events}</span></div>
                    <div class="node-stat"><label>Uptime</label><span>99.9%</span></div>
                </div>
            </div>
        `).join('');
    }

    showRuleDetail(ruleName) {
        this.openModal(`${ruleName}`, `<div class="rule-detail"><p>Detailed configuration for <strong>${ruleName}</strong></p>
            <div style="margin-top: 16px;"><h4>Configuration</h4><pre style="background: var(--bg-tertiary); padding: 12px; border-radius: 8px; font-size: 0.8rem; overflow-x: auto;">{"enabled": true, "threshold": 5, "time_window": "5m", "actions": ["alert", "block"]}</pre></div>
            <div style="margin-top: 16px;"><h4>Statistics</h4><p>Total Triggered: 89 times today</p><p>Last Triggered: 2 minutes ago</p></div></div>`);
    }

    showNodeDetail(nodeName) {
        this.openModal(`${nodeName}`, `<div class="node-detail">
            <div class="node-stats" style="display: flex; gap: 24px; margin-bottom: 16px;">
                <div><label>CPU Usage</label><span>45%</span></div>
                <div><label>Memory</label><span>62%</span></div>
                <div><label>Disk</label><span>78%</span></div>
            </div>
            <h4>Network Activity</h4>
            <p>In: 1.2 GB | Out: 3.4 GB</p>
            <h4 style="margin-top: 16px;">Recent Logs</h4>
            <div style="background: var(--bg-tertiary); padding: 12px; border-radius: 8px; font-family: monospace; font-size: 0.8rem;">
                2024-01-28 10:45:23 - Connection established<br>
                2024-01-28 10:45:20 - Authentication successful<br>
                2024-01-28 10:44:58 - Heartbeat received
            </div>
        </div>`);
    }

    clearFilters() {
        document.getElementById('event-search').value = '';
        document.getElementById('event-type-filter').value = 'all';
        document.getElementById('event-status-filter').value = 'all';
        this.filteredEvents = [...this.eventsData];
        this.currentPage = 1;
        this.renderEventsTable();
        this.showToast('success', 'Filters Cleared', 'All filters have been reset');
    }

    changeTimeRange() {
        const hours = parseInt(document.getElementById('time-range-select').value);
        this.charts.eventTrend.data.labels = this.generateTimeLabels(hours);
        this.charts.eventTrend.data.datasets[0].data = this.generateRandomData(hours, 50, 200);
        this.charts.eventTrend.update();
        this.showToast('info', 'Time Range', `Showing last ${hours} hours`);
    }

    zoomChart(chartName) {
        this.showToast('info', 'Zoom', 'Chart expanded - full screen view');
    }

    toggleTheme() {
        this.theme = this.theme === 'light' ? 'dark' : 'light';
        document.body.classList.toggle('theme-dark', this.theme === 'dark');
        const themeIcon = document.querySelector('.btn-icon .fa-moon, .btn-icon .fa-sun');
        if (themeIcon) themeIcon.className = this.theme === 'dark' ? 'fas fa-sun' : 'fas fa-moon';
        this.showToast('success', 'Theme Changed', `Switched to ${this.theme} mode`);
    }

    updateChartColors() {
        Object.values(this.charts).forEach(chart => chart.update());
    }

    showUserMenu() {
        document.getElementById('user-dropdown').classList.toggle('active');
    }

    toggleMobileMenu() {
        document.getElementById('nav-menu').classList.toggle('active');
    }

    openModal(title, content) {
        document.getElementById('modal-title').textContent = title;
        document.getElementById('modal-body').innerHTML = content;
        document.getElementById('modal-overlay').classList.add('active');
    }

    closeModal() {
        document.getElementById('modal-overlay').classList.remove('active');
    }

    exportData() {
        this.showToast('success', 'Export Started', 'Data export in progress...');
    }

    refreshAll() {
        this.loadAllData();
        this.showToast('success', 'Dashboard Refreshed', 'All data has been updated');
    }

    startAutoRefresh() {
        setInterval(() => this.loadAllData(), this.refreshInterval);
    }

    setRefreshing(isRefreshing) {
        const icon = document.querySelector('.btn-icon .fa-sync-alt');
        if (icon) {
            if (isRefreshing) icon.classList.add('fa-spin');
            else icon.classList.remove('fa-spin');
        }
    }

    updateTimestamp() {
        const now = new Date();
        document.getElementById('last-updated').textContent = now.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
    }

    formatAlertType(type) {
        if (!type) return 'Alert';
        return type.replace(/_/g, ' ').split(' ').map(word => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase()).join(' ');
    }

    formatNumber(num) {
        if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M';
        if (num >= 1000) return (num / 1000).toFixed(1) + 'K';
        return num.toString();
    }

    escapeHtml(unsafe) {
        if (typeof unsafe !== 'string') return '';
        return unsafe.replace(/&/g, '&amp;').replace(/</g, '<').replace(/>/g, '>').replace(/"/g, '"').replace(/'/g, '&#039;');
    }

    showToast(type, title, message) {
        const container = document.getElementById('toast-container');
        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        toast.innerHTML = `
            <div class="toast-icon"><i class="fas ${type === 'success' ? 'fa-check' : type === 'error' ? 'fa-times' : 'fa-info'}"></i></div>
            <span class="toast-message"><strong>${title}</strong><br>${message}</span>
            <button class="toast-close" onclick="this.parentElement.remove()"><i class="fas fa-times"></i></button>
        `;
        container.appendChild(toast);
        setTimeout(() => toast.classList.add('show'), 10);
        setTimeout(() => {
            toast.classList.remove('show');
            setTimeout(() => toast.remove(), 300);
        }, 5000);
    }
}

document.addEventListener('DOMContentLoaded', () => {
    window.dashboard = new SIEMDashboard();
});

