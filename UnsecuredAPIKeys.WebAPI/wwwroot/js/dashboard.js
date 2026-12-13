/**
 * APIHUNTER V2 - CONTROL CENTER CLIENT ENGINE
 */

const STATE = {
    accessToken: localStorage.getItem('APIHunter-Access-Token') || '',
    isAdmin: false,
    activeTab: 'dashboard-tab',
    keys: [], // In-memory database cache
    filteredKeys: [],
    keysAreUnmasked: false,
    queries: [],
    tokens: [],
    workers: [],
    currentPage: 1,
    pageSize: 15,
    refreshIntervalId: null,
    apiTypes: [],
    isRawConsoleVisible: false
};

// UI Element Cache
const UI = {
    accessCodeInput: document.getElementById('access-code-input'),
    signInBtn: document.getElementById('sign-in-btn'),
    logoutBtn: document.getElementById('logout-btn'),
    navItems: document.querySelectorAll('.nav-item'),
    tabContents: document.querySelectorAll('.tab-content'),
    pageTitleText: document.getElementById('page-title-text'),
    
    // Category Cards
    catValAi: document.getElementById('cat-val-ai'),
    catValDb: document.getElementById('cat-val-db'),
    catValServers: document.getElementById('cat-val-servers'),
    catValCloud: document.getElementById('cat-val-cloud'),
    lastSignalVal: document.getElementById('stat-last-signal'),
    
    // Job Runner Elements
    startScraperBtn: document.getElementById('start-scraper-btn'),
    startVerifierBtn: document.getElementById('start-verifier-btn'),
    verifierTypesInput: document.getElementById('verifier-types-select'),
    verifierReverifyCheck: document.getElementById('verifier-reverify-check'),
    jobsTbody: document.getElementById('jobs-tbody'),
    
    // Keys Explorer Elements
    keySearchInput: document.getElementById('key-search'),
    filterStatusSelect: document.getElementById('filter-status'),
    filterTypeSelect: document.getElementById('filter-type'),
    filterSortSelect: document.getElementById('filter-sort'),
    toggleRawConsoleBtn: document.getElementById('toggle-raw-console-btn'),
    resetFiltersBtn: document.getElementById('reset-filters-btn'),
    keysTbody: document.getElementById('keys-tbody'),
    keysTotalCountText: document.getElementById('keys-total-count'),
    prevPageBtn: document.getElementById('prev-page-btn'),
    nextPageBtn: document.getElementById('next-page-btn'),
    pageNumDisplay: document.getElementById('page-num-display'),
    
    // Raw Console elements
    rawExportConsole: document.getElementById('raw-export-console'),
    rawExportTextarea: document.getElementById('raw-export-textarea'),
    copyRawTextBtn: document.getElementById('copy-raw-text-btn'),
    
    // Workers Elements
    workersTbody: document.getElementById('workers-tbody'),
    
    // Config Elements
    newQueryInput: document.getElementById('new-query-input'),
    addQueryBtn: document.getElementById('add-query-btn'),
    queriesList: document.getElementById('queries-list'),
    
    newTokenInput: document.getElementById('new-token-input'),
    newTokenProvider: document.getElementById('new-token-provider'),
    addTokenBtn: document.getElementById('add-token-btn'),
    tokensList: document.getElementById('tokens-list'),
    
    resetConfirmInput: document.getElementById('reset-confirm-input'),
    resetDbBtn: document.getElementById('reset-db-btn'),
    
    // Modal Details Inspector
    keyModal: document.getElementById('key-modal'),
    modalCloseBtn: document.getElementById('modal-close-btn'),
    modalFullKey: document.getElementById('modal-full-key'),
    modalCopyBtn: document.getElementById('modal-copy-btn'),
    modalKeyType: document.getElementById('modal-key-type'),
    modalKeyStatus: document.getElementById('modal-key-status'),
    modalKeyBalance: document.getElementById('modal-key-balance'),
    modalKeyTier: document.getElementById('modal-key-tier'),
    modalKeyResponse: document.getElementById('modal-key-response'),
    modalKeyDetails: document.getElementById('modal-key-details')
};

// Initialize Application
document.addEventListener('DOMContentLoaded', async () => {
    setupEventListeners();
    await validateSession();
    fetchApiTypes();
    
    // Start auto polling loop (every 10 seconds for jobs/heartbeats, key data loads on tab switch)
    STATE.refreshIntervalId = setInterval(runPollingCycle, 10000);
});

// Event Listeners Routing
function setupEventListeners() {
    UI.signInBtn.addEventListener('click', signIn);
    UI.accessCodeInput.addEventListener('keypress', (event) => {
        if (event.key === 'Enter') signIn();
    });
    UI.logoutBtn.addEventListener('click', signOut);

    // Tab Switch Coordinator
    UI.navItems.forEach(item => {
        item.addEventListener('click', () => {
            const targetTab = item.getAttribute('data-tab');
            switchTab(targetTab);
        });
    });

    // Key modal close actions
    UI.modalCloseBtn.addEventListener('click', () => UI.keyModal.classList.add('hidden'));
    UI.keyModal.addEventListener('click', (e) => {
        if (e.target === UI.keyModal) {
            UI.keyModal.classList.add('hidden');
        }
    });
    
    // Copy button inside details modal
    UI.modalCopyBtn.addEventListener('click', () => {
        navigator.clipboard.writeText(UI.modalFullKey.innerText);
        showNotification('Full key copied to clipboard!', 'success');
    });

    // Keys Filtering actions
    UI.keySearchInput.addEventListener('input', applyKeysFilters);
    UI.filterStatusSelect.addEventListener('change', applyKeysFilters);
    UI.filterTypeSelect.addEventListener('change', applyKeysFilters);
    UI.filterSortSelect.addEventListener('change', applyKeysFilters);
    


    // Raw Console Toggle
    UI.toggleRawConsoleBtn.addEventListener('click', () => {
        STATE.isRawConsoleVisible = !STATE.isRawConsoleVisible;
        if (STATE.isRawConsoleVisible) {
            UI.rawExportConsole.classList.remove('hidden');
            UI.toggleRawConsoleBtn.innerText = 'Hide Raw Text';
            updateRawConsole();
        } else {
            UI.rawExportConsole.classList.add('hidden');
            UI.toggleRawConsoleBtn.innerText = 'Show Raw Text';
        }
    });

    // Copy Raw Console Button
    UI.copyRawTextBtn.addEventListener('click', () => {
        UI.rawExportTextarea.select();
        document.execCommand('copy');
        showNotification('Raw credentials copied to clipboard!', 'success');
    });

    UI.resetFiltersBtn.addEventListener('click', () => {
        UI.keySearchInput.value = '';
        UI.filterStatusSelect.value = 'All';
        UI.filterTypeSelect.value = 'All';
        UI.filterSortSelect.value = 'recent';
        applyKeysFilters();
    });

    // Key pagination controllers
    UI.prevPageBtn.addEventListener('click', () => {
        if (STATE.currentPage > 1) {
            STATE.currentPage--;
            renderKeysTable();
        }
    });
    UI.nextPageBtn.addEventListener('click', () => {
        const maxPage = Math.ceil(STATE.filteredKeys.length / STATE.pageSize);
        if (STATE.currentPage < maxPage) {
            STATE.currentPage++;
            renderKeysTable();
        }
    });

    // Job Buttons triggers
    UI.startScraperBtn.addEventListener('click', triggerScraperJob);
    UI.startVerifierBtn.addEventListener('click', triggerVerifierJob);

    // Config: Add query
    UI.addQueryBtn.addEventListener('click', addSearchQuery);
    UI.newQueryInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') addSearchQuery();
    });

    // Config: Add token
    UI.addTokenBtn.addEventListener('click', addGitHubToken);
    UI.newTokenInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') addGitHubToken();
    });



    // Database Reset controls
    UI.resetConfirmInput.addEventListener('input', () => {
        const val = UI.resetConfirmInput.value.trim();
        UI.resetDbBtn.disabled = (val !== 'CONFIRM_RESET');
    });
    UI.resetDbBtn.addEventListener('click', resetDatabase);
}

// Switch view tabs
function switchTab(tabId) {
    // UI states
    UI.navItems.forEach(i => i.classList.remove('active'));
    UI.tabContents.forEach(c => c.classList.remove('active'));
    
    const targetItem = document.querySelector(`.nav-item[data-tab="${tabId}"]`);
    const targetContent = document.getElementById(tabId);
    
    if (targetItem && targetContent) {
        targetItem.classList.add('active');
        targetContent.classList.add('active');
        STATE.activeTab = tabId;
        
        // Update Title text
        const titles = {
            'dashboard-tab': 'Dashboard Overview',
            'keys-tab': 'Keys Explorer',
            'workers-tab': 'Workers Network Monitor',
            'config-tab': 'Settings & Controls'
        };
        UI.pageTitleText.innerText = titles[tabId] || 'Control Center';
        
        // Trigger specific load logic
        runTabLoadingLogic(tabId);
    }
}

// Load data specifically needed for selected tab
function runTabLoadingLogic(tabId) {
    if (!STATE.accessToken) return;
    
    switch (tabId) {
        case 'dashboard-tab':
            fetchDashboardStats();
            if (STATE.isAdmin) fetchBackgroundJobs();
            break;
        case 'keys-tab':
            fetchRecentKeys();
            break;
        case 'workers-tab':
            fetchWorkerNodes();
            break;
        case 'config-tab':
            fetchQueries();
            fetchGitHubTokens();
            break;
    }
}

// Core loop refreshing active views
function runPollingCycle() {
    // Poll running jobs & heartbeats every 10 seconds
    if (STATE.accessToken) {
        if (STATE.activeTab === 'dashboard-tab' && STATE.isAdmin) {
            fetchBackgroundJobs();
        } else if (STATE.activeTab === 'workers-tab') {
            fetchWorkerNodes();
        }
    }
}

// Request Helper wrapping auth header
async function apiCall(endpoint, method = 'GET', body = null) {
    const headers = {
        'Accept': 'application/json'
    };
    
    if (STATE.accessToken) {
        headers['X-Access-Token'] = STATE.accessToken;
    }
    
    const config = {
        method,
        headers
    };
    
    if (body) {
        headers['Content-Type'] = 'application/json';
        config.body = JSON.stringify(body);
    }
    
    const response = await fetch(endpoint, config);
    
    if (response.status === 401) {
        throw new Error('UNAUTHORIZED');
    }
    
    if (!response.ok) {
        const text = await response.text();
        let errMsg = text;
        try {
            const json = JSON.parse(text);
            errMsg = json.message || text;
        } catch(e) {}
        throw new Error(errMsg);
    }
    
    const contentType = response.headers.get('content-type');
    if (contentType && contentType.includes('application/json')) {
        return await response.json();
    }
    return await response.text();
}

// Validate the short-lived session issued after access-code login.
async function validateSession() {
    if (!STATE.accessToken) {
        setAuthorizedUI(false);
        return;
    }
    
    try {
        const response = await apiCall('/api/access/me');
        setAuthorizedUI(true);
        STATE.isAdmin = response.role === 'Admin';
        document.querySelectorAll('.admin-only').forEach(el => {
            el.classList.toggle('hidden', !STATE.isAdmin);
        });
        if (!STATE.isAdmin && (STATE.activeTab === 'config-tab' || STATE.activeTab === 'workers-tab')) {
            switchTab('dashboard-tab');
        }
        
        // Prefetch keys once into memory to initialize counts and avoid redundant DB hits
        await initKeysCache();
        
        // Fetch current active tab data
        runTabLoadingLogic(STATE.activeTab);
        
    } catch (err) {
        console.error('Session validation error:', err);
        setAuthorizedUI(false);
        if (err.message === 'UNAUTHORIZED') {
            localStorage.removeItem('APIHunter-Access-Token');
            STATE.accessToken = '';
            showNotification('Your session has expired. Please sign in again.', 'warning');
        } else {
            showNotification('Unable to connect to Master API server.', 'danger');
        }
    }
}

// Update UI lock state based on authorization
function setAuthorizedUI(isAuth) {
    if (isAuth) {
        UI.accessCodeInput.value = '';
        UI.accessCodeInput.classList.remove('input-danger');
        UI.accessCodeInput.style.borderColor = 'var(--accent-emerald)';
        UI.logoutBtn.classList.remove('hidden');
        document.querySelector('.connection-status').innerHTML = `
            <span class="pulse-dot green"></span>
            <span class="status-text">Authenticated</span>
        `;
    } else {
        UI.accessCodeInput.classList.add('input-danger');
        UI.accessCodeInput.style.borderColor = 'var(--accent-red)';
        UI.logoutBtn.classList.add('hidden');
        document.querySelector('.connection-status').innerHTML = `
            <span class="pulse-dot red"></span>
            <span class="status-text">Unauthorized</span>
        `;
        // Hide Admin tabs
        document.querySelectorAll('.admin-only').forEach(el => el.classList.add('hidden'));
    }
}

async function signIn() {
    const accessCode = UI.accessCodeInput.value;
    if (!accessCode) {
        showNotification('Enter an access code to continue.', 'warning');
        return;
    }

    try {
        const response = await fetch('/api/access/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
            body: JSON.stringify({ accessCode })
        });

        if (!response.ok) throw new Error('INVALID_ACCESS_CODE');
        const session = await response.json();
        STATE.accessToken = session.accessToken;
        localStorage.setItem('APIHunter-Access-Token', session.accessToken);
        await validateSession();
        showNotification(`Signed in as ${session.role}.`, 'success');
    } catch (err) {
        showNotification('Invalid access code.', 'danger');
    }
}

async function signOut() {
    try {
        await apiCall('/api/access/logout', 'POST');
    } catch (err) {
        // Clear the local session even when the server is unreachable.
    }

    STATE.accessToken = '';
    STATE.isAdmin = false;
    STATE.keys = [];
    STATE.filteredKeys = [];
    localStorage.removeItem('APIHunter-Access-Token');
    document.querySelectorAll('.admin-only').forEach(el => el.classList.add('hidden'));
    setAuthorizedUI(false);
    UI.keysTbody.innerHTML = '<tr><td colspan="8" class="text-center text-muted">Sign in to view API-key results.</td></tr>';
    showNotification('Signed out.', 'info');
}

// Fetch Master API Types List
async function fetchApiTypes() {
    try {
        const types = await apiCall('/api/Verifier/api-types');
        STATE.apiTypes = types;
        
        // Populate filter type dropdown
        UI.filterTypeSelect.innerHTML = '<option value="All">All API Types</option>';
        types.forEach(type => {
            const opt = document.createElement('option');
            opt.value = type.name;
            opt.innerText = `${type.name} (${type.category})`;
            UI.filterTypeSelect.appendChild(opt);
        });
    } catch(err) {
        console.error('Failed to load api-types:', err);
    }
}

// Optimized Cache Loaders to prevent database load
async function initKeysCache() {
    const keyData = await apiCall('/api/Status/recent-keys?limit=300');
    STATE.keys = keyData;
    STATE.keysAreUnmasked = STATE.isAdmin;
    
    // Calculate and render categories card values immediately from the in-memory cache
    calculateCategoriesSummary();
}

// Load full unmasked keys if requested
async function loadUnmaskedKeysCache() {
    if (!STATE.isAdmin) {
        showNotification('Only administrators can view unmasked API keys.', 'warning');
        return;
    }

    try {
        STATE.keys = await apiCall('/api/Status/recent-keys?limit=300');
        STATE.keysAreUnmasked = true;
    } catch (err) {
        showNotification('Failed to fetch full unmasked keys. Admin role required.', 'danger');
    }
}

// Client Side Category Calculations - Grouping and Counting without Database Queries
function calculateCategoriesSummary() {
    let aiCount = 0;
    let dbCount = 0;
    let serverCount = 0;
    let cloudCount = 0;
    
    // Classify valid/validnocredits keys into categories
    STATE.keys.forEach(key => {
        const status = key.status;
        if (status !== 'Valid' && status !== 'ValidNoCredits') return;
        
        const type = (key.apiTypeName || '').toLowerCase();
        
        // AI Categories
        if (
            type.includes('openai') ||
            type.includes('anthropic') ||
            type.includes('google') ||
            type.includes('deepseek') ||
            type.includes('cohere') ||
            type.includes('eleven') ||
            type.includes('stability') ||
            type.includes('together') ||
            type.includes('xai') ||
            type.includes('mistral') ||
            type.includes('groq') ||
            type.includes('perplexity') ||
            type.includes('huggingface') ||
            type.includes('replicate') ||
            type.includes('fireworks') ||
            type.includes('kling') ||
            type.includes('pollo') ||
            type.includes('runway') ||
            type.includes('a2e') ||
            type.includes('piapi') ||
            type.includes('openrouter') ||
            type.includes('cerebras') ||
            type.includes('voyage') ||
            type.includes('ai21') ||
            type.includes('assembly') ||
            type.includes('deepgram') ||
            type.includes('jina') ||
            type.includes('upstage') ||
            type.includes('leonardo') ||
            type.includes('fal') ||
            type.includes('runpod')
        ) {
            aiCount++;
        }
        // Database Categories
        else if (
            type.includes('redis') ||
            type.includes('mysql') ||
            type.includes('postgres') ||
            type.includes('mongodb') ||
            type.includes('couchdb') ||
            type.includes('dynamodb')
        ) {
            dbCount++;
        }
        // Server login formats
        else if (
            type.includes('ssh') ||
            type.includes('ftp') ||
            type.includes('servercredential')
        ) {
            serverCount++;
        }
        // Cloud providers
        else if (
            type.includes('aws') ||
            type.includes('azure') ||
            type.includes('gcp')
        ) {
            cloudCount++;
        }
        else {
            // Default fallback based on category name returned by registry if available
            const apiDef = STATE.apiTypes.find(t => t.name.toLowerCase() === type);
            if (apiDef) {
                const catName = apiDef.category.toLowerCase();
                if (catName.includes('ai') || catName.includes('llm')) aiCount++;
                else if (catName.includes('db') || catName.includes('database')) dbCount++;
                else if (catName.includes('server') || catName.includes('ssh')) serverCount++;
                else if (catName.includes('cloud')) cloudCount++;
            } else {
                // Default to AI
                aiCount++;
            }
        }
    });
    
    // Write values to cards
    UI.catValAi.innerText = aiCount;
    UI.catValDb.innerText = dbCount;
    UI.catValServers.innerText = serverCount;
    UI.catValCloud.innerText = cloudCount;
}

// Tab: Dashboard Stats Fetch
async function fetchDashboardStats() {
    try {
        const nodeStats = await apiCall('/api/v1/Nodes/stats');
        
        if (nodeStats.lastDiscoveryAt) {
            const date = new Date(nodeStats.lastDiscoveryAt);
            UI.lastSignalVal.innerText = date.toLocaleString();
        } else {
            UI.lastSignalVal.innerText = 'NO ACTIVITY RECORDED';
        }
        
        // Re-read memory cache to update categories summary without hitting database
        calculateCategoriesSummary();
        
    } catch (err) {
        console.error('Failed to load dashboard statistics:', err);
    }
}

// Tab: Background Jobs Fetch
async function fetchBackgroundJobs() {
    try {
        const scraperJobs = await apiCall('/api/Scraper/jobs');
        const verifierJobs = await apiCall('/api/Verifier/jobs');
        
        const allJobs = [...scraperJobs, ...verifierJobs];
        UI.jobsTbody.innerHTML = '';
        
        if (allJobs.length === 0) {
            UI.jobsTbody.innerHTML = `
                <tr>
                    <td colspan="6" class="text-center text-muted">No active background jobs running.</td>
                </tr>
            `;
            return;
        }
        
        allJobs.forEach(job => {
            const tr = document.createElement('tr');
            
            let badgeClass = 'badge-muted';
            if (job.status === 'Running') badgeClass = 'badge-cyan animate-pulse';
            else if (job.status === 'Completed') badgeClass = 'badge-emerald';
            else if (job.status === 'Cancelled') badgeClass = 'badge-amber';
            else if (job.status === 'Failed') badgeClass = 'badge-red';
            
            // Calculate runtime
            const started = new Date(job.startedAt);
            const ended = job.completedAt ? new Date(job.completedAt) : new Date();
            const diffMs = ended - started;
            const diffSec = Math.floor(diffMs / 1000);
            const m = Math.floor(diffSec / 60);
            const s = diffSec % 60;
            const durationStr = `${m}m ${s}s`;
            
            let actionBtn = '';
            if (job.status === 'Running') {
                actionBtn = `<button class="btn btn-sm btn-danger py-1 px-2" style="font-size: 11px; padding: 2px 6px;" onclick="stopJob('${job.jobId}', '${job.jobType}')">Stop</button>`;
            } else {
                actionBtn = `<span class="text-muted">-</span>`;
            }
            
            tr.innerHTML = `
                <td><code class="key-preview" style="max-width: 90px; padding: 2px 6px;">${job.jobId.substring(0, 8)}...</code></td>
                <td><span class="badge ${job.jobType === 'Scraper' ? 'badge-blue' : 'badge-emerald'}">${job.jobType}</span></td>
                <td><span class="badge ${badgeClass}">${job.status}</span></td>
                <td>${durationStr}</td>
                <td><code>${job.ownerTelegramId || 'System'}</code></td>
                <td>${actionBtn}</td>
            `;
            
            UI.jobsTbody.appendChild(tr);
        });
        
    } catch(err) {
        console.error('Failed to load active jobs:', err);
    }
}

// Stop running job
async function stopJob(jobId, jobType) {
    const route = jobType === 'Scraper' ? `/api/Scraper/stop/${jobId}` : `/api/Verifier/stop/${jobId}`;
    try {
        const response = await apiCall(route, 'POST');
        showNotification(response.message || 'Job stop requested.', 'success');
        fetchBackgroundJobs();
    } catch(err) {
        showNotification(`Failed to stop job: ${err.message}`, 'danger');
    }
}
window.stopJob = stopJob;

// Trigger Scraper Job
async function triggerScraperJob() {
    UI.startScraperBtn.disabled = true;
    UI.startScraperBtn.innerText = 'Launching...';
    
    try {
        const response = await apiCall('/api/Scraper/start', 'POST');
        showNotification(`Scraper Job started: ID ${response.jobId.substring(0, 8)}`, 'success');
        fetchBackgroundJobs();
    } catch(err) {
        showNotification(`Failed to start scraper: ${err.message}`, 'danger');
    } finally {
        UI.startScraperBtn.disabled = false;
        UI.startScraperBtn.innerText = '🚀 Start Scraper Daemon';
    }
}

// Trigger Verifier Job
async function triggerVerifierJob() {
    UI.startVerifierBtn.disabled = true;
    UI.startVerifierBtn.innerText = 'Launching...';
    
    const apiTypes = UI.verifierTypesInput.value.trim();
    const reverify = UI.verifierReverifyCheck.checked;
    
    const queryParams = new URLSearchParams();
    if (apiTypes) queryParams.append('apiTypes', apiTypes);
    queryParams.append('reverify', reverify);
    
    try {
        const response = await apiCall(`/api/Verifier/start?${queryParams.toString()}`, 'POST');
        showNotification(`Verifier Job started: ID ${response.jobId.substring(0, 8)}`, 'success');
        fetchBackgroundJobs();
    } catch(err) {
        showNotification(`Failed to start verifier: ${err.message}`, 'danger');
    } finally {
        UI.startVerifierBtn.disabled = false;
        UI.startVerifierBtn.innerText = '🔍 Run Verifier';
    }
}

// Tab: Keys Explorer Fetch (Use local cache when possible to minimize database load)
async function fetchRecentKeys() {
    UI.keysTbody.innerHTML = `
        <tr>
            <td colspan="8" class="text-center"><div class="btn-spinner" style="margin: 0 auto;"></div></td>
        </tr>
    `;
    
    try {
        // Replace the cache so a previous administrator session cannot leave raw
        // values available after a normal-user sign-in.
        const data = await apiCall('/api/Status/recent-keys?limit=300');
        STATE.keys = data;
        STATE.keysAreUnmasked = STATE.isAdmin;
        
        applyKeysFilters();
    } catch(err) {
        console.error('Failed to fetch recent keys:', err);
        UI.keysTbody.innerHTML = `
            <tr>
                <td colspan="8" class="text-center text-danger">Error loading keys: ${err.message}</td>
            </tr>
        `;
    }
}

// Apply searches & filters on cached keys
function applyKeysFilters() {
    const searchVal = UI.keySearchInput.value.toLowerCase().trim();
    const statusVal = UI.filterStatusSelect.value;
    const typeVal = UI.filterTypeSelect.value;
    
    STATE.filteredKeys = STATE.keys.filter(key => {
        // Status matching
        if (statusVal !== 'All') {
            if (statusVal === 'Valid' && key.status !== 'Valid') return false;
            if (statusVal === 'ValidNoCredits' && key.status !== 'ValidNoCredits') return false;
            if (statusVal === 'Unverified' && key.status !== 'Unverified') return false;
            if (statusVal === 'Invalid' && key.status !== 'Invalid') return false;
            if (statusVal === 'Error' && key.status !== 'Error') return false;
        }
        
        // Type matching
        if (typeVal !== 'All' && key.apiTypeName !== typeVal) return false;
        
        // Keyword text matching
        if (searchVal) {
            const rawKey = key.apiKey || '';
            const keyText = STATE.revealKeys ? rawKey : (key.keyPreview || '');
            const inPreview = keyText.toLowerCase().includes(searchVal);
            const inType = key.apiTypeName && key.apiTypeName.toLowerCase().includes(searchVal);
            const inStatus = key.status && key.status.toLowerCase().includes(searchVal);
            const inTier = key.accountTier && key.accountTier.toLowerCase().includes(searchVal);
            
            if (!inPreview && !inType && !inStatus && !inTier) return false;
        }
        
        return true;
    });
    
    // Apply Sorting
    const sortVal = UI.filterSortSelect ? UI.filterSortSelect.value : 'recent';
    if (sortVal === 'api-type') {
        STATE.filteredKeys.sort((a, b) => (a.apiTypeName || '').localeCompare(b.apiTypeName || ''));
    } else if (sortVal === 'balance-high') {
        STATE.filteredKeys.sort((a, b) => {
            const getNumeric = (val) => {
                if (!val) return -1;
                const match = val.toString().replace(/,/g, '').match(/[-+]?[0-9]*\.?[0-9]+/);
                return match ? parseFloat(match[0]) : 0;
            };
            return getNumeric(b.balance) - getNumeric(a.balance);
        });
    } else {
        STATE.filteredKeys.sort((a, b) => {
            const dateA = a.firstFoundUTC ? new Date(a.firstFoundUTC) : new Date(0);
            const dateB = b.firstFoundUTC ? new Date(b.firstFoundUTC) : new Date(0);
            return dateB - dateA;
        });
    }
    
    STATE.currentPage = 1;
    renderKeysTable();
    updateRawConsole();
}

// Render paginated keys list
function renderKeysTable() {
    UI.keysTbody.innerHTML = '';
    
    const totalCount = STATE.filteredKeys.length;
    UI.keysTotalCountText.innerText = `Found ${totalCount} records`;
    
    if (totalCount === 0) {
        UI.keysTbody.innerHTML = `
            <tr>
                <td colspan="8" class="text-center text-muted">No API keys match your criteria.</td>
            </tr>
        `;
        UI.prevPageBtn.disabled = true;
        UI.nextPageBtn.disabled = true;
        UI.pageNumDisplay.innerText = 'Page 1 of 1';
        return;
    }
    
    const maxPage = Math.ceil(totalCount / STATE.pageSize);
    if (STATE.currentPage > maxPage) STATE.currentPage = maxPage || 1;
    
    const startIdx = (STATE.currentPage - 1) * STATE.pageSize;
    const pageKeys = STATE.filteredKeys.slice(startIdx, startIdx + STATE.pageSize);
    
    // Toggle Pagination Buttons
    UI.prevPageBtn.disabled = (STATE.currentPage === 1);
    UI.nextPageBtn.disabled = (STATE.currentPage === maxPage);
    UI.pageNumDisplay.innerText = `Page ${STATE.currentPage} of ${maxPage}`;
    
    pageKeys.forEach(key => {
        const tr = document.createElement('tr');
        
        let typeBadgeClass = 'badge-muted';
        if (key.apiTypeName === 'OpenAI' || key.apiType === 10) typeBadgeClass = 'badge-emerald';
        else if (key.apiTypeName === 'Anthropic' || key.apiType === 20) typeBadgeClass = 'badge-cyan';
        else if (key.apiTypeName === 'Google' || key.apiType === 30) typeBadgeClass = 'badge-blue';
        else if (key.apiTypeName === 'DeepSeek' || key.apiType === 40) typeBadgeClass = 'badge-amber';
        else if (key.apiTypeName === 'Stripe' || key.apiType === 460) typeBadgeClass = 'badge-purple';
        else if (key.apiTypeName === 'TikTok' || key.apiType === 470) typeBadgeClass = 'badge-pink';
        else if (key.apiTypeName === 'GcpHmac' || key.apiType === 480) typeBadgeClass = 'badge-cyan';
        else if (key.apiTypeName === 'Facebook' || key.apiType === 440) typeBadgeClass = 'badge-blue';
        else if (key.apiTypeName === 'GoogleOAuth' || key.apiType === 450) typeBadgeClass = 'badge-red';
        else if (key.apiTypeName === 'ServerCredential' || key.apiType === 500) typeBadgeClass = 'badge-cyan';
        
        let statusBadgeClass = 'badge-muted';
        if (key.status === 'Valid') statusBadgeClass = 'badge-emerald';
        else if (key.status === 'ValidNoCredits') statusBadgeClass = 'badge-amber';
        else if (key.status === 'Invalid') statusBadgeClass = 'badge-red';
        else if (key.status === 'Unverified') statusBadgeClass = 'badge-blue';
        else if (key.status === 'Error') statusBadgeClass = 'badge-red';
        
        const foundDate = new Date(key.firstFoundUTC).toLocaleDateString();
        const lastCheck = key.lastCheckedUTC ? new Date(key.lastCheckedUTC).toLocaleDateString() : 'Never';
        
        // Show unmasked key directly in the table
        const displayKeyString = key.apiKey || key.keyPreview || '***';
        
        tr.innerHTML = `
            <td><span class="badge ${typeBadgeClass}">${key.apiTypeName}</span></td>
            <td><span class="badge ${statusBadgeClass}">${key.status}</span></td>
            <td>
                <div class="key-preview-container">
                    <code class="key-preview" style="max-width: 320px;">${displayKeyString}</code>
                    <button class="btn btn-secondary btn-sm p-1" style="height:24px;width:24px; padding: 0;" onclick="copySnippet('${displayKeyString}')">📋</button>
                </div>
            </td>
            <td><code class="text-muted">${key.balance || '-'}</code></td>
            <td><span class="text-muted">${key.accountTier || '-'}</span></td>
            <td>${foundDate}</td>
            <td>${lastCheck}</td>
            <td>
                <button class="btn btn-secondary btn-sm" style="padding: 2px 8px; font-size: 11px;" onclick="inspectKeyDetails('${key.id}')">Inspect</button>
            </td>
        `;
        
        UI.keysTbody.appendChild(tr);
    });
}

// Copy helper
function copySnippet(text) {
    navigator.clipboard.writeText(text);
    showNotification('Credential copied!', 'info');
}
window.copySnippet = copySnippet;

// Inspector modal trigger
async function inspectKeyDetails(keyId) {
    const key = STATE.keys.find(k => k.id == keyId);
    if (!key) return;
    
    // Check if we have unmasked key, else try to load it first
    if (!key.apiKey && STATE.keysAreUnmasked) {
        // If we are marked as unmasked but don't have it, try reloading
        await loadUnmaskedKeysCache();
    }
    
    const displayKey = key.apiKey || key.keyPreview;
    
    UI.modalFullKey.innerText = displayKey;
    UI.modalKeyType.innerText = key.apiTypeName;
    UI.modalKeyStatus.innerText = key.status;
    UI.modalKeyBalance.innerText = key.balance || 'No balance data';
    UI.modalKeyTier.innerText = key.accountTier || 'Unknown Tier';
    
    let rawResponse = key.validationResponse || '{}';
    try {
        const parsed = JSON.parse(rawResponse);
        UI.modalKeyResponse.innerText = JSON.stringify(parsed, null, 4);
    } catch(e) {
        UI.modalKeyResponse.innerText = rawResponse;
    }

    // Show every stored API-key field except repository/source references.
    // Sources are intentionally excluded from the webpage view.
    const details = {
        id: key.id,
        apiKey: displayKey,
        apiType: key.apiTypeName || key.apiType,
        status: key.status,
        searchProvider: key.searchProvider,
        balance: key.balance,
        accountTier: key.accountTier,
        validationResponse: key.validationResponse,
        metadata: key.metadata,
        firstFoundUTC: key.firstFoundUTC,
        lastFoundUTC: key.lastFoundUTC,
        lastCheckedUTC: key.lastCheckedUTC,
        timesDisplayed: key.timesDisplayed,
        errorCount: key.errorCount,
        discoveredByTelegramId: key.discoveredByTelegramId,
        awsAccountId: key.awsAccountId,
        awsUserArn: key.awsUserArn,
        awsUserId: key.awsUserId,
        awsCredentialType: key.awsCredentialType,
        awsAttachedPolicies: key.awsAttachedPolicies,
        awsRiskLevel: key.awsRiskLevel,
        awsIsRootAccount: key.awsIsRootAccount
    };
    UI.modalKeyDetails.innerText = JSON.stringify(details, null, 4);
    
    UI.keyModal.classList.remove('hidden');
}
window.inspectKeyDetails = inspectKeyDetails;

// Update Raw Text Export Area (Minimizes Database load by reading directly from JavaScript state)
function updateRawConsole() {
    if (!STATE.isRawConsoleVisible) return;
    
    let rawText = '';
    
    STATE.filteredKeys.forEach(k => {
        const keyString = k.apiKey || k.keyPreview || '***';
        const balanceStr = k.balance ? ` [Balance: ${k.balance}]` : '';
        const tierStr = k.accountTier ? ` [Tier: ${k.accountTier}]` : '';
        
        rawText += `${k.apiTypeName} | ${keyString} | Status: ${k.status}${balanceStr}${tierStr}\n`;
    });
    
    UI.rawExportTextarea.value = rawText || 'No credentials matching current filters.';
}

// Tab: Worker Nodes Fetch
async function fetchWorkerNodes() {
    UI.workersTbody.innerHTML = `
        <tr>
            <td colspan="6" class="text-center"><div class="btn-spinner" style="margin: 0 auto;"></div></td>
        </tr>
    `;
    
    try {
        const data = await apiCall('/api/v1/Nodes');
        STATE.workers = data;
        UI.workersTbody.innerHTML = '';
        
        if (data.length === 0) {
            UI.workersTbody.innerHTML = `
                <tr>
                    <td colspan="6" class="text-center text-muted">No worker nodes registered in the database.</td>
                </tr>
            `;
            return;
        }
        
        data.forEach(node => {
            const tr = document.createElement('tr');
            
            const lastPing = node.lastNodeHeartbeatUtc 
                ? new Date(node.lastNodeHeartbeatUtc).toLocaleString() 
                : 'Never';
                
            const activeBadgeClass = node.isActive ? 'badge-emerald' : 'badge-muted';
            const activeStatusText = node.isActive ? 'Online' : 'Offline';
            
            tr.innerHTML = `
                <td><code>${node.telegramId}</code></td>
                <td>@${node.username || 'unknown'}</td>
                <td><code class="text-muted">${node.nodeUrl || 'Direct IP'}</code></td>
                <td>${lastPing}</td>
                <td><span class="badge ${node.isAdmin ? 'badge-pink' : 'badge-blue'}">${node.isAdmin ? 'Master Admin' : 'Ghost Worker'}</span></td>
                <td>
                    <span class="badge ${activeBadgeClass}">
                        <span class="pulse-dot ${node.isActive ? 'green' : 'red'}" style="margin-right: 5px;"></span>
                        ${activeStatusText}
                    </span>
                </td>
            `;
            UI.workersTbody.appendChild(tr);
        });
        
    } catch(err) {
        console.error('Failed to load workers:', err);
        UI.workersTbody.innerHTML = `
            <tr>
                <td colspan="6" class="text-center text-danger">Error loading workers: ${err.message === 'UNAUTHORIZED' ? 'Admin token required' : err.message}</td>
            </tr>
        `;
    }
}

// Tab: Search Queries config list
async function fetchQueries() {
    UI.queriesList.innerHTML = '<div class="text-muted">Loading queries...</div>';
    
    try {
        const data = await apiCall('/api/Status/search-queries');
        STATE.queries = data;
        UI.queriesList.innerHTML = '';
        
        if (data.length === 0) {
            UI.queriesList.innerHTML = '<div class="text-center text-muted p-3">No search queries configured.</div>';
            return;
        }
        
        data.forEach(q => {
            const div = document.createElement('div');
            div.className = 'config-item-row animate-fade-in';
            div.innerHTML = `
                <div class="config-item-name">${escapeHtml(q.query)}</div>
                <div class="config-item-controls">
                    <label class="switch">
                        <input type="checkbox" ${q.isEnabled ? 'checked' : ''} onchange="toggleQuery('${q.id}')">
                        <span class="slider"></span>
                    </label>
                    <button class="btn btn-sm btn-danger py-1 px-2" style="font-size: 11px; padding: 2px 6px;" onclick="deleteQuery('${q.id}')">Delete</button>
                </div>
            `;
            UI.queriesList.appendChild(div);
        });
        
    } catch(err) {
        console.error('Failed to fetch queries:', err);
        UI.queriesList.innerHTML = `<div class="text-danger p-3">Error: ${err.message}</div>`;
    }
}

// Config: Add Search Query
async function addSearchQuery() {
    const val = UI.newQueryInput.value.trim();
    if (!val) return;
    
    UI.addQueryBtn.disabled = true;
    
    try {
        await apiCall('/api/Config/search-query', 'POST', { query: val });
        UI.newQueryInput.value = '';
        showNotification('Search query added.', 'success');
        fetchQueries();
    } catch(err) {
        showNotification(`Failed to add query: ${err.message}`, 'danger');
    } finally {
        UI.addQueryBtn.disabled = false;
    }
}

// Config: Toggle Search Query Status
async function toggleQuery(id) {
    try {
        const response = await apiCall(`/api/Config/search-query/${id}/toggle`, 'PATCH');
        showNotification(response.message || 'Search query toggled.', 'success');
        fetchQueries();
    } catch(err) {
        showNotification(`Failed to toggle query: ${err.message}`, 'danger');
    }
}
window.toggleQuery = toggleQuery;

// Config: Delete Search Query
async function deleteQuery(id) {
    if (!confirm('Are you sure you want to delete this search query?')) return;
    
    try {
        const response = await apiCall(`/api/Config/search-query/${id}`, 'DELETE');
        showNotification(response.message || 'Search query deleted.', 'success');
        fetchQueries();
    } catch(err) {
        showNotification(`Failed to delete query: ${err.message}`, 'danger');
    }
}
window.deleteQuery = deleteQuery;

// Tab: GitHub API Tokens config list
async function fetchGitHubTokens() {
    UI.tokensList.innerHTML = '<div class="text-muted">Loading tokens...</div>';
    
    try {
        const data = await apiCall('/api/Status/github-tokens');
        STATE.tokens = data;
        UI.tokensList.innerHTML = '';
        
        if (data.length === 0) {
            UI.tokensList.innerHTML = '<div class="text-center text-muted p-3">No search tokens registered.</div>';
            return;
        }
        
        data.forEach(t => {
            const div = document.createElement('div');
            div.className = 'config-item-row animate-fade-in';
            
            const lastUsedStr = t.lastUsedUTC 
                ? `Used: ${new Date(t.lastUsedUTC).toLocaleString()}` 
                : 'Never used';
            const providerName = t.provider || 'GitHub';
            const providerBadge = `<span class="badge" style="font-size:10px; padding:2px 6px; margin-right:6px; background:rgba(99,179,237,0.18); color:#63b3ed; border-radius:6px;">${escapeHtml(providerName)}</span>`;
                
            div.innerHTML = `
                <div>
                    <div class="config-item-name">${providerBadge}${escapeHtml(t.tokenPreview)}</div>
                    <small class="text-muted" style="font-size:11px;">${lastUsedStr}</small>
                </div>
                <div class="config-item-controls">
                    <button class="btn btn-sm btn-danger py-1 px-2" style="font-size: 11px; padding: 2px 6px;" onclick="deleteGitHubToken('${t.id}')">Delete</button>
                </div>
            `;
            UI.tokensList.appendChild(div);
        });
        
    } catch(err) {
        console.error('Failed to fetch tokens:', err);
        UI.tokensList.innerHTML = `<div class="text-danger p-3">Error: ${err.message}</div>`;
    }
}

// Config: Add search-provider Token
async function addGitHubToken() {
    const val = UI.newTokenInput.value.trim();
    if (!val) return;
    const provider = UI.newTokenProvider?.value || 'GitHub';
    
    UI.addTokenBtn.disabled = true;
    
    try {
        const response = await apiCall('/api/Config/github-token', 'POST', { token: val, provider });
        UI.newTokenInput.value = '';
        const warning = response?.warning ? ` ${response.warning}` : '';
        showNotification(response?.message || `${provider} token added.${warning}`, response?.warning ? 'warning' : 'success');
        fetchGitHubTokens();
    } catch(err) {
        showNotification(`Failed to add token: ${err.message}`, 'danger');
    } finally {
        UI.addTokenBtn.disabled = false;
    }
}

// Config: Delete GitHub Token
async function deleteGitHubToken(id) {
    if (!confirm('Are you sure you want to disable this search credential?')) return;
    
    try {
        const response = await apiCall(`/api/Config/github-token/${id}`, 'DELETE');
        showNotification(response.message || 'GitHub token deleted.', 'success');
        fetchGitHubTokens();
    } catch(err) {
        showNotification(`Failed to delete token: ${err.message}`, 'danger');
    }
}
window.deleteGitHubToken = deleteGitHubToken;

// Config: System Reset Database
async function resetDatabase() {
    const confirmText = UI.resetConfirmInput.value.trim();
    if (confirmText !== 'CONFIRM_RESET') return;
    
    if (!confirm('🚨 WARNING! This will completely format the SQLite database. Are you absolutely sure?')) return;
    
    UI.resetDbBtn.disabled = true;
    UI.resetDbBtn.innerText = 'Resetting Database...';
    
    try {
        const response = await apiCall('/api/Config/reset-database', 'POST', { confirmation: confirmText });
        showNotification(response.message || 'Database formatted successfully.', 'success');
        
        UI.resetConfirmInput.value = '';
        UI.resetDbBtn.disabled = true;
        UI.resetDbBtn.innerText = 'Reset Database';
        
        switchTab('dashboard-tab');
        validateSession();
    } catch(err) {
        showNotification(`Failed to format database: ${err.message}`, 'danger');
        UI.resetDbBtn.disabled = false;
        UI.resetDbBtn.innerText = 'Reset Database';
    }
}

// Custom Premium Toast Notifications
function showNotification(msg, type = 'info') {
    let container = document.getElementById('toast-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toast-container';
        Object.assign(container.style, {
            position: 'fixed',
            bottom: '25px',
            right: '25px',
            zIndex: '9999',
            display: 'flex',
            flexDirection: 'column',
            gap: '10px'
        });
        document.body.appendChild(container);
    }
    
    const toast = document.createElement('div');
    toast.className = 'glass animate-slide-up';
    
    Object.assign(toast.style, {
        padding: '14px 24px',
        borderRadius: '12px',
        fontSize: '14px',
        fontWeight: '500',
        color: '#fff',
        minWidth: '280px',
        maxWidth: '400px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        borderLeftWidth: '4px',
        boxShadow: '0 10px 25px rgba(0,0,0,0.3)'
    });
    
    const colors = {
        'info': 'var(--accent-cyan)',
        'success': 'var(--accent-emerald)',
        'warning': 'var(--accent-amber)',
        'danger': 'var(--accent-red)'
    };
    toast.style.borderLeftColor = colors[type] || colors['info'];
    
    toast.innerHTML = `
        <span>${msg}</span>
        <button style="background:none;border:none;color:#94a3b8;font-size:16px;cursor:pointer;margin-left:15px;" onclick="this.parentElement.remove()">&times;</button>
    `;
    
    container.appendChild(toast);
    
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(10px)';
        toast.style.transition = 'all 0.4s';
        setTimeout(() => toast.remove(), 400);
    }, 5000);
}

// Escape HTML utility to prevent XSS in query names
function escapeHtml(str) {
    return str
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}
