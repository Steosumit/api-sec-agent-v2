(() => {
    const $ = (sel) => document.querySelector(sel);
    const $$ = (sel) => document.querySelectorAll(sel);

    const statusDot = $('#statusDot');
    const statusText = $('#statusText');
    const startBtn = $('#startBtn');
    const logStream = $('#logStream');
    const endpointBody = $('#endpointBody');
    const endpointCount = $('#endpointCount');
    const workflowSteps = $('#workflowSteps');
    const findingsList = $('#findingsList');
    const findingCount = $('#findingCount');
    const promptCard = $('#promptCard');
    const promptText = $('#promptText');
    const promptInputArea = $('#promptInputArea');

    let ws = null;
    let endpoints = [];
    let findings = [];

    // ─── WebSocket ───

    function connect() {
        const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
        ws = new WebSocket(`${proto}//${location.host}/ws/pipeline`);

        ws.onopen = () => {
            setStatus('connected', 'Connected');
            addLog('Connected to server', 'success');
        };

        ws.onmessage = (e) => {
            const msg = JSON.parse(e.data);
            handleEvent(msg);
        };

        ws.onclose = () => {
            setStatus('error', 'Disconnected');
            addLog('Connection lost — retrying in 3s', 'warning');
            setTimeout(connect, 3000);
        };

        ws.onerror = () => {
            setStatus('error', 'Connection error');
        };
    }

    function send(data) {
        if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify(data));
        }
    }

    // ─── Event handler ───

    function handleEvent(msg) {
        const { type, data, timestamp } = msg;

        switch (type) {
            case 'pipeline_started':
                setStatus('running', 'Running');
                startBtn.disabled = true;
                addLog(`Pipeline started — ${data.target_url}`, 'event');
                break;

            case 'pipeline_complete':
                setStatus('done', data.error ? `Error: ${data.error}` : 'Complete');
                startBtn.disabled = false;
                addLog(`Pipeline complete — ${data.endpoints || 0} endpoints, ${data.findings || 0} findings, ${data.verified || 0} verified (${data.duration || '?'})`, 'success');
                break;

            case 'node_started':
                addLog(`Starting: ${data.node}`, 'event');
                break;

            case 'node_complete':
                addLog(`Completed: ${data.node} → ${data.status}`, 'success');
                break;

            case 'ffuf_started':
                addLog(`Running ffuf with ${data.wordlist}`, 'info');
                break;

            case 'ffuf_result':
                addLog(`ffuf discovered ${data.count} endpoint(s)`, 'success');
                data.endpoints?.forEach(ep => addEndpoint(ep));
                break;

            case 'nuclei_started':
                addLog(`Running nuclei with ${data.templates || 'default'} templates`, 'info');
                break;

            case 'nuclei_result':
                addLog(`nuclei discovered ${data.count} endpoint(s)`, 'success');
                data.endpoints?.forEach(ep => addEndpoint(ep));
                break;

            case 'browser_exploring':
                addLog(`Browser exploring: ${data.url}`, 'info');
                break;

            case 'browser_result':
                addLog(`Browser discovered ${data.count} endpoint(s)`, 'success');
                data.endpoints?.forEach(ep => addEndpoint(ep));
                break;

            case 'endpoints_discovered':
                addLog(`Total: ${data.total} (${data.ffuf} ffuf + ${data.nuclei || 0} nuclei + ${data.browser} browser)`, 'event');
                break;

            case 'sequences_deduced':
                addLog(`Deduced ${data.count} workflow sequence(s)`, 'info');
                break;

            case 'sequence_selected':
                workflowSteps.innerHTML = '';
                data.steps?.forEach((step, i) => {
                    workflowSteps.innerHTML += `
                        <div class="workflow-step">
                            <span class="step-num">${i + 1}</span>
                            <span class="method-badge method-${step.method}">${step.method}</span>
                            <span class="step-url">${step.url}</span>
                            <span class="step-status status-pending">—</span>
                        </div>`;
                });
                break;

            case 'step_executing':
                addLog(`Step ${data.index + 1}: ${data.method} ${data.url}`, 'info');
                updateWorkflowStep(data.index, 'pending', `→ ${data.method}`);
                break;

            case 'step_complete':
                const cls = data.status_code >= 200 && data.status_code < 400 ? 'ok' : 'err';
                updateWorkflowStep(data.index, cls, `→ ${data.status_code}`);
                addLog(`Step ${data.index + 1}: ${data.method} ${data.url} → ${data.status_code}`, cls === 'ok' ? 'success' : 'warning');
                break;

            case 'finding':
                addFinding(data);
                break;

            case 'verification_started':
                addLog(`Verifying: ${data.type} @ ${data.url}`, 'info');
                break;

            case 'finding_verified':
                addLog(`✓ VERIFIED: ${data.type} @ ${data.url} (conf ${data.confidence})`, 'success');
                markFinding(data.id, 'verified');
                break;

            case 'finding_refuted':
                addLog(`✗ Refuted: ${data.type} @ ${data.url}`, 'warning');
                markFinding(data.id, 'refuted');
                break;

            case 'report_ready':
                renderReport(data);
                addLog(`Report ready — ${data.confirmed} confirmed vulnerability(ies)`, 'success');
                break;

            case 'auth_attempt':
                addLog(`Auth attempt: ${data.endpoint || data.step} → ${data.status_code || '…'}`, 'info');
                break;

            case 'prompt_request':
                showPrompt(data.id, data.text, data.kind, data.options);
                break;

            case 'log':
                addLog(data.message, 'info');
                break;

            case 'error':
                addLog(`Error: ${data.message}`, 'error');
                break;
        }
    }

    // ─── UI helpers ───

    function setStatus(cls, text) {
        statusDot.className = 'status-dot ' + cls;
        statusText.textContent = text;
    }

    function addLog(message, cls = 'info') {
        const entry = document.createElement('div');
        entry.className = `log-entry ${cls}`;
        const time = new Date().toLocaleTimeString('en-US', { hour12: false });
        entry.innerHTML = `<span class="timestamp">${time}</span>${escapeHtml(message)}`;
        logStream.appendChild(entry);
        logStream.scrollTop = logStream.scrollHeight;
    }

    function addEndpoint(ep) {
        endpoints.push(ep);
        endpointCount.textContent = endpoints.length;
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td><span class="method-badge method-${ep.method}">${ep.method}</span></td>
            <td style="font-family:monospace;font-size:12px">${escapeHtml(ep.url)}</td>
            <td style="color:var(--text-dim);font-size:12px">${escapeHtml(ep.purpose || '')}</td>`;
        endpointBody.appendChild(tr);
    }

    function updateWorkflowStep(idx, status, label) {
        const steps = workflowSteps.querySelectorAll('.workflow-step');
        if (steps[idx]) {
            const badge = steps[idx].querySelector('.step-status');
            badge.className = `step-status status-${status}`;
            badge.textContent = label;
        }
    }

    function addFinding(f) {
        findings.push(f);
        findingCount.textContent = findings.length;
        const sev = (f.severity || 'info').toLowerCase();
        findingsList.innerHTML = `
            <div class="finding-item ${sev}" id="finding-${f.id || ''}">
                <div class="finding-header">
                    <span class="finding-severity severity-${sev}">${sev}</span>
                    <span class="finding-type">${escapeHtml(f.type || '')}</span>
                    ${f.status ? `<span class="finding-status">${escapeHtml(f.status)}</span>` : ''}
                </div>
                <div class="finding-desc">${escapeHtml(f.description || '')}</div>
                ${f.owasp_category ? `<div class="finding-owasp">${escapeHtml(f.owasp_category)}</div>` : ''}
            </div>` + findingsList.innerHTML;
    }

    function markFinding(id, status) {
        if (!id) return;
        const el = document.getElementById(`finding-${id}`);
        if (el) {
            el.classList.add(status);
            const badge = el.querySelector('.finding-status');
            if (badge) badge.textContent = status;
        }
    }

    function renderReport(data) {
        if (!data.html) return;
        const container = $('#reportPanel');
        if (!container) return;
        container.innerHTML = data.html;
        container.style.display = 'block';
    }

    // ─── Prompt handling ───

    function showPrompt(id, text, kind, options) {
        promptCard.style.display = 'block';
        promptText.textContent = text;
        promptInputArea.innerHTML = '';

        if (kind === 'choice' && options.length > 0) {
            const wrap = document.createElement('div');
            wrap.className = 'prompt-options';
            options.forEach(opt => {
                const btn = document.createElement('button');
                btn.className = 'prompt-option';
                btn.textContent = opt;
                btn.onclick = () => {
                    send({ action: 'prompt_response', id, answer: opt });
                    promptCard.style.display = 'none';
                    addLog(`Answer: ${opt}`, 'event');
                };
                wrap.appendChild(btn);
            });
            promptInputArea.appendChild(wrap);
        } else {
            const wrap = document.createElement('div');
            wrap.className = 'prompt-input';
            const input = document.createElement('input');
            input.type = 'text';
            input.placeholder = 'Type your answer...';
            input.id = 'promptAnswer';
            const btn = document.createElement('button');
            btn.className = 'btn btn-primary';
            btn.textContent = 'Submit';
            btn.style.width = 'auto';
            btn.style.padding = '10px 20px';
            btn.onclick = () => submitPrompt(id);
            input.onkeydown = (e) => { if (e.key === 'Enter') submitPrompt(id); };
            wrap.appendChild(input);
            wrap.appendChild(btn);
            promptInputArea.appendChild(wrap);
            input.focus();
        }
    }

    function submitPrompt(id) {
        const input = $('#promptAnswer');
        if (input) {
            const answer = input.value.trim();
            send({ action: 'prompt_response', id, answer });
            promptCard.style.display = 'none';
            addLog(`Answer: ${answer}`, 'event');
        }
    }

    // ─── Start button ───

    startBtn.addEventListener('click', () => {
        const targetUrl = $('#targetUrl').value.trim();
        const email = $('#email').value.trim();
        const password = $('#password').value.trim();

        endpoints = [];
        findings = [];
        endpointBody.innerHTML = '';
        workflowSteps.innerHTML = '';
        findingsList.innerHTML = '';
        endpointCount.textContent = '0';
        findingCount.textContent = '0';
        logStream.innerHTML = '';
        const reportPanel = $('#reportPanel');
        if (reportPanel) { reportPanel.innerHTML = ''; reportPanel.style.display = 'none'; }

        const credentials = {};
        if (email) credentials.email = email;
        if (password) credentials.password = password;

        send({ action: 'start', target_url: targetUrl, credentials });
    });

    // ─── Util ───

    function escapeHtml(str) {
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    }

    connect();
})();
