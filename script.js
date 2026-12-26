document.addEventListener('DOMContentLoaded', function () {

    // ==========================================
    // STATE VARIABLES (Synced with backend API)
    // ==========================================
    const people = [];
    const peopleRecords = [];
    const transactions = [];

    // Expose to window so they can be inspected in the browser console (F12)
    window.people = people;
    window.transactions = transactions;

    const API_BASE = '/api';

    // ==========================================
    // DOM ELEMENTS
    // ==========================================
    const personForm = document.getElementById('personForm');
    const personNameInput = document.getElementById('personName');
    const personSubmitBtn = personForm ? personForm.querySelector('button[type="submit"]') : null;
    const peopleList = document.getElementById('people');

    const transactionForm = document.getElementById('transactionForm');
    const transactionTypeSelect = document.getElementById('transactionType');
    const transactionSubmitBtn = transactionForm ? transactionForm.querySelector('button[type="submit"]') : null;

    const fieldsets = document.querySelectorAll('fieldset');
    const personSelects = document.querySelectorAll(
        'select:not(#transactionType)'
    );

    const transactionsBody = document.getElementById('transactions');
    const balancesBody = document.getElementById('balances');
    const settlementList = document.getElementById('settlement');

    const selectAllBtn = document.getElementById('selectAllParticipantsBtn');
    const clearAllBtn = document.getElementById('clearAllParticipantsBtn');

    const transferFromSelect = document.getElementById('transferFrom');
    const transferToSelect = document.getElementById('transferTo');
    const actualPayerSelect = document.getElementById('actualPayer');
    const debtPersonSelect = document.getElementById('debtPerson');

    const userBadge = document.getElementById('userBadge');
    const logoutBtn = document.getElementById('logoutBtn');
    const serverAlert = document.getElementById('serverAlert');


    // ==========================================
    // UI HELPERS (USER & ALERTS)
    // ==========================================
    function setCurrentUser(user) {
        if (user && userBadge) {
            userBadge.textContent = user.name + ' (' + user.email + ')';
            userBadge.classList.remove('d-none');
        }
        if (user && logoutBtn) {
            logoutBtn.classList.remove('d-none');
        }
    }

    if (logoutBtn) {
        logoutBtn.addEventListener('click', async function () {
            try {
                await fetch(API_BASE + '/auth/logout', { method: 'POST' });
            } finally {
                window.location.href = '/login';
            }
        });
    }

    let alertTimer = null;
    function showAlert(message, type) {
        if (!serverAlert) {
            return;
        }
        if (alertTimer) {
            clearTimeout(alertTimer);
            alertTimer = null;
        }
        serverAlert.className = 'alert alert-' + (type || 'danger') + ' alert-dismissible fade show';
        serverAlert.textContent = message;

        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'btn-close';
        closeBtn.setAttribute('aria-label', 'Close');
        closeBtn.addEventListener('click', hideAlert);
        serverAlert.appendChild(closeBtn);

        if (type === 'success') {
            alertTimer = setTimeout(hideAlert, 3000);
        }
    }

    function hideAlert() {
        if (!serverAlert) {
            return;
        }
        serverAlert.className = 'alert d-none';
        serverAlert.textContent = '';
    }

    const noticeModalEl = document.getElementById('noticeModal');
    const noticeModalMessage = document.getElementById('noticeModalMessage');
    const noticeModalTitle = document.getElementById('noticeModalTitle');
    let noticeModalInstance = null;

    function showNotice(message, title, onCloseFocusEl) {
        if (!noticeModalEl || typeof bootstrap === 'undefined' || !bootstrap.Modal) {
            showAlert(message, 'warning');
            if (onCloseFocusEl) {
                onCloseFocusEl.focus();
            }
            return;
        }
        if (noticeModalTitle) {
            noticeModalTitle.textContent = title || 'Notice';
        }
        if (noticeModalMessage) {
            noticeModalMessage.textContent = message;
        }
        if (!noticeModalInstance) {
            noticeModalInstance = new bootstrap.Modal(noticeModalEl);
        }
        if (onCloseFocusEl) {
            noticeModalEl.addEventListener('hidden.bs.modal', function () {
                onCloseFocusEl.focus();
            }, { once: true });
        }
        noticeModalInstance.show();
    }

    async function apiRequest(endpoint, options) {
        const response = await fetch(API_BASE + endpoint, {
            headers: {
                'Content-Type': 'application/json'
            },
            ...options
        });

        let data = null;
        try {
            data = await response.json();
        } catch {
            data = null;
        }

        if (response.status === 401) {
            window.location.href = '/login';
            throw new Error('Please sign in to continue.');
        }

        if (!response.ok) {
            const message = (data && data.error)
                ? data.error
                : 'Request failed (' + response.status + ').';
            throw new Error(message);
        }

        return data;
    }

    function syncPeopleState(records) {
        peopleRecords.length = 0;
        people.length = 0;
        for (let i = 0; i < records.length; i++) {
            peopleRecords.push(records[i]);
            people.push(records[i].name);
        }
    }

    function syncTransactionsState(records) {
        transactions.length = 0;
        for (let i = 0; i < records.length; i++) {
            transactions.push(records[i]);
        }
    }

    function renderAll() {
        renderPeople();
        updateDropdowns();
        renderTransactions();
        calculateBalances();
    }

    async function loadInitialState() {
        if (window.location.protocol === 'file:') {
            showAlert(
                'App is not connected. Please open http://127.0.0.1:3000 in your browser.',
                'warning'
            );
            return;
        }

        try {
            const state = await apiRequest('/state', { method: 'GET' });
            setCurrentUser(state.user);
            syncPeopleState(state.people || []);
            syncTransactionsState(state.transactions || []);
            renderAll();
            hideAlert();
        } catch (err) {
            showAlert(
                'Unable to connect to the server: ' + err.message,
                'danger'
            );
        }
    }


    // ==========================================
    // HIDE FIELDSETS ON PAGE LOAD
    // ==========================================
    for (let i = 0; i < fieldsets.length; i++) {
        fieldsets[i].style.display = 'none';
    }


    // ==========================================
    // TRANSACTION TYPE CHANGE
    // ==========================================
    if (transactionTypeSelect) {
        transactionTypeSelect.addEventListener('change', function () {
            const selectedType = this.value;

            for (let i = 0; i < fieldsets.length; i++) {
                fieldsets[i].style.display = 'none';
            }

            if (selectedType === 'expense' && fieldsets[0]) {
                fieldsets[0].style.display = 'block';
            } else if (selectedType === 'transfer' && fieldsets[1]) {
                fieldsets[1].style.display = 'block';
            } else if (selectedType === 'behalf' && fieldsets[2]) {
                fieldsets[2].style.display = 'block';
            }
        });
    }


    // ==========================================
    // SELECT ALL / CLEAR ALL PARTICIPANTS
    // ==========================================
    if (selectAllBtn) {
        selectAllBtn.addEventListener('click', function () {
            const boxes = document.querySelectorAll('input[name="participants"]');
            for (let i = 0; i < boxes.length; i++) {
                boxes[i].checked = true;
            }
        });
    }

    if (clearAllBtn) {
        clearAllBtn.addEventListener('click', function () {
            const boxes = document.querySelectorAll('input[name="participants"]');
            for (let i = 0; i < boxes.length; i++) {
                boxes[i].checked = false;
            }
        });
    }


    // ==========================================
    // ADD PERSON
    // ==========================================
    if (personForm && personNameInput) {
        personForm.addEventListener('submit', async function (event) {
            event.preventDefault();
            event.stopPropagation();

            const name = personNameInput.value.trim();

            if (name.length === 0) {
                showNotice('Please enter a name.', 'Missing Name', personNameInput);
                return;
            }

            let alreadyExists = false;
            for (let i = 0; i < people.length; i++) {
                if (people[i].toLowerCase() === name.toLowerCase()) {
                    alreadyExists = true;
                    break;
                }
            }

            if (alreadyExists) {
                showNotice('Person already added!', 'Duplicate Person', personNameInput);
                return;
            }

            if (personSubmitBtn) {
                personSubmitBtn.disabled = true;
            }

            try {
                const created = await apiRequest('/people', {
                    method: 'POST',
                    body: JSON.stringify({ name: name })
                });

                peopleRecords.push(created);
                people.push(created.name);
                personNameInput.value = '';

                renderPeople();
                updateDropdowns();
                calculateBalances();
                hideAlert();
                personNameInput.focus();
            } catch (err) {
                showAlert(err.message, 'danger');
                personNameInput.focus();
            } finally {
                if (personSubmitBtn) {
                    personSubmitBtn.disabled = false;
                }
            }
        });
    }


    // ==========================================
    // DELETE PERSON
    // ==========================================
    async function handleDeletePerson(personRecord) {
        try {
            await apiRequest('/people/' + personRecord.id, {
                method: 'DELETE'
            });

            const index = peopleRecords.findIndex(function (p) {
                return p.id === personRecord.id;
            });
            if (index !== -1) {
                peopleRecords.splice(index, 1);
                people.splice(index, 1);
            }

            renderPeople();
            updateDropdowns();
            calculateBalances();
            hideAlert();
        } catch (err) {
            showAlert(err.message, 'warning');
        }
    }


    // ==========================================
    // RENDER PEOPLE
    // ==========================================
    function renderPeople() {
        if (!peopleList) {
            return;
        }

        peopleList.innerHTML = '';

        for (let i = 0; i < peopleRecords.length; i++) {
            const personRecord = peopleRecords[i];

            const li = document.createElement('li');
            li.className = 'list-group-item d-flex justify-content-between align-items-center';

            const nameSpan = document.createElement('span');
            nameSpan.textContent = personRecord.name;

            const removeBtn = document.createElement('button');
            removeBtn.type = 'button';
            removeBtn.className = 'btn btn-sm btn-outline-danger py-0 px-2';
            removeBtn.title = 'Remove ' + personRecord.name;
            removeBtn.innerHTML = '<i class="bi bi-x-lg"></i>';
            removeBtn.addEventListener('click', function () {
                handleDeletePerson(personRecord);
            });

            li.appendChild(nameSpan);
            li.appendChild(removeBtn);
            peopleList.appendChild(li);
        }

        // Render participant checkboxes inside Fieldset 0 (Expense)
        const participantsContainer = document.getElementById('participantsContainer');
        if (participantsContainer) {
            if (people.length === 0) {
                participantsContainer.innerHTML = '<p class="text-muted small mb-0">Add people first to select participants.</p>';
            } else {
                participantsContainer.innerHTML = '';
                for (let i = 0; i < people.length; i++) {
                    const div = document.createElement('div');
                    div.className = 'form-check';

                    const checkbox = document.createElement('input');
                    checkbox.className = 'form-check-input';
                    checkbox.type = 'checkbox';
                    checkbox.name = 'participants';
                    checkbox.value = people[i];
                    checkbox.id = 'participant_' + i;
                    checkbox.checked = true;

                    const label = document.createElement('label');
                    label.className = 'form-check-label';
                    label.htmlFor = 'participant_' + i;
                    label.textContent = people[i];

                    div.appendChild(checkbox);
                    div.appendChild(label);
                    participantsContainer.appendChild(div);
                }
            }
        }
    }


    // ==========================================
    // DYNAMIC OPTION FILTERING (EXCLUDE DUPLICATES)
    // ==========================================
    function updateTransferToOptions() {
        if (!transferToSelect) {
            return;
        }

        const selectedFrom = transferFromSelect ? transferFromSelect.value : '';
        const currentTo = transferToSelect.value;

        transferToSelect.innerHTML = '<option value="">Select person</option>';

        for (let j = 0; j < people.length; j++) {
            if (selectedFrom && people[j] === selectedFrom) {
                continue;
            }

            const option = document.createElement('option');
            option.value = people[j];
            option.textContent = people[j];
            transferToSelect.appendChild(option);
        }

        if (currentTo && currentTo !== selectedFrom && people.includes(currentTo)) {
            transferToSelect.value = currentTo;
        } else {
            transferToSelect.value = '';
        }
    }

    function updateBehalfDebtOptions() {
        if (!debtPersonSelect) {
            return;
        }

        const selectedPayer = actualPayerSelect ? actualPayerSelect.value : '';
        const currentDebtPerson = debtPersonSelect.value;

        debtPersonSelect.innerHTML = '<option value="">Select person</option>';

        for (let j = 0; j < people.length; j++) {
            if (selectedPayer && people[j] === selectedPayer) {
                continue;
            }

            const option = document.createElement('option');
            option.value = people[j];
            option.textContent = people[j];
            debtPersonSelect.appendChild(option);
        }

        if (currentDebtPerson && currentDebtPerson !== selectedPayer && people.includes(currentDebtPerson)) {
            debtPersonSelect.value = currentDebtPerson;
        } else {
            debtPersonSelect.value = '';
        }
    }

    if (transferFromSelect) {
        transferFromSelect.addEventListener('change', updateTransferToOptions);
    }

    if (actualPayerSelect) {
        actualPayerSelect.addEventListener('change', updateBehalfDebtOptions);
    }


    // ==========================================
    // UPDATE PERSON DROPDOWNS
    // ==========================================
    function updateDropdowns() {
        for (let i = 0; i < personSelects.length; i++) {
            const select = personSelects[i];
            const currentValue = select.value;

            select.innerHTML = '<option value="">Select person</option>';

            for (let j = 0; j < people.length; j++) {
                const option = document.createElement('option');
                option.value = people[j];
                option.textContent = people[j];
                select.appendChild(option);
            }

            if (people.includes(currentValue)) {
                select.value = currentValue;
            } else {
                select.value = '';
            }
        }

        updateTransferToOptions();
        updateBehalfDebtOptions();
    }


    // ==========================================
    // ADD TRANSACTION
    // ==========================================
    if (transactionForm) {
        transactionForm.addEventListener('submit', async function (event) {
            event.preventDefault();
            event.stopPropagation();

            if (!transactionTypeSelect) {
                return;
            }

            const type = transactionTypeSelect.value;

            if (!type) {
                showNotice('Select a transaction type.', 'Missing Selection');
                return;
            }

            let payload = null;

            // --------------------------------------
            // EXPENSE
            // --------------------------------------
            if (type === 'expense') {
                const descriptionElement = document.getElementById('expenseDescription');
                const payerElement = document.getElementById('expensePayer');
                const amountElement = document.getElementById('expenseAmount');

                if (!payerElement || !amountElement) {
                    return;
                }

                const description = descriptionElement ? descriptionElement.value.trim() : '';
                const payer = payerElement.value;
                const amount = parseFloat(amountElement.value);
                const participants = [];

                if (fieldsets[0]) {
                    const checkedBoxes = fieldsets[0].querySelectorAll('input[name="participants"]:checked');
                    for (let i = 0; i < checkedBoxes.length; i++) {
                        participants.push(checkedBoxes[i].value);
                    }
                }

                if (!description) {
                    showNotice(
                        'Please enter an expense description (e.g. Hotel, Food, Petrol).',
                        'Missing Description',
                        descriptionElement
                    );
                    return;
                }

                if (!payer || isNaN(amount) || amount <= 0 || participants.length === 0) {
                    showNotice('Please fill out all expense fields and select at least one participant.', 'Incomplete Form');
                    return;
                }

                payload = {
                    type: 'Expense',
                    description: description,
                    payer: payer,
                    amount: amount,
                    participants: participants
                };
            }

            // --------------------------------------
            // TRANSFER
            // --------------------------------------
            else if (type === 'transfer') {
                const fromElement = document.getElementById('transferFrom');
                const toElement = document.getElementById('transferTo');
                const amountElement = document.getElementById('transferAmount');

                if (!fromElement || !toElement || !amountElement) {
                    return;
                }

                const from = fromElement.value;
                const to = toElement.value;
                const amount = parseFloat(amountElement.value);

                if (!from || !to || from === to || isNaN(amount) || amount <= 0) {
                    showNotice('Please select two different people and enter a valid amount.', 'Invalid Transfer');
                    return;
                }

                payload = {
                    type: 'Advance / Transfer',
                    from: from,
                    to: to,
                    amount: amount
                };
            }

            // --------------------------------------
            // PAID ON BEHALF
            // --------------------------------------
            else if (type === 'behalf') {
                const actualPayerElement = document.getElementById('actualPayer');
                const debtPersonElement = document.getElementById('debtPerson');
                const moneyReceiverElement = document.getElementById('moneyReceiver');
                const amountElement = document.getElementById('behalfAmount');

                if (!actualPayerElement || !debtPersonElement || !moneyReceiverElement || !amountElement) {
                    return;
                }

                const actualPayer = actualPayerElement.value;
                const debtPerson = debtPersonElement.value;
                const moneyReceiver = moneyReceiverElement.value;
                const amount = parseFloat(amountElement.value);

                if (!actualPayer || !debtPerson || !moneyReceiver || isNaN(amount) || amount <= 0) {
                    showNotice('Please fill out all fields with a valid amount.', 'Incomplete Form');
                    return;
                }

                payload = {
                    type: 'Paid on Behalf',
                    actualPayer: actualPayer,
                    debtPerson: debtPerson,
                    moneyReceiver: moneyReceiver,
                    amount: amount
                };
            }

            // --------------------------------------
            // SAVE TRANSACTION TO BACKEND
            // --------------------------------------
            if (payload) {
                if (transactionSubmitBtn) {
                    transactionSubmitBtn.disabled = true;
                }

                try {
                    const savedTx = await apiRequest('/transactions', {
                        method: 'POST',
                        body: JSON.stringify(payload)
                    });

                    transactions.push(savedTx);

                    transactionForm.reset();
                    updateTransferToOptions();
                    updateBehalfDebtOptions();

                    for (let i = 0; i < fieldsets.length; i++) {
                        fieldsets[i].style.display = 'none';
                    }

                    renderTransactions();
                    calculateBalances();
                    hideAlert();
                } catch (err) {
                    showAlert(err.message, 'danger');
                } finally {
                    if (transactionSubmitBtn) {
                        transactionSubmitBtn.disabled = false;
                    }
                }
            }
        });
    }


    // ==========================================
    // DELETE TRANSACTION
    // ==========================================
    async function handleDeleteTransaction(txId) {
        try {
            await apiRequest('/transactions/' + txId, {
                method: 'DELETE'
            });

            const index = transactions.findIndex(function (tx) {
                return tx.id === txId;
            });
            if (index !== -1) {
                transactions.splice(index, 1);
            }

            renderTransactions();
            calculateBalances();
            hideAlert();
        } catch (err) {
            showAlert(err.message, 'danger');
        }
    }


    // ==========================================
    // RENDER TRANSACTIONS
    // ==========================================
    function renderTransactions() {
        if (!transactionsBody) {
            return;
        }

        transactionsBody.innerHTML = '';

        if (transactions.length === 0) {
            const emptyRow = document.createElement('tr');
            const emptyCell = document.createElement('td');
            emptyCell.colSpan = 5;
            emptyCell.className = 'text-center text-muted py-4';
            emptyCell.textContent = 'No transactions recorded yet.';
            emptyRow.appendChild(emptyCell);
            transactionsBody.appendChild(emptyRow);
            return;
        }

        for (let i = 0; i < transactions.length; i++) {
            const tx = transactions[i];
            const tr = document.createElement('tr');

            const idTd = document.createElement('td');
            idTd.textContent = String(i + 1);

            const typeTd = document.createElement('td');
            typeTd.textContent = tx.type;

            const detailsTd = document.createElement('td');
            detailsTd.textContent = tx.details;

            const amountTd = document.createElement('td');
            amountTd.className = 'text-end fw-semibold';
            amountTd.textContent = '₹' + tx.amount.toFixed(2);

            const actionTd = document.createElement('td');
            actionTd.className = 'text-center';
            const delBtn = document.createElement('button');
            delBtn.type = 'button';
            delBtn.className = 'btn btn-sm btn-outline-danger py-0 px-2';
            delBtn.title = 'Delete transaction';
            delBtn.innerHTML = '<i class="bi bi-trash"></i>';
            delBtn.addEventListener('click', function () {
                handleDeleteTransaction(tx.id);
            });
            actionTd.appendChild(delBtn);

            tr.appendChild(idTd);
            tr.appendChild(typeTd);
            tr.appendChild(detailsTd);
            tr.appendChild(amountTd);
            tr.appendChild(actionTd);

            transactionsBody.appendChild(tr);
        }
    }


    // ==========================================
    // CALCULATE BALANCES
    // ==========================================
    function calculateBalances() {
        const balances = {};

        for (let i = 0; i < people.length; i++) {
            balances[people[i]] = 0;
        }

        for (let i = 0; i < transactions.length; i++) {
            const tx = transactions[i];

            if (tx.type === 'Expense') {
                balances[tx.payer] += tx.amount;

                const split = tx.amount / tx.participants.length;
                for (let j = 0; j < tx.participants.length; j++) {
                    balances[tx.participants[j]] -= split;
                }
            } else if (tx.type === 'Advance / Transfer') {
                balances[tx.from] += tx.amount;
                balances[tx.to] -= tx.amount;
            } else if (tx.type === 'Paid on Behalf') {
                balances[tx.actualPayer] += tx.amount;
                balances[tx.debtPerson] -= tx.amount;
            }
        }

        // DISPLAY BALANCES
        if (balancesBody) {
            balancesBody.innerHTML = '';

            if (people.length === 0) {
                const emptyRow = document.createElement('tr');
                const emptyCell = document.createElement('td');
                emptyCell.colSpan = 3;
                emptyCell.className = 'text-center text-muted py-4';
                emptyCell.textContent = 'Add people to calculate balances.';
                emptyRow.appendChild(emptyCell);
                balancesBody.appendChild(emptyRow);
            } else {
                for (let i = 0; i < people.length; i++) {
                    const person = people[i];
                    const balance = balances[person] || 0;

                    let statusText = 'Settled';
                    let badgeClass = 'bg-secondary';
                    let balanceColorClass = 'text-muted';

                    if (balance > 0.001) {
                        statusText = 'Gets Back';
                        badgeClass = 'bg-success';
                        balanceColorClass = 'text-success fw-bold';
                    } else if (balance < -0.001) {
                        statusText = 'Owes';
                        badgeClass = 'bg-danger';
                        balanceColorClass = 'text-danger fw-bold';
                    }

                    const tr = document.createElement('tr');

                    const personTd = document.createElement('td');
                    const strong = document.createElement('strong');
                    strong.textContent = person;
                    personTd.appendChild(strong);

                    const statusTd = document.createElement('td');
                    const badge = document.createElement('span');
                    badge.className = 'badge ' + badgeClass;
                    badge.textContent = statusText;
                    statusTd.appendChild(badge);

                    const amountTd = document.createElement('td');
                    amountTd.className = 'text-end ' + balanceColorClass;
                    amountTd.textContent = '₹' + Math.abs(balance).toFixed(2);

                    tr.appendChild(personTd);
                    tr.appendChild(statusTd);
                    tr.appendChild(amountTd);

                    balancesBody.appendChild(tr);
                }
            }
        }

        // CREATE DEBTORS AND CREDITORS
        const debtors = [];
        const creditors = [];

        for (const person in balances) {
            if (balances[person] < -0.01) {
                debtors.push({
                    name: person,
                    amount: -balances[person]
                });
            } else if (balances[person] > 0.01) {
                creditors.push({
                    name: person,
                    amount: balances[person]
                });
            }
        }

        // SETTLEMENT
        if (!settlementList) {
            return;
        }

        settlementList.innerHTML = '';

        let d = 0;
        let c = 0;

        while (d < debtors.length && c < creditors.length) {
            const payment = Math.min(debtors[d].amount, creditors[c].amount);

            const li = document.createElement('li');
            li.className = 'list-group-item d-flex justify-content-between align-items-center py-2';

            const labelSpan = document.createElement('span');
            const debtorStrong = document.createElement('strong');
            debtorStrong.textContent = debtors[d].name;
            const creditorStrong = document.createElement('strong');
            creditorStrong.textContent = creditors[c].name;

            labelSpan.appendChild(debtorStrong);
            labelSpan.appendChild(document.createTextNode(' pays '));
            labelSpan.appendChild(creditorStrong);

            const amountBadge = document.createElement('span');
            amountBadge.className = 'badge bg-warning text-dark fs-6 px-3 py-1 rounded-pill';
            amountBadge.textContent = '₹' + payment.toFixed(2);

            li.appendChild(labelSpan);
            li.appendChild(amountBadge);
            settlementList.appendChild(li);

            debtors[d].amount -= payment;
            creditors[c].amount -= payment;

            if (debtors[d].amount < 0.01) {
                d++;
            }

            if (creditors[c].amount < 0.01) {
                c++;
            }
        }

        // NO DEBTS
        if (settlementList.children.length === 0) {
            const li = document.createElement('li');
            if (people.length > 0) {
                li.className = 'list-group-item text-success bg-success-subtle border-success';
                li.textContent = 'All debts are settled!';
            } else {
                li.className = 'list-group-item text-muted';
                li.textContent = 'No debts to settle.';
            }
            settlementList.appendChild(li);
        }
    }

    // Load persisted data from server on startup
    loadInitialState();
});
