// SecureVault - Password Manager Application
class SecureVault {
    constructor() {
        this.isUnlocked = false;
        this.masterKey = null;
        this.vaultData = [];
        this.settings = {
            passwordLength: 16,
            includeUppercase: true,
            includeLowercase: true,
            includeNumbers: true,
            includeSymbols: true,
            excludeLookalikes: false
        };
        this.clipboardTimer = null;
        this.currentEditingId = null;
        
        // Wait for DOM to be ready
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', () => this.init());
        } else {
            this.init();
        }
    }

    async init() {
        this.initTheme();
        this.bindEvents();
        this.loadSettings();
        this.checkExistingVault();
        this.generateInitialPassword();
    }

    // Authentication & Encryption
    async deriveKey(password, salt) {
        const encoder = new TextEncoder();
        const keyMaterial = await crypto.subtle.importKey(
            'raw',
            encoder.encode(password),
            { name: 'PBKDF2' },
            false,
            ['deriveBits', 'deriveKey']
        );

        return crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt: salt,
                iterations: 100000,
                hash: 'SHA-256'
            },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            true,
            ['encrypt', 'decrypt']
        );
    }

    async encryptData(data, key) {
        const encoder = new TextEncoder();
        const iv = crypto.getRandomValues(new Uint8Array(12));
        
        const encrypted = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv: iv },
            key,
            encoder.encode(JSON.stringify(data))
        );

        return {
            iv: Array.from(iv),
            data: Array.from(new Uint8Array(encrypted))
        };
    }

    async decryptData(encryptedData, key) {
        const decoder = new TextDecoder();
        const iv = new Uint8Array(encryptedData.iv);
        const data = new Uint8Array(encryptedData.data);

        try {
            const decrypted = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: iv },
                key,
                data
            );
            return JSON.parse(decoder.decode(decrypted));
        } catch (error) {
            throw new Error('Failed to decrypt data - invalid master password');
        }
    }

    // Vault Management
    async unlockVault(masterPassword) {
        try {
            const salt = this.getSalt();
            this.masterKey = await this.deriveKey(masterPassword, salt);
            
            const encryptedVault = localStorage.getItem('secureVault');
            if (encryptedVault) {
                const parsedVault = JSON.parse(encryptedVault);
                this.vaultData = await this.decryptData(parsedVault, this.masterKey);
            } else {
                this.vaultData = this.getDefaultVaultEntries();
            }

            this.isUnlocked = true;
            this.showMainApp();
            this.updateVaultDisplay();
            this.showToast('Vault unlocked successfully', 'success');
            this.updateEncryptionStatus();
        } catch (error) {
            this.showToast('Invalid master password', 'error');
            throw error;
        }
    }

    async createVault(masterPassword) {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        localStorage.setItem('vaultSalt', JSON.stringify(Array.from(salt)));
        
        this.masterKey = await this.deriveKey(masterPassword, salt);
        this.vaultData = this.getDefaultVaultEntries();
        
        await this.saveVault();
        this.isUnlocked = true;
        this.showMainApp();
        this.updateVaultDisplay();
        this.showToast('New vault created successfully', 'success');
        this.updateEncryptionStatus();
    }

    async saveVault() {
        if (!this.masterKey) return;
        
        const encrypted = await this.encryptData(this.vaultData, this.masterKey);
        localStorage.setItem('secureVault', JSON.stringify(encrypted));
        this.updateEncryptionStatus();
    }

    getSalt() {
        const saltData = localStorage.getItem('vaultSalt');
        if (saltData) {
            return new Uint8Array(JSON.parse(saltData));
        }
        // Generate new salt if none exists
        const salt = crypto.getRandomValues(new Uint8Array(16));
        localStorage.setItem('vaultSalt', JSON.stringify(Array.from(salt)));
        return salt;
    }

    getDefaultVaultEntries() {
        return [
            {
                id: this.generateId(),
                title: "Gmail Account",
                username: "user@gmail.com",
                password: "SecurePass123!",
                url: "https://gmail.com",
                notes: "Primary email account",
                created: new Date().toISOString(),
                modified: new Date().toISOString()
            },
            {
                id: this.generateId(),
                title: "Banking App",
                username: "johnsmith",
                password: "MyBank$ecure456",
                url: "https://mybank.com",
                notes: "Main checking account login",
                created: new Date().toISOString(),
                modified: new Date().toISOString()
            }
        ];
    }

    checkExistingVault() {
        const hasVault = localStorage.getItem('secureVault');
        const createButton = document.getElementById('create-vault');
        const unlockButton = document.getElementById('unlock-vault');
        
        if (hasVault) {
            if (createButton) createButton.style.display = 'none';
            if (unlockButton) unlockButton.textContent = 'Unlock Vault';
        } else {
            if (unlockButton) unlockButton.style.display = 'none';
            if (createButton) createButton.textContent = 'Create New Vault';
        }
    }

    lockVault() {
        this.isUnlocked = false;
        this.masterKey = null;
        this.vaultData = [];
        this.showWelcomeScreen();
        this.clearClipboard();
        this.showToast('Vault locked successfully', 'success');
    }

    // Password Generation
    generatePassword(options = {}) {
        const opts = { ...this.settings, ...options };
        
        let charset = '';
        if (opts.includeUppercase) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        if (opts.includeLowercase) charset += 'abcdefghijklmnopqrstuvwxyz';
        if (opts.includeNumbers) charset += '0123456789';
        if (opts.includeSymbols) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';
        
        if (opts.excludeLookalikes) {
            charset = charset.replace(/[0O1lI|]/g, '');
        }
        
        if (!charset) {
            throw new Error('At least one character type must be selected');
        }
        
        const array = new Uint8Array(opts.passwordLength);
        crypto.getRandomValues(array);
        
        let password = '';
        for (let i = 0; i < opts.passwordLength; i++) {
            password += charset[array[i] % charset.length];
        }
        
        return password;
    }

    calculatePasswordStrength(password) {
        let score = 0;
        
        // Length scoring
        if (password.length >= 12) score += 25;
        else if (password.length >= 8) score += 10;
        
        // Character variety
        if (/[a-z]/.test(password)) score += 15;
        if (/[A-Z]/.test(password)) score += 15;
        if (/[0-9]/.test(password)) score += 15;
        if (/[^A-Za-z0-9]/.test(password)) score += 20;
        
        // Bonus for length
        if (password.length >= 16) score += 10;
        
        let strength = 'weak';
        if (score >= 80) strength = 'strong';
        else if (score >= 60) strength = 'good';
        else if (score >= 40) strength = 'fair';
        
        return { strength, score };
    }

    updatePasswordStrength(password) {
        const result = this.calculatePasswordStrength(password);
        const strengthBar = document.getElementById('strength-bar');
        const strengthText = document.getElementById('strength-text');
        
        if (strengthBar && strengthText) {
            strengthBar.className = `strength-bar ${result.strength}`;
            strengthText.className = `strength-text ${result.strength}`;
            strengthText.textContent = result.strength.charAt(0).toUpperCase() + result.strength.slice(1);
        }
    }

    generateInitialPassword() {
        try {
            const password = this.generatePassword();
            const passwordInput = document.getElementById('generated-password');
            if (passwordInput) {
                passwordInput.value = password;
                this.updatePasswordStrength(password);
            }
        } catch (error) {
            console.error('Error generating initial password:', error);
            this.showToast('Error generating password. Please check your settings.', 'error');
        }
    }

    // UI Management
    showWelcomeScreen() {
        const welcomeScreen = document.getElementById('welcome-screen');
        const mainApp = document.getElementById('main-app');
        
        if (welcomeScreen) {
            welcomeScreen.classList.remove('hidden');
            welcomeScreen.style.display = 'flex';
        }
        if (mainApp) {
            mainApp.classList.add('hidden');
            mainApp.style.display = 'none';
        }
        
        // Clear and focus master password input
        const masterPasswordInput = document.getElementById('master-password');
        if (masterPasswordInput) {
            masterPasswordInput.value = '';
            setTimeout(() => masterPasswordInput.focus(), 100);
        }
    }

    showMainApp() {
        const welcomeScreen = document.getElementById('welcome-screen');
        const mainApp = document.getElementById('main-app');
        
        if (welcomeScreen) {
            welcomeScreen.classList.add('hidden');
            welcomeScreen.style.display = 'none';
        }
        if (mainApp) {
            mainApp.classList.remove('hidden');
            mainApp.style.display = 'block';
        }
        
        this.switchTab('generator');
    }

    switchTab(tabName) {
        // Update nav tabs
        document.querySelectorAll('.nav-tab').forEach(tab => {
            tab.classList.remove('active');
        });
        const activeTab = document.querySelector(`[data-tab="${tabName}"]`);
        if (activeTab) {
            activeTab.classList.add('active');
        }
        
        // Update tab content - hide all first
        document.querySelectorAll('.tab-content').forEach(content => {
            content.classList.remove('active');
            content.style.display = 'none';
        });
        
        // Show selected tab content
        const activeContent = document.getElementById(`${tabName}-tab`);
        if (activeContent) {
            activeContent.classList.add('active');
            activeContent.style.display = 'block';
        }
        
        // Special handling for vault tab to refresh display
        if (tabName === 'vault') {
            this.updateVaultDisplay();
        }
    }

    updateVaultDisplay() {
        const vaultList = document.getElementById('vault-list');
        const vaultCount = document.getElementById('vault-count');
        
        if (!vaultList || !vaultCount) return;
        
        vaultCount.textContent = `${this.vaultData.length} password${this.vaultData.length !== 1 ? 's' : ''}`;
        
        if (this.vaultData.length === 0) {
            vaultList.innerHTML = `
                <div class="empty-state">
                    <div class="empty-state-icon">🔐</div>
                    <h3 class="empty-state-title">No passwords saved</h3>
                    <p class="empty-state-description">Generate a password and save it to your vault to get started.</p>
                    <button type="button" class="btn btn--primary" onclick="secureVault.switchTab('generator')">
                        Generate Password
                    </button>
                </div>
            `;
            return;
        }
        
        const searchInput = document.getElementById('search-vault');
        const searchTerm = searchInput ? searchInput.value.toLowerCase() : '';
        const filteredData = this.vaultData.filter(entry => 
            entry.title.toLowerCase().includes(searchTerm) ||
            entry.username.toLowerCase().includes(searchTerm) ||
            entry.url.toLowerCase().includes(searchTerm)
        );
        
        vaultList.innerHTML = filteredData.map(entry => this.createVaultEntryHTML(entry)).join('');
    }

    createVaultEntryHTML(entry) {
        const createdDate = new Date(entry.created).toLocaleDateString();
        const modifiedDate = new Date(entry.modified).toLocaleDateString();
        
        return `
            <div class="vault-entry" data-id="${entry.id}">
                <div class="entry-header">
                    <h3 class="entry-title">${this.escapeHtml(entry.title)}</h3>
                    <div class="entry-actions">
                        <button type="button" class="btn btn--sm btn--secondary" onclick="secureVault.editEntry('${entry.id}')" title="Edit">
                            ✏️
                        </button>
                        <button type="button" class="btn btn--sm btn--outline" onclick="secureVault.deleteEntry('${entry.id}')" title="Delete">
                            🗑️
                        </button>
                    </div>
                </div>
                <div class="entry-details">
                    ${entry.username ? `
                        <div class="entry-field">
                            <span class="field-label">Username:</span>
                            <span class="field-value">${this.escapeHtml(entry.username)}</span>
                            <div class="field-actions">
                                <button type="button" class="btn btn--sm" onclick="secureVault.copyToClipboard('${this.escapeHtml(entry.username)}')" title="Copy username">
                                    📋
                                </button>
                            </div>
                        </div>
                    ` : ''}
                    <div class="entry-field">
                        <span class="field-label">Password:</span>
                        <span class="field-value masked" id="password-${entry.id}">••••••••••••</span>
                        <div class="field-actions">
                            <button type="button" class="btn btn--sm" onclick="secureVault.togglePasswordVisibility('${entry.id}')" title="Show/hide password">
                                👁️
                            </button>
                            <button type="button" class="btn btn--sm" onclick="secureVault.copyToClipboard('${this.escapeHtml(entry.password)}')" title="Copy password">
                                📋
                            </button>
                        </div>
                    </div>
                    ${entry.url ? `
                        <div class="entry-field">
                            <span class="field-label">URL:</span>
                            <span class="field-value">
                                <a href="${this.escapeHtml(entry.url)}" target="_blank" rel="noopener noreferrer">
                                    ${this.escapeHtml(entry.url)}
                                </a>
                            </span>
                            <div class="field-actions">
                                <button type="button" class="btn btn--sm" onclick="secureVault.copyToClipboard('${this.escapeHtml(entry.url)}')" title="Copy URL">
                                    📋
                                </button>
                            </div>
                        </div>
                    ` : ''}
                    ${entry.notes ? `
                        <div class="entry-field">
                            <span class="field-label">Notes:</span>
                            <span class="field-value">${this.escapeHtml(entry.notes)}</span>
                        </div>
                    ` : ''}
                </div>
                <div class="entry-meta">
                    Created: ${createdDate} | Modified: ${modifiedDate}
                </div>
            </div>
        `;
    }

    togglePasswordVisibility(entryId) {
        const entry = this.vaultData.find(e => e.id === entryId);
        const passwordElement = document.getElementById(`password-${entryId}`);
        
        if (!entry || !passwordElement) return;
        
        if (passwordElement.classList.contains('masked')) {
            passwordElement.textContent = entry.password;
            passwordElement.classList.remove('masked');
            passwordElement.classList.add('text-mono');
        } else {
            passwordElement.textContent = '••••••••••••';
            passwordElement.classList.add('masked');
            passwordElement.classList.remove('text-mono');
        }
    }

    // Vault Entry Management
    addEntry() {
        this.currentEditingId = null;
        const modalTitle = document.getElementById('modal-title');
        const passwordForm = document.getElementById('password-form');
        
        if (modalTitle) modalTitle.textContent = 'Add Password';
        if (passwordForm) passwordForm.reset();
        
        // Fill with generated password if available
        const generatedPassword = document.getElementById('generated-password');
        const entryPassword = document.getElementById('entry-password');
        if (generatedPassword && entryPassword && generatedPassword.value) {
            entryPassword.value = generatedPassword.value;
        }
        
        this.showModal();
    }

    editEntry(entryId) {
        const entry = this.vaultData.find(e => e.id === entryId);
        if (!entry) return;
        
        this.currentEditingId = entryId;
        const modalTitle = document.getElementById('modal-title');
        if (modalTitle) modalTitle.textContent = 'Edit Password';
        
        const titleInput = document.getElementById('entry-title');
        const usernameInput = document.getElementById('entry-username');
        const passwordInput = document.getElementById('entry-password');
        const urlInput = document.getElementById('entry-url');
        const notesInput = document.getElementById('entry-notes');
        
        if (titleInput) titleInput.value = entry.title;
        if (usernameInput) usernameInput.value = entry.username || '';
        if (passwordInput) passwordInput.value = entry.password;
        if (urlInput) urlInput.value = entry.url || '';
        if (notesInput) notesInput.value = entry.notes || '';
        
        this.showModal();
    }

    async saveEntry() {
        const titleInput = document.getElementById('entry-title');
        const usernameInput = document.getElementById('entry-username');
        const passwordInput = document.getElementById('entry-password');
        const urlInput = document.getElementById('entry-url');
        const notesInput = document.getElementById('entry-notes');
        
        if (!titleInput || !passwordInput) return;
        
        const title = titleInput.value.trim();
        const username = usernameInput ? usernameInput.value.trim() : '';
        const password = passwordInput.value;
        const url = urlInput ? urlInput.value.trim() : '';
        const notes = notesInput ? notesInput.value.trim() : '';
        
        if (!title || !password) {
            this.showToast('Title and password are required', 'error');
            return;
        }
        
        const entry = {
            id: this.currentEditingId || this.generateId(),
            title,
            username,
            password,
            url,
            notes,
            created: this.currentEditingId ? 
                this.vaultData.find(e => e.id === this.currentEditingId).created : 
                new Date().toISOString(),
            modified: new Date().toISOString()
        };
        
        if (this.currentEditingId) {
            const index = this.vaultData.findIndex(e => e.id === this.currentEditingId);
            if (index !== -1) {
                this.vaultData[index] = entry;
                this.showToast('Password updated successfully', 'success');
            }
        } else {
            this.vaultData.push(entry);
            this.showToast('Password added successfully', 'success');
        }
        
        await this.saveVault();
        this.updateVaultDisplay();
        this.hideModal();
    }

    async deleteEntry(entryId) {
        if (!confirm('Are you sure you want to delete this password?')) return;
        
        this.vaultData = this.vaultData.filter(e => e.id !== entryId);
        await this.saveVault();
        this.updateVaultDisplay();
        this.showToast('Password deleted successfully', 'success');
    }

    // Modal Management
    showModal() {
        const modal = document.getElementById('password-modal');
        if (modal) {
            modal.classList.remove('hidden');
            modal.style.display = 'flex';
            const titleInput = document.getElementById('entry-title');
            if (titleInput) {
                setTimeout(() => titleInput.focus(), 100);
            }
        }
    }

    hideModal() {
        const modal = document.getElementById('password-modal');
        if (modal) {
            modal.classList.add('hidden');
            modal.style.display = 'none';
            this.currentEditingId = null;
        }
    }

    // Clipboard Management
    async copyToClipboard(text) {
        try {
            await navigator.clipboard.writeText(text);
            this.showToast('Copied to clipboard', 'success');
            this.startClipboardTimer();
        } catch (error) {
            // Fallback for older browsers
            const textArea = document.createElement('textarea');
            textArea.value = text;
            textArea.style.position = 'fixed';
            textArea.style.left = '-999999px';
            textArea.style.top = '-999999px';
            document.body.appendChild(textArea);
            textArea.focus();
            textArea.select();
            
            try {
                document.execCommand('copy');
                this.showToast('Copied to clipboard', 'success');
                this.startClipboardTimer();
            } catch (err) {
                this.showToast('Failed to copy to clipboard', 'error');
            }
            
            document.body.removeChild(textArea);
        }
    }

    startClipboardTimer() {
        this.clearClipboardTimer();
        
        const timerElement = document.getElementById('clipboard-timer');
        const countdownElement = document.getElementById('timer-countdown');
        
        if (!timerElement || !countdownElement) return;
        
        timerElement.classList.remove('hidden');
        timerElement.style.display = 'block';
        
        let timeLeft = 15;
        countdownElement.textContent = timeLeft;
        
        this.clipboardTimer = setInterval(() => {
            timeLeft--;
            countdownElement.textContent = timeLeft;
            
            if (timeLeft <= 0) {
                this.clearClipboard();
            }
        }, 1000);
    }

    clearClipboard() {
        this.clearClipboardTimer();
        
        try {
            navigator.clipboard.writeText('').catch(() => {
                // Ignore errors when clearing clipboard
            });
        } catch (error) {
            // Ignore errors
        }
        
        const timerElement = document.getElementById('clipboard-timer');
        if (timerElement) {
            timerElement.classList.add('hidden');
            timerElement.style.display = 'none';
        }
        this.showToast('Clipboard cleared', 'info');
    }

    clearClipboardTimer() {
        if (this.clipboardTimer) {
            clearInterval(this.clipboardTimer);
            this.clipboardTimer = null;
        }
    }

    // Settings Management
    loadSettings() {
        const savedSettings = localStorage.getItem('vaultSettings');
        if (savedSettings) {
            this.settings = { ...this.settings, ...JSON.parse(savedSettings) };
        }
        this.applySettings();
    }

    saveSettings() {
        const defaultLengthInput = document.getElementById('default-length');
        const defaultUppercaseInput = document.getElementById('default-uppercase');
        const defaultLowercaseInput = document.getElementById('default-lowercase');
        const defaultNumbersInput = document.getElementById('default-numbers');
        const defaultSymbolsInput = document.getElementById('default-symbols');
        
        const settings = {
            passwordLength: defaultLengthInput ? parseInt(defaultLengthInput.value) : this.settings.passwordLength,
            includeUppercase: defaultUppercaseInput ? defaultUppercaseInput.checked : this.settings.includeUppercase,
            includeLowercase: defaultLowercaseInput ? defaultLowercaseInput.checked : this.settings.includeLowercase,
            includeNumbers: defaultNumbersInput ? defaultNumbersInput.checked : this.settings.includeNumbers,
            includeSymbols: defaultSymbolsInput ? defaultSymbolsInput.checked : this.settings.includeSymbols
        };
        
        this.settings = { ...this.settings, ...settings };
        localStorage.setItem('vaultSettings', JSON.stringify(this.settings));
        this.applySettings();
        this.showToast('Settings saved successfully', 'success');
    }

    applySettings() {
        // Update generator controls
        const lengthSlider = document.getElementById('length-slider');
        const lengthValue = document.getElementById('length-value');
        const includeUppercase = document.getElementById('include-uppercase');
        const includeLowercase = document.getElementById('include-lowercase');
        const includeNumbers = document.getElementById('include-numbers');
        const includeSymbols = document.getElementById('include-symbols');
        const excludeLookalikes = document.getElementById('exclude-lookalikes');
        
        if (lengthSlider) lengthSlider.value = this.settings.passwordLength;
        if (lengthValue) lengthValue.textContent = this.settings.passwordLength;
        if (includeUppercase) includeUppercase.checked = this.settings.includeUppercase;
        if (includeLowercase) includeLowercase.checked = this.settings.includeLowercase;
        if (includeNumbers) includeNumbers.checked = this.settings.includeNumbers;
        if (includeSymbols) includeSymbols.checked = this.settings.includeSymbols;
        if (excludeLookalikes) excludeLookalikes.checked = this.settings.excludeLookalikes;
        
        // Update settings tab
        const defaultLength = document.getElementById('default-length');
        const defaultUppercase = document.getElementById('default-uppercase');
        const defaultLowercase = document.getElementById('default-lowercase');
        const defaultNumbers = document.getElementById('default-numbers');
        const defaultSymbols = document.getElementById('default-symbols');
        
        if (defaultLength) defaultLength.value = this.settings.passwordLength;
        if (defaultUppercase) defaultUppercase.checked = this.settings.includeUppercase;
        if (defaultLowercase) defaultLowercase.checked = this.settings.includeLowercase;
        if (defaultNumbers) defaultNumbers.checked = this.settings.includeNumbers;
        if (defaultSymbols) defaultSymbols.checked = this.settings.includeSymbols;
    }

    // Import/Export
    async exportVault() {
        if (!this.isUnlocked) return;
        
        const exportData = {
            version: '1.0',
            exported: new Date().toISOString(),
            entries: this.vaultData.map(entry => ({
                ...entry,
                password: '***ENCRYPTED***' // Don't export actual passwords
            }))
        };
        
        const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        
        const a = document.createElement('a');
        a.href = url;
        a.download = `securevault-export-${new Date().toISOString().split('T')[0]}.json`;
        a.style.display = 'none';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        
        this.showToast('Vault exported successfully', 'success');
    }

    importVault() {
        const importFile = document.getElementById('import-file');
        if (importFile) {
            importFile.click();
        }
    }

    handleFileImport(event) {
        const file = event.target.files[0];
        if (!file) return;
        
        const reader = new FileReader();
        reader.onload = (e) => {
            try {
                const importData = JSON.parse(e.target.result);
                
                if (!importData.entries || !Array.isArray(importData.entries)) {
                    throw new Error('Invalid import file format');
                }
                
                // Note: In a real app, you'd want to handle password import more securely
                this.showToast('Import feature is for demo purposes only', 'warning');
                
            } catch (error) {
                this.showToast('Failed to import file: ' + error.message, 'error');
            }
        };
        reader.readAsText(file);
        
        // Reset file input
        event.target.value = '';
    }

    // Theme Management
    toggleTheme() {
        const currentTheme = document.documentElement.getAttribute('data-color-scheme');
        const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
        
        document.documentElement.setAttribute('data-color-scheme', newTheme);
        localStorage.setItem('theme', newTheme);
        
        const themeButton = document.getElementById('theme-toggle');
        if (themeButton) {
            themeButton.textContent = newTheme === 'dark' ? '☀️' : '🌙';
        }
    }

    initTheme() {
        const savedTheme = localStorage.getItem('theme');
        const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
        const theme = savedTheme || (prefersDark ? 'dark' : 'light');
        
        document.documentElement.setAttribute('data-color-scheme', theme);
        const themeButton = document.getElementById('theme-toggle');
        if (themeButton) {
            themeButton.textContent = theme === 'dark' ? '☀️' : '🌙';
        }
    }

    // Utility Functions
    generateId() {
        return Date.now().toString(36) + Math.random().toString(36).substr(2);
    }

    escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text || '';
        return div.innerHTML;
    }

    updateEncryptionStatus() {
        const statusElement = document.getElementById('encryption-status');
        if (statusElement) {
            if (this.isUnlocked) {
                statusElement.textContent = '🔒 Encrypted';
                statusElement.className = 'status status--success';
            } else {
                statusElement.textContent = '🔓 Locked';
                statusElement.className = 'status status--error';
            }
        }
    }

    showToast(message, type = 'info') {
        const toastContainer = document.getElementById('toast-container');
        if (!toastContainer) return;
        
        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        
        const icons = {
            success: '✅',
            error: '❌',
            warning: '⚠️',
            info: 'ℹ️'
        };
        
        toast.innerHTML = `
            <div class="toast-content">
                <span class="toast-icon">${icons[type] || icons.info}</span>
                <span class="toast-message">${message}</span>
            </div>
        `;
        
        toastContainer.appendChild(toast);
        
        setTimeout(() => {
            if (toast.parentNode) {
                toast.parentNode.removeChild(toast);
            }
        }, 5000);
    }

    // Event Binding
    bindEvents() {
        // Authentication
        const unlockButton = document.getElementById('unlock-vault');
        if (unlockButton) {
            unlockButton.addEventListener('click', async () => {
                const masterPasswordInput = document.getElementById('master-password');
                if (!masterPasswordInput) return;
                
                const masterPassword = masterPasswordInput.value;
                if (!masterPassword) {
                    this.showToast('Please enter your master password', 'error');
                    return;
                }
                
                try {
                    await this.unlockVault(masterPassword);
                } catch (error) {
                    console.error('Unlock failed:', error);
                }
            });
        }

        const createButton = document.getElementById('create-vault');
        if (createButton) {
            createButton.addEventListener('click', async () => {
                const masterPasswordInput = document.getElementById('master-password');
                if (!masterPasswordInput) return;
                
                const masterPassword = masterPasswordInput.value;
                if (!masterPassword) {
                    this.showToast('Please enter a master password', 'error');
                    return;
                }
                
                if (masterPassword.length < 8) {
                    this.showToast('Master password must be at least 8 characters', 'error');
                    return;
                }
                
                await this.createVault(masterPassword);
            });
        }

        const masterPasswordInput = document.getElementById('master-password');
        if (masterPasswordInput) {
            masterPasswordInput.addEventListener('keypress', (e) => {
                if (e.key === 'Enter') {
                    const hasVault = localStorage.getItem('secureVault');
                    if (hasVault) {
                        unlockButton?.click();
                    } else {
                        createButton?.click();
                    }
                }
            });
        }

        // Password visibility toggles
        const masterPasswordToggle = document.getElementById('master-password-toggle');
        if (masterPasswordToggle) {
            masterPasswordToggle.addEventListener('click', () => {
                const input = document.getElementById('master-password');
                const icon = document.querySelector('#master-password-toggle .eye-icon');
                
                if (input && icon) {
                    if (input.type === 'password') {
                        input.type = 'text';
                        icon.textContent = '🙈';
                    } else {
                        input.type = 'password';
                        icon.textContent = '👁️';
                    }
                }
            });
        }

        const entryPasswordToggle = document.getElementById('entry-password-toggle');
        if (entryPasswordToggle) {
            entryPasswordToggle.addEventListener('click', () => {
                const input = document.getElementById('entry-password');
                const icon = document.querySelector('#entry-password-toggle .eye-icon');
                
                if (input && icon) {
                    if (input.type === 'password') {
                        input.type = 'text';
                        icon.textContent = '🙈';
                    } else {
                        input.type = 'password';
                        icon.textContent = '👁️';
                    }
                }
            });
        }

        // Navigation
        document.querySelectorAll('.nav-tab').forEach(tab => {
            tab.addEventListener('click', () => {
                const tabName = tab.getAttribute('data-tab');
                if (tabName) {
                    this.switchTab(tabName);
                }
            });
        });

        // Header actions
        const lockButton = document.getElementById('lock-vault');
        if (lockButton) {
            lockButton.addEventListener('click', () => {
                this.lockVault();
            });
        }

        const themeToggle = document.getElementById('theme-toggle');
        if (themeToggle) {
            themeToggle.addEventListener('click', () => {
                this.toggleTheme();
            });
        }

        // Password Generator
        const lengthSlider = document.getElementById('length-slider');
        if (lengthSlider) {
            lengthSlider.addEventListener('input', (e) => {
                const value = e.target.value;
                const lengthValue = document.getElementById('length-value');
                if (lengthValue) lengthValue.textContent = value;
                this.settings.passwordLength = parseInt(value);
                this.generateInitialPassword();
            });
        }

        // Generator option checkboxes
        const generatorOptions = [
            'include-uppercase',
            'include-lowercase', 
            'include-numbers',
            'include-symbols',
            'exclude-lookalikes'
        ];

        generatorOptions.forEach(id => {
            const element = document.getElementById(id);
            if (element) {
                element.addEventListener('change', (e) => {
                    if (id === 'include-uppercase') {
                        this.settings.includeUppercase = e.target.checked;
                    } else if (id === 'include-lowercase') {
                        this.settings.includeLowercase = e.target.checked;
                    } else if (id === 'include-numbers') {
                        this.settings.includeNumbers = e.target.checked;
                    } else if (id === 'include-symbols') {
                        this.settings.includeSymbols = e.target.checked;
                    } else if (id === 'exclude-lookalikes') {
                        this.settings.excludeLookalikes = e.target.checked;
                    }
                    this.generateInitialPassword();
                });
            }
        });

        const regenerateButton = document.getElementById('regenerate-password');
        if (regenerateButton) {
            regenerateButton.addEventListener('click', () => {
                this.generateInitialPassword();
            });
        }

        const copyButton = document.getElementById('copy-password');
        if (copyButton) {
            copyButton.addEventListener('click', () => {
                const passwordInput = document.getElementById('generated-password');
                if (passwordInput && passwordInput.value) {
                    this.copyToClipboard(passwordInput.value);
                }
            });
        }

        const saveToVaultButton = document.getElementById('save-to-vault');
        if (saveToVaultButton) {
            saveToVaultButton.addEventListener('click', () => {
                this.addEntry();
            });
        }

        // Vault management
        const addPasswordButton = document.getElementById('add-password');
        if (addPasswordButton) {
            addPasswordButton.addEventListener('click', () => {
                this.addEntry();
            });
        }

        const searchVault = document.getElementById('search-vault');
        if (searchVault) {
            searchVault.addEventListener('input', () => {
                this.updateVaultDisplay();
            });
        }

        // Modal
        const modalClose = document.getElementById('modal-close');
        if (modalClose) {
            modalClose.addEventListener('click', () => {
                this.hideModal();
            });
        }

        const modalCancel = document.getElementById('modal-cancel');
        if (modalCancel) {
            modalCancel.addEventListener('click', () => {
                this.hideModal();
            });
        }

        const modalSave = document.getElementById('modal-save');
        if (modalSave) {
            modalSave.addEventListener('click', () => {
                this.saveEntry();
            });
        }

        const modalBackdrop = document.querySelector('.modal-backdrop');
        if (modalBackdrop) {
            modalBackdrop.addEventListener('click', () => {
                this.hideModal();
            });
        }

        // Settings
        const saveSettingsButton = document.getElementById('save-settings');
        if (saveSettingsButton) {
            saveSettingsButton.addEventListener('click', () => {
                this.saveSettings();
            });
        }

        const exportButton = document.getElementById('export-vault');
        if (exportButton) {
            exportButton.addEventListener('click', () => {
                this.exportVault();
            });
        }

        const importButton = document.getElementById('import-vault');
        if (importButton) {
            importButton.addEventListener('click', () => {
                this.importVault();
            });
        }

        const importFile = document.getElementById('import-file');
        if (importFile) {
            importFile.addEventListener('change', (e) => {
                this.handleFileImport(e);
            });
        }

        // Clipboard timer
        const clearClipboardButton = document.getElementById('clear-clipboard-now');
        if (clearClipboardButton) {
            clearClipboardButton.addEventListener('click', () => {
                this.clearClipboard();
            });
        }

        // Keyboard shortcuts
        document.addEventListener('keydown', (e) => {
            if (!this.isUnlocked) return;
            
            if (e.ctrlKey || e.metaKey) {
                switch (e.key) {
                    case 'g':
                        e.preventDefault();
                        this.switchTab('generator');
                        this.generateInitialPassword();
                        break;
                    case 'c':
                        const generatedPassword = document.getElementById('generated-password');
                        if (document.activeElement === generatedPassword && generatedPassword) {
                            e.preventDefault();
                            this.copyToClipboard(generatedPassword.value);
                        }
                        break;
                    case 'n':
                        e.preventDefault();
                        this.addEntry();
                        break;
                    case 'f':
                        e.preventDefault();
                        this.switchTab('vault');
                        const searchInput = document.getElementById('search-vault');
                        if (searchInput) {
                            setTimeout(() => searchInput.focus(), 100);
                        }
                        break;
                    case 'l':
                        e.preventDefault();
                        this.lockVault();
                        break;
                }
            }
            
            if (e.key === 'Escape') {
                this.hideModal();
            }
        });
    }
}

// Initialize the application
window.secureVault = new SecureVault();