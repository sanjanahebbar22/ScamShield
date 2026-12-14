
// =====================================
// SCAMSHIELD - FRONTEND JAVASCRIPT
// =====================================

document.addEventListener("DOMContentLoaded", () => {

    // Load the logged-in user's saved scan statistics and recent activity.
    async function loadDashboardData() {
        try {
            const response = await fetch("/dashboard-data", {
                method: "GET",
                credentials: "same-origin"
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || "Could not load dashboard data.");

            const stats = data.stats || {};
            const setText = (id, value) => {
                const element = document.getElementById(id);
                if (element) element.textContent = value ?? 0;
            };
            setText("totalScans", stats.total_scans);
            setText("safeScans", stats.safe_scans);
            setText("suspiciousScans", stats.suspicious_scans);
            setText("highRiskScans", stats.high_risk_scans);

            const list = document.getElementById("recentScansList");
            if (!list) return;
            list.replaceChildren();
            const scans = data.recent_scans || [];
            if (scans.length === 0) {
                const empty = document.createElement("div");
                empty.className = "empty-state";
                empty.innerHTML = "<span>📂</span><p>No scans performed yet.</p><small>Your scan history will appear here after your first analysis.</small>";
                list.appendChild(empty);
                return;
            }

            scans.forEach(scan => {
                const item = document.createElement("div");
                item.className = "recent-scan-item";
                const title = document.createElement("strong");
                title.textContent = `${scan.module_type || "SCAN"} · #${scan.scan_id}`;
                const details = document.createElement("p");
                const content = String(scan.scanned_content || "");
                details.textContent = content.length > 90 ? content.slice(0, 90) + "…" : content;
                const meta = document.createElement("small");
                meta.textContent = `Risk: ${scan.risk_score}/100 · ${scan.classification}`;
                item.append(title, details, meta);
                list.appendChild(item);
            });
        } catch (error) {
            console.error("Dashboard data error:", error);
        }
    }

    loadDashboardData();

    // =====================================
    // USERNAME
    // =====================================

    const usernameElement = document.getElementById("username");
    const savedUsername = sessionStorage.getItem("username");

    if (usernameElement && savedUsername) {
        usernameElement.textContent = savedUsername;
    }

    // =====================================
    // MODULE NAVIGATION
    // =====================================

    function openAnalyzer(moduleId, moduleName) {

        const modules = document.querySelector(".modules-section");
        const stats = document.querySelector(".stats-grid");
        const welcome = document.querySelector(".welcome");

        const sections = ["sms", "url", "email", "payment", "call", "qr", "risk"];
        const historyPage = document.getElementById("scanHistoryPage");
        const recentHistory = document.getElementById("history");

        if (historyPage) historyPage.style.display = "none";
        if (recentHistory) recentHistory.style.display = "none";

        sections.forEach(id => {
            const section = document.getElementById(id);
            if (section) section.style.display = "none";
        });

        if (modules) modules.style.display = "none";
        if (stats) stats.style.display = "none";
        if (welcome) welcome.style.display = "none";

        const selectedSection = document.getElementById(moduleId);

        if (selectedSection) {
            selectedSection.style.display = "block";
            selectedSection.scrollIntoView({ behavior: "smooth" });

            sessionStorage.setItem("selectedModule", moduleName);
        }
    }

    
function showDashboard() {

    const modules = document.querySelector(".modules-section");
    const stats = document.querySelector(".stats-grid");
    const welcome = document.querySelector(".welcome");

    const historyPage = document.getElementById("scanHistoryPage");
    const recentHistory = document.getElementById("history");

    const alertsPage = document.getElementById("alertsPage");
    if (alertsPage) alertsPage.style.display = "none";

    const sections = ["sms", "url", "email", "payment", "call", "qr", "risk"];

    sections.forEach(id => {
        const section = document.getElementById(id);
        if (section) section.style.display = "none";
    });

    if (historyPage) historyPage.style.display = "none";
    if (recentHistory) recentHistory.style.display = "block";

    if (modules) modules.style.display = "block";
    if (stats) stats.style.display = "grid";
    if (welcome) welcome.style.display = "flex";

    sessionStorage.removeItem("selectedModule");
    window.scrollTo({ top: 0, behavior: "smooth" });
}


    // SIDEBAR NAVIGATION

    


const sidebarLinks = document.querySelectorAll(".sidebar a");

const analyzerTargets = {
    "#sms": ["sms", "SMS Analyzer"],
    "#url": ["url", "URL Analyzer"],
    "#email": ["email", "Email Analyzer"],
    "#payment": ["payment", "Payment Analyzer"],
    "#call": ["call", "Call Transcript Analyzer"],
    "#qr": ["qr", "QR Code Analyzer"],
    "#risk": ["risk", "Risk Assessment"]
};

sidebarLinks.forEach(link => {
    link.addEventListener("click", event => {
        const target = link.getAttribute("href");

        // Analyzer navigation
        if (analyzerTargets[target]) {
            event.preventDefault();

            sidebarLinks.forEach(item =>
                item.classList.remove("active")
            );

            link.classList.add("active");

            const [moduleId, moduleName] = analyzerTargets[target];
            openAnalyzer(moduleId, moduleName);
        }

        // Dashboard, Scan History, Alerts and Profile
        else if (
            target === "index.html" ||
            target === "#scanHistory" ||
            target === "#alerts" ||
            target === "#profile"
        ) {
            event.preventDefault();

            sidebarLinks.forEach(item =>
                item.classList.remove("active")
            );

            link.classList.add("active");

            if (target === "#scanHistory") {
                openScanHistory();
            }
            else if (target === "#alerts") {
    const welcome = document.querySelector(".welcome");
    const stats = document.querySelector(".stats-grid");
    const modules = document.querySelector(".modules-section");

    if (welcome) welcome.style.display = "none";
    if (stats) stats.style.display = "none";
    if (modules) modules.style.display = "none";

    [
        "sms", "url", "email", "payment",
        "call", "qr", "risk", "history",
        "scanHistoryPage", "profilePage"
    ].forEach(id => {
        const section = document.getElementById(id);
        if (section) section.style.display = "none";
    });

    const alertsPage = document.getElementById("alertsPage");

    if (alertsPage) {
        alertsPage.style.display = "block";
        alertsPage.scrollIntoView({ behavior: "smooth" });
        loadSecurityAlerts();
    }
}
            else if (target === "#profile") {
                const welcome = document.querySelector(".welcome");
                const stats = document.querySelector(".stats-grid");
                const modules = document.querySelector(".modules-section");

                if (welcome) welcome.style.display = "none";
                if (stats) stats.style.display = "none";
                if (modules) modules.style.display = "none";

                [
                    "sms", "url", "email", "payment",
                    "call", "qr", "risk", "history",
                    "scanHistoryPage", "alertsPage"
                ].forEach(id => {
                    const section = document.getElementById(id);
                    if (section) section.style.display = "none";
                });

                const profilePage = document.getElementById("profilePage");

                if (profilePage) {
                    profilePage.style.display = "block";
                    profilePage.scrollIntoView({ behavior: "smooth" });
                    loadProfileData();
                }
            }
            else {
                showDashboard();
            }
        }
    });
});




    // =====================================
    // SMS ANALYZER
    // =====================================

    const smsInput = document.getElementById("smsContent");
    const analyzeSMSBtn = document.getElementById("analyzeSMSBtn");

    const smsLoading = document.getElementById("smsLoading");
    const smsError = document.getElementById("smsError");
    const smsResult = document.getElementById("smsResult");

    if (analyzeSMSBtn && smsInput) {

        analyzeSMSBtn.addEventListener("click", async () => {

            const smsText = smsInput.value.trim();

            if (!smsText) {
                alert("Please enter an SMS message.");
                smsInput.focus();
                return;
            }

            smsLoading.hidden = false;
            smsError.hidden = true;
            smsResult.hidden = true;
            analyzeSMSBtn.disabled = true;

            try {

                const response = await fetch("/analyze-sms", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    credentials: "same-origin",
                    body: JSON.stringify({
                        sms_content: smsText
                    })
                });

                const result = await response.json();

                if (!response.ok) {
                    throw new Error(
                        result.error || "SMS analysis failed."
                    );
                }

                const risk = result.risk_assessment;

                document.getElementById("smsRiskScore").textContent =
                    risk.risk_score;

                document.getElementById("smsClassification").textContent =
                    risk.classification;

                document.getElementById("smsExplanation").textContent =
                    risk.explanation || "No explanation available.";

                const indicatorList =
                    document.getElementById("smsIndicators");

                indicatorList.replaceChildren();

                const indicators = risk.detected_indicators || [];

                if (indicators.length === 0) {

                    const item = document.createElement("li");

                    item.textContent =
                        "No configured warning indicators found.";

                    indicatorList.appendChild(item);

                } else {

                    indicators.forEach(indicator => {

                        const item = document.createElement("li");

                        item.textContent = indicator;

                        indicatorList.appendChild(item);

                    });

                }

                smsResult.hidden = false;
                await loadDashboardData();

            } catch (error) {

                smsError.textContent = error.message;
                smsError.hidden = false;

            } finally {

                smsLoading.hidden = true;
                analyzeSMSBtn.disabled = false;

            }

        });

    }


// =====================================
// URL, EMAIL, PAYMENT AND CALL ANALYZERS
// =====================================

async function runTextAnalyzer(config) {
    const button = document.getElementById(config.button);
    if (!button) return;

    button.addEventListener("click", async () => {
        const values = config.inputs.map(id =>
            document.getElementById(id)?.value.trim() || ""
        );

        if (values.some(value => !value)) {
            alert("Please fill in all required fields.");
            return;
        }

        const loading = document.getElementById(config.loading);
        const errorBox = document.getElementById(config.error);
        const resultBox = document.getElementById(config.result);

        loading.hidden = false;
        errorBox.hidden = true;
        resultBox.hidden = true;
        button.disabled = true;

        try {
            const response = await fetch(config.endpoint, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                credentials: "same-origin",
                body: JSON.stringify(config.payload(values))
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || "Analysis failed.");
            }

            const risk = data.risk_assessment;

            document.getElementById(config.score).textContent =
                risk.risk_score;

            document.getElementById(config.classification).textContent =
                risk.classification;

            document.getElementById(config.explanation).textContent =
                risk.explanation || "No explanation available.";

            const list = document.getElementById(config.indicators);
            list.replaceChildren();

            (risk.detected_indicators || []).forEach(indicator => {
                const item = document.createElement("li");
                item.textContent = indicator;
                list.appendChild(item);
            });

            if (list.children.length === 0) {
                const item = document.createElement("li");
                item.textContent = "No warning indicators detected.";
                list.appendChild(item);
            }

            resultBox.hidden = false;
            await loadDashboardData();

        } catch (error) {
            errorBox.textContent = error.message;
            errorBox.hidden = false;
        } finally {
            loading.hidden = true;
            button.disabled = false;
        }
    });
}

// URL ANALYZER
runTextAnalyzer({
    button: "analyzeURLBtn",
    inputs: ["urlInput"],
    endpoint: "/analyze-url",
    payload: ([url]) => ({ url }),
    loading: "urlLoading",
    error: "urlError",
    result: "urlResult",
    score: "urlRiskScore",
    classification: "urlClassification",
    explanation: "urlExplanation",
    indicators: "urlIndicators"
});

// EMAIL ANALYZER
runTextAnalyzer({
    button: "analyzeEmailBtn",
    inputs: ["emailSender", "emailSubject", "emailBody"],
    endpoint: "/analyze-email",
    payload: ([sender, subject, body]) => ({
        sender, subject, body
    }),
    loading: "emailLoading",
    error: "emailError",
    result: "emailResult",
    score: "emailRiskScore",
    classification: "emailClassification",
    explanation: "emailExplanation",
    indicators: "emailIndicators"
});

// PAYMENT ANALYZER
runTextAnalyzer({
    button: "analyzePaymentBtn",
    inputs: ["paymentInput"],
    endpoint: "/analyze-payment",
    payload: ([payment_text]) => ({ payment_text }),
    loading: "paymentLoading",
    error: "paymentError",
    result: "paymentResult",
    score: "paymentRiskScore",
    classification: "paymentClassification",
    explanation: "paymentExplanation",
    indicators: "paymentIndicators"
});

// CALL TRANSCRIPT ANALYZER
runTextAnalyzer({
    button: "analyzeCallBtn",
    inputs: ["callTranscript"],
    endpoint: "/analyze-call",
    payload: ([transcript]) => ({ transcript }),
    loading: "callLoading",
    error: "callError",
    result: "callResult",
    score: "callRiskScore",
    classification: "callClassification",
    explanation: "callExplanation",
    indicators: "callIndicators"
});

    // =====================================
    // QR IMAGE UPLOAD
    // =====================================

    const qrInput = document.getElementById("qrImageInput");
    const qrPreview = document.getElementById("qrPreview");

    const qrPreviewContainer =
        document.getElementById("qrPreviewContainer");

    const qrDropArea = document.getElementById("qrDropArea");
    const analyzeQRBtn = document.getElementById("analyzeQRBtn");

    let selectedQRFile = null;
    let previewURL = null;

    function selectQRFile(file) {

        if (!file) return;

        document.getElementById("qrError").hidden = true;
        document.getElementById("qrResult").hidden = true;

        if (!["image/png", "image/jpeg"].includes(file.type)) {
            alert("Please select a PNG, JPG or JPEG image.");
            return;
        }

        if (file.size > 5 * 1024 * 1024) {
            alert("Image size must be below 5 MB.");
            return;
        }

        selectedQRFile = file;

        if (previewURL) {
            URL.revokeObjectURL(previewURL);
        }

        previewURL = URL.createObjectURL(file);

        qrPreview.src = previewURL;

        document.getElementById("qrFileName").textContent =
            file.name;

        qrPreviewContainer.hidden = false;
        qrDropArea.hidden = true;
    }

    if (qrInput && qrDropArea) {

        qrInput.addEventListener("change", () => {
            selectQRFile(qrInput.files[0]);
        });

        qrDropArea.addEventListener("dragover", event => {
            event.preventDefault();
            qrDropArea.style.borderColor = "#2478b9";
        });

        qrDropArea.addEventListener("dragleave", () => {
            qrDropArea.style.borderColor = "#8dbde5";
        });

        qrDropArea.addEventListener("drop", event => {

            event.preventDefault();

            qrDropArea.style.borderColor = "#8dbde5";

            selectQRFile(event.dataTransfer.files[0]);

        });

    }

    // REMOVE QR IMAGE

    const removeQRBtn = document.getElementById("removeQRBtn");

    if (removeQRBtn) {

        removeQRBtn.addEventListener("click", () => {

            selectedQRFile = null;

            if (previewURL) {
                URL.revokeObjectURL(previewURL);
                previewURL = null;
            }

            qrInput.value = "";
            qrPreview.src = "";

            qrPreviewContainer.hidden = true;
            qrDropArea.hidden = false;

            document.getElementById("qrResult").hidden = true;
            document.getElementById("qrError").hidden = true;

        });

    }

    // ANALYZE QR IMAGE

    if (analyzeQRBtn) {

        analyzeQRBtn.addEventListener("click", async () => {

            if (!selectedQRFile) {
                alert("Please select a QR image first.");
                return;
            }

            const formData = new FormData();

            formData.append("qr_image", selectedQRFile);

            document.getElementById("qrLoading").hidden = false;
            document.getElementById("qrResult").hidden = true;
            document.getElementById("qrError").hidden = true;

            analyzeQRBtn.disabled = true;

            try {

                const response = await fetch("/analyze-qr-image", {
                    method: "POST",
                    credentials: "same-origin",
                    body: formData
                });

                const result = await response.json();

                if (!response.ok) {
                    throw new Error(
                        result.error || "QR analysis failed."
                    );
                }

                const decoded = result.decoded_information;
                const risk = result.risk_assessment;

                document.getElementById("qrRiskScore").textContent =
                    risk.risk_score;

                document.getElementById("qrClassification").textContent =
                    risk.classification;

                document.getElementById("qrContentType").textContent =
                    decoded.content_type;

                document.getElementById("qrDecodedContent").textContent =
                    decoded.decoded_content;

                document.getElementById("qrDetails").textContent =
                    JSON.stringify(decoded.details, null, 2);

                document.getElementById("qrExplanation").textContent =
                    risk.explanation;

                const indicatorList =
                    document.getElementById("qrIndicators");

                indicatorList.replaceChildren();

                const indicators = risk.detected_indicators || [];

                if (indicators.length === 0) {

                    const item = document.createElement("li");

                    item.textContent =
                        "No configured warning indicators found.";

                    indicatorList.appendChild(item);

                } else {

                    indicators.forEach(indicator => {

                        const item = document.createElement("li");

                        item.textContent = indicator;

                        indicatorList.appendChild(item);

                    });

                }

                document.getElementById("qrResult").hidden = false;
                await loadDashboardData();

            } catch (error) {

                const errorBox =
                    document.getElementById("qrError");

                errorBox.textContent = error.message;
                errorBox.hidden = false;

            } finally {

                document.getElementById("qrLoading").hidden = true;
                analyzeQRBtn.disabled = false;

            }

        });

    }

    // =====================================
    // SEPARATE SCAN HISTORY PAGE
    // =====================================

    let allHistoryScans = [];

    
async function openScanHistory() {
    const modules = document.querySelector(".modules-section");
    const stats = document.querySelector(".stats-grid");
    const welcome = document.querySelector(".welcome");

    // Hide dashboard sections
    if (modules) modules.style.display = "none";
    if (stats) stats.style.display = "none";
    if (welcome) welcome.style.display = "none";

    // Hide all other pages and analyzer sections
    [
        "sms", "url", "email", "payment",
        "call", "qr", "risk", "history",
        "profilePage", "alertsPage"
    ].forEach(id => {
        const section = document.getElementById(id);
        if (section) section.style.display = "none";
    });

    // Show only Scan History
    const historyPage = document.getElementById("scanHistoryPage");

    if (historyPage) {
        historyPage.style.display = "block";
        historyPage.scrollIntoView({ behavior: "smooth" });
    }

    sessionStorage.removeItem("selectedModule");

    await loadScanHistory();
}


    async function loadScanHistory() {
        const list = document.getElementById("scanHistoryList");
        if (!list) return;

        list.textContent = "Loading scan history...";

        try {
            const response = await fetch("/scan-history-data", {
                method: "GET",
                credentials: "same-origin"
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || "Unable to load scan history.");
            }

            allHistoryScans = data.scans || [];
            renderScanHistory();

        } catch (error) {
            list.textContent = error.message;
        }
    }

    async function loadSecurityAlerts() {

    const alertsList = document.getElementById("alertsList");
    const unreadCount = document.getElementById("unreadAlertCount");

    if (!alertsList) return;

    alertsList.textContent = "Loading security alerts...";

    try {
        const response = await fetch("/alerts-data");

        if (!response.ok) {
            throw new Error("Unable to load alerts");
        }

        const data = await response.json();
        const alerts = data.alerts || [];

        const unread = alerts.filter(alert => Number(alert.is_read) === 0);
        unreadCount.textContent = unread.length;

        alertsList.replaceChildren();

        if (alerts.length === 0) {
            alertsList.textContent = "No security alerts yet. Safe scanning!";
            return;
        }

        alerts.forEach(alert => {

            const card = document.createElement("div");
            card.className = "alert-card";

            const heading = document.createElement("h3");
            heading.textContent = `⚠️ ${alert.severity} ALERT`;

            const message = document.createElement("p");
            message.textContent = alert.alert_message;

            const scan = document.createElement("p");
            scan.textContent = alert.scan_id
                ? `Scan ID: ${alert.scan_id}`
                : "Related scan: Not available";

            const date = document.createElement("p");
            date.textContent = alert.created_at
                ? `Date: ${new Date(alert.created_at).toLocaleString()}`
                : "";

            const status = document.createElement("p");
            status.textContent = Number(alert.is_read) === 1
                ? "Status: Read"
                : "Status: Unread";

            card.append(heading, message, scan, date, status);

            if (Number(alert.is_read) === 0) {
                const button = document.createElement("button");
                button.textContent = "Mark as Read";

                button.addEventListener("click", async () => {
                    try {
                        const result = await fetch(
                            `/mark-alert-read/${alert.alert_id}`,
                            { method: "POST" }
                        );

                        if (!result.ok) {
                            throw new Error("Unable to update alert");
                        }

                        await loadSecurityAlerts();

                    } catch (error) {
                        alert("Could not mark this alert as read.");
                    }
                });

                card.appendChild(button);
            }

            alertsList.appendChild(card);
        });

    } catch (error) {
        console.error("Security alerts error:", error);
        alertsList.textContent = "Unable to load security alerts. Please try again.";
    }
}

// =====================================
// MY PROFILE - LOAD PROFILE DATA
// =====================================

async function loadProfileData() {
    const historyContainer = document.getElementById("profileLoginHistory");

    try {
        const response = await fetch("/profile-data");

        if (!response.ok) {
            throw new Error("Unable to load profile");
        }

        const data = await response.json();
        const user = data.profile;

        document.getElementById("profileUserId").textContent = user.user_id;
        document.getElementById("profileAccountId").textContent = user.account_id;
        document.getElementById("profileUsername").textContent = user.username;
        document.getElementById("profileEmail").textContent = user.email;

        if (!data.login_history.length) {
            historyContainer.textContent = "No login history available.";
            return;
        }

        historyContainer.innerHTML = data.login_history.map(login => `
            <div class="login-history-item">
                <p><strong>Login:</strong>
                    ${new Date(login.login_time).toLocaleString()}</p>
                <p><strong>Device/Browser:</strong>
                    ${escapeHTML(login.device_info || "Not available")}</p>
                <p><strong>IP Address:</strong>
                    ${escapeHTML(login.ip_address || "Not available")}</p>
                <p><strong>Logout:</strong>
                    ${login.logout_time
                        ? new Date(login.logout_time).toLocaleString()
                        : "Not recorded"}</p>
                <hr>
            </div>
        `).join("");

    } catch (error) {
        console.error("Profile error:", error);
        historyContainer.textContent = "Unable to load profile details.";
    }
}


// Safely display text received from the backend
function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}


// =====================================
// CHANGE PASSWORD
// =====================================

const changePasswordForm = document.getElementById("changePasswordForm");
const showChangePassword = document.getElementById("showChangePassword");
const changePasswordBtn = document.getElementById("changePasswordBtn");

if (showChangePassword && changePasswordForm) {
    showChangePassword.addEventListener("click", () => {

        if (changePasswordForm.style.display === "none") {
            changePasswordForm.style.display = "block";
        } else {
            changePasswordForm.style.display = "none";
        }

    });
}

if (changePasswordBtn) {
    changePasswordBtn.addEventListener("click", async (event) => {
        event.preventDefault();

        const currentPassword =
            document.getElementById("currentPassword").value;

        const newPassword =
            document.getElementById("newPassword").value;

        const confirmPassword =
            document.getElementById("confirmPassword").value;

        const message = document.getElementById("passwordMessage");

        if (!currentPassword || !newPassword || !confirmPassword) {
            message.textContent = "Please fill in all password fields.";
            return;
        }

        if (newPassword.length < 8) {
            message.textContent = "New password must contain at least 8 characters.";
            return;
        }

        if (newPassword !== confirmPassword) {
            message.textContent = "New passwords do not match.";
            return;
        }

        try {
            const response = await fetch("/change-password", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                credentials: "same-origin",
                body: JSON.stringify({
                    current_password: currentPassword,
                    new_password: newPassword,
                    confirm_password: confirmPassword
                })
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || "Password change failed.");
            }

            message.textContent = data.message || "Password changed successfully!";

            document.getElementById("currentPassword").value = "";
            document.getElementById("newPassword").value = "";
            document.getElementById("confirmPassword").value = "";

            changePasswordForm.hidden = true;

        } catch (error) {
            message.textContent = error.message;
        }
    });
}


// =====================================
// FORGOT PASSWORD - OTP RESET
// =====================================

const forgotPasswordForm = document.getElementById("forgotPasswordForm");
const showForgotPassword = document.getElementById("showForgotPassword");
const sendResetOtpBtn = document.getElementById("sendResetOtpBtn");
const resetPasswordBtn = document.getElementById("resetPasswordBtn");

if (showForgotPassword && forgotPasswordForm) {
    showForgotPassword.addEventListener("click", () => {
        forgotPasswordForm.style.display =
            forgotPasswordForm.style.display === "none" ? "block" : "none";
    });
}

// Send OTP
if (sendResetOtpBtn) {
    sendResetOtpBtn.addEventListener("click", async () => {
        const email = document.getElementById("forgotEmail").value.trim();
        const message = document.getElementById("forgotPasswordMessage");

        if (!email) {
            message.textContent = "Please enter your registered email.";
            return;
        }

        try {
            const response = await fetch("/forgot-password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                credentials: "same-origin",
                body: JSON.stringify({ email: email })
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || "Unable to send OTP.");
            }

            message.textContent =
                data.message || "OTP generated. Check the terminal.";

        } catch (error) {
            message.textContent = error.message;
        }
    });
}

// Reset Password
if (resetPasswordBtn) {
    resetPasswordBtn.addEventListener("click", async () => {
        const email = document.getElementById("forgotEmail").value.trim();
        const otp = document.getElementById("resetOtp").value.trim();
        const newPassword = document.getElementById("resetNewPassword").value;
        const confirmPassword =
            document.getElementById("resetConfirmPassword").value;
        const message = document.getElementById("forgotPasswordMessage");

        if (!email || !otp || !newPassword || !confirmPassword) {
            message.textContent = "Please fill in all fields.";
            return;
        }

        if (newPassword.length < 8) {
            message.textContent = "Password must contain at least 8 characters.";
            return;
        }

        if (newPassword !== confirmPassword) {
            message.textContent = "Passwords do not match.";
            return;
        }

        try {
            const response = await fetch("/reset-password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                credentials: "same-origin",
                body: JSON.stringify({
                    email: email,
                    otp: otp,
                    new_password: newPassword,
                    confirm_password: confirmPassword
                })
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || "Password reset failed.");
            }

            message.textContent =
                data.message || "Password reset successfully!";

            document.getElementById("resetOtp").value = "";
            document.getElementById("resetNewPassword").value = "";
            document.getElementById("resetConfirmPassword").value = "";

        } catch (error) {
            message.textContent = error.message;
        }
    });
}

    function renderScanHistory() {
        const list = document.getElementById("scanHistoryList");
        if (!list) return;

        const searchText =
            (document.getElementById("historySearch")?.value || "")
                .trim().toLowerCase();

        const selectedModule =
            document.getElementById("historyModuleFilter")?.value || "ALL";

        const selectedRisk =
            document.getElementById("historyRiskFilter")?.value || "ALL";

        const filteredScans = allHistoryScans.filter(scan => {
            const content = String(scan.scanned_content || "").toLowerCase();
            const scanId = String(scan.scan_id);

            const matchesSearch =
                content.includes(searchText) ||
                scanId.includes(searchText);

            const matchesModule =
                selectedModule === "ALL" ||
                scan.module_type === selectedModule;

            const matchesRisk =
                selectedRisk === "ALL" ||
                String(scan.classification || "").toUpperCase() === selectedRisk;

            return matchesSearch && matchesModule && matchesRisk;
        });

        list.replaceChildren();

        if (filteredScans.length === 0) {
            const empty = document.createElement("p");
            empty.textContent = allHistoryScans.length === 0
                ? "You have not performed any scans yet."
                : "No scans match your search or filters.";

            list.appendChild(empty);
            return;
        }

        filteredScans.forEach(scan => {
            const card = document.createElement("div");
            card.className = "history-scan-card";

            const heading = document.createElement("h3");
            heading.textContent =
                `${scan.module_type} · Scan #${scan.scan_id}`;

            const content = document.createElement("p");
            content.textContent = scan.scanned_content || "No content available.";

            const risk = document.createElement("p");
            risk.textContent =
                `Risk Score: ${scan.risk_score}/100 · ${scan.classification}`;

            const date = document.createElement("small");
            date.textContent = scan.scanned_at
                ? `Scanned: ${new Date(scan.scanned_at).toLocaleString()}`
                : "";

            const deleteButton = document.createElement("button");
            deleteButton.type = "button";
            deleteButton.textContent = "Delete from My History";
            deleteButton.addEventListener("click", () => {
                deleteHistoryScan(scan.scan_id);
            });

            card.append(heading, content, risk, date, deleteButton);
            list.appendChild(card);
        });
    }

    async function deleteHistoryScan(scanId) {
        const confirmed = confirm(
            `Are you sure you want to remove scan #${scanId} from your history?`
        );

        if (!confirmed) return;

        try {
            const response = await fetch(`/delete-scan/${scanId}`, {
                method: "DELETE",
                credentials: "same-origin"
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || "Unable to delete scan.");
            }

            alert(data.message || "Scan removed from your history.");

            await loadScanHistory();
            await loadDashboardData();

        } catch (error) {
            alert(error.message);
        }
    }

    // Search and filter events
    document.getElementById("historySearch")?.addEventListener(
        "input",
        renderScanHistory
    );

    document.getElementById("historyModuleFilter")?.addEventListener(
        "change",
        renderScanHistory
    );

    document.getElementById("historyRiskFilter")?.addEventListener(
        "change",
        renderScanHistory
    );

    // =====================================
    // LOGOUT
    // =====================================

    const logoutButton = document.getElementById("logoutBtn");

    if (logoutButton) {

        logoutButton.addEventListener("click", async event => {

            event.preventDefault();

            const confirmed = confirm(
                "Are you sure you want to logout from ScamShield?"
            );

            if (!confirmed) return;

            try {

                const response = await fetch("/logout", {
                    method: "POST",
                    credentials: "same-origin"
                });

                if (response.ok) {

                    sessionStorage.clear();

                    window.location.href = "/login-page";

                } else {

                    alert("Unable to logout. Please check your login session.");

                }

            } catch (error) {

                alert("Server connection failed. Please try again.");

            }

        });

    }

});
// Download user's scan history as Excel
document.addEventListener("DOMContentLoaded", function () {

    const downloadBtn = document.getElementById("downloadScanHistoryBtn");

    if (downloadBtn) {
        downloadBtn.addEventListener("click", function () {
            window.location.href = "/user-export-scan-history";
        });
    }

});