
/* =========================================================
   SENTINEL SIEM - FRONTEND
   ========================================================= */


/* =========================================================
   GLOBAL VARIABLES
   ========================================================= */

let currentPage = 0;

const pageSize = 10;

let auditCurrentPage = 0;

const auditPageSize = 10;

let threatChart = null;

let latestAlerts = [];

let selectedCompareAlert = null;

let currentView = "dashboard";

let unauthorizedAccessCount = 0;


/* =========================================================
   AUTHENTICATION
   ========================================================= */

async function checkAuthentication() {

    try {

        const response =
            await fetch("/api/auth/me");


        if (!response.ok) {

            localStorage.removeItem(
                "sentinelUser"
            );

            window.location.href =
                "/login";

            return false;
        }


        const user =
            await response.json();


        localStorage.setItem(
            "sentinelUser",
            JSON.stringify(user)
        );


        return true;

    } catch (error) {

        console.error(
            "Authentication check failed:",
            error
        );


        localStorage.removeItem(
            "sentinelUser"
        );


        window.location.href =
            "/login";


        return false;
    }
}


/* =========================================================
   USER INFORMATION
   ========================================================= */

function loadUserInformation() {

    const userData =
        localStorage.getItem(
            "sentinelUser"
        );


    if (!userData) {

        return;
    }


    try {

        const user =
            JSON.parse(userData);


        const usernameElement =
            document.getElementById(
                "loggedUsername"
            );


        const roleElement =
            document.getElementById(
                "loggedRole"
            );


        const initialElement =
            document.getElementById(
                "userInitial"
            );


        if (usernameElement) {

            usernameElement.textContent =
                user.username || "User";
        }


        if (roleElement) {

            roleElement.textContent =
                user.role || "ANALYST";
        }


        if (initialElement) {

            const username =
                user.username || "U";


            initialElement.textContent =
                username
                    .charAt(0)
                    .toUpperCase();
        }


    } catch (error) {

        console.error(
            "Failed to load user information:",
            error
        );
    }
}


/* =========================================================
   CURRENT USER
   ========================================================= */

function getCurrentUserId() {

    const userData =
        localStorage.getItem(
            "sentinelUser"
        );


    if (!userData) {

        return null;
    }


    try {

        const user =
            JSON.parse(userData);


        return (
            user.userId ||
            user.id ||
            null
        );


    } catch (error) {

        console.error(
            "Failed to read current user:",
            error
        );


        return null;
    }
}


function getCurrentUserRole() {

    const userData =
        localStorage.getItem(
            "sentinelUser"
        );


    if (!userData) {

        return null;
    }


    try {

        const user =
            JSON.parse(userData);


        return user.role || "VIEWER";


    } catch (error) {

        console.error(
            "Failed to read user role:",
            error
        );


        return null;
    }
}


/* =========================================================
   ROLE BASED UI
   ========================================================= */

function applyRolePermissions() {

    const role =
        getCurrentUserRole();


    console.log(
        "Current user role:",
        role
    );


    document
        .querySelectorAll(".resolve-btn")
        .forEach(button => {

            if (role === "VIEWER") {

                button.style.display =
                    "none";

            } else {

                button.style.display =
                    "";
            }

        });


    const usersNav =
        document.getElementById(
            "usersNav"
        );


    if (usersNav) {

        usersNav.style.display =
            role === "ADMIN"
                ? "flex"
                : "none";
    }


    const auditNav =
        document.getElementById(
            "auditNav"
        );


    if (auditNav) {

        auditNav.style.display =
            role === "ADMIN"
                ? "flex"
                : "none";
    }
}


/* =========================================================
   USER MANAGEMENT
   ========================================================= */

async function loadUsers() {

    try {

        const response =
            await fetch(
                "/api/users"
            );


        if (!response.ok) {

            if (response.status === 403) {

                alert(
                    "You do not have permission to access User Management."
                );

                return;
            }


            if (response.status === 401) {

                window.location.href =
                    "/login";

                return;
            }


            throw new Error(
                "Failed to load users"
            );
        }


        const users =
            await response.json();


        const userCount =
            document.getElementById(
                "userCount"
            );


        if (userCount) {

            userCount.textContent =
                `${users.length} user${users.length !== 1 ? "s" : ""}`;
        }


        renderUsersTable(
            users
        );


    } catch (error) {

        console.error(
            "User loading error:",
            error
        );


        const tableBody =
            document.getElementById(
                "usersTableBody"
            );


        if (tableBody) {

            tableBody.innerHTML = `
<tr>
<td
colspan="7"
style="text-align:center;">

    Failed to load users

</td>
</tr>
`;
        }
    }
}


function renderUsersTable(users) {

    const tableBody =
        document.getElementById(
            "usersTableBody"
        );


    if (!tableBody) {

        return;
    }


    if (!users || users.length === 0) {

        tableBody.innerHTML = `
<tr>
<td
colspan="7"
style="text-align:center;">

    No users found

</td>
</tr>
`;

        return;
    }


    const currentUserId =
        getCurrentUserId();


    tableBody.innerHTML =
        users.map(user => {

            const isCurrentUser =
                String(user.id) ===
                String(currentUserId);


            return `
<tr>

<td>
${escapeHtml(user.id)}
</td>

<td>
    ${escapeHtml(
    user.name || "-"
)}
</td>

<td>
    ${escapeHtml(
    user.username || "-"
)}
</td>

<td>
    ${escapeHtml(
    user.email || "-"
)}
</td>

<td>

    <select
        class="role-select"
        id="role-${user.id}"
        ${isCurrentUser ? "disabled" : ""}>

        <option
            value="ADMIN"
            ${user.role === "ADMIN"
            ? "selected"
            : ""}>
            ADMIN
        </option>

        <option
            value="ANALYST"
            ${user.role === "ANALYST"
            ? "selected"
            : ""}>
            ANALYST
        </option>

        <option
            value="VIEWER"
            ${user.role === "VIEWER"
            ? "selected"
            : ""}>
            VIEWER
        </option>

    </select>

</td>

<td>
    ${formatUserDate(
    user.createdAt
)}
</td>

<td>

    ${
    isCurrentUser

        ?

        `
                                    <span class="current-user-label">
                                        Current User
                                    </span>
                                `

        :

        `
                                    <button
                                        class="users-update-btn"
                                        onclick="updateUserRole(${user.id})">

                                        Update

                                    </button>
                                `
}

</td>

</tr>
`;

        }).join("");
}


async function updateUserRole(userId) {

    const roleSelect =
        document.getElementById(
            `role-${userId}`
        );


    if (!roleSelect) {

        return;
    }


    const newRole =
        roleSelect.value;


    const confirmed =
        confirm(
            `Change this user's role to ${newRole}?`
);


if (!confirmed) {

    return;
}


try {

    const response =
        await fetch(
            `/api/users/${userId}/role?role=${encodeURIComponent(newRole)}`,
            {
                method: "PATCH"
            }
        );


    let data = {};


    try {

        data =
            await response.json();

    } catch (error) {

        data = {};
    }


    if (!response.ok) {

        alert(
            data.message ||
            "Failed to update role"
        );

        return;
    }


    alert(
        "User role updated successfully."
    );


    await loadUsers();


} catch (error) {

    console.error(
        "Role update error:",
        error
    );


    alert(
        "Unable to update user role."
    );
}
}


/* =========================================================
   DATE HELPERS
   ========================================================= */

function formatUserDate(dateValue) {

    if (!dateValue) {

        return "-";
    }


    const date =
        new Date(dateValue);


    if (
        Number.isNaN(
            date.getTime()
        )
    ) {

        return String(dateValue);
    }


    return date.toLocaleString(
        "en-IN",
        {
            day: "2-digit",
            month: "short",
            year: "numeric",
            hour: "2-digit",
            minute: "2-digit"
        }
    );
}


/* =========================================================
   AUDIT LOGS
   ========================================================= */

async function loadAuditLogs() {

    try {

        const response =
            await fetch(
                `/api/audit-logs?page=${auditCurrentPage}&size=${auditPageSize}`
            );

        if (!response.ok) {

            if (response.status === 403) {

                alert(
                    "You do not have permission to access Audit Logs."
                );

                return;
            }

            throw new Error(
                "Failed to load audit logs"
            );
        }


        const data =
            await response.json();


        /*
         * Backend now returns a Spring Page object.
         *
         * Actual audit logs are inside:
         *
         * data.content
         */

        const logs =
            data.content || [];


        // =====================================================
        // AUDIT COUNTS
        // =====================================================

        const auditCount =
            document.getElementById(
                "auditCount"
            );

        const auditLoginCount =
            document.getElementById(
                "auditLoginCount"
            );

        const auditAlertCount =
            document.getElementById(
                "auditAlertCount"
            );


        /*
         * Total audit logs
         */

        if (auditCount) {

            auditCount.textContent =
                data.totalElements ?? 0;
        }


        /*
         * Current page LOGIN count
         */

        if (auditLoginCount) {

            auditLoginCount.textContent =
                logs.filter(
                    log =>
                        log.action === "LOGIN"
                ).length;
        }


        /*
         * Current page ALERT_RESOLVED count
         */

        if (auditAlertCount) {

            auditAlertCount.textContent =
                logs.filter(
                    log =>
                        log.action === "ALERT_RESOLVED"
                ).length;
        }


        // =====================================================
        // RENDER TABLE
        // =====================================================

        renderAuditLogsTable(
            logs
        );


        // =====================================================
        // UPDATE PAGINATION
        // =====================================================

        updateAuditPagination(
            data
        );


    } catch (error) {

        console.error(
            "Error loading audit logs:",
            error
        );


        const tableBody =
            document.getElementById(
                "auditLogsTableBody"
            );


        if (tableBody) {

            tableBody.innerHTML = `

                <tr>

                    <td colspan="6"
                        class="empty-state">

                        Failed to load audit logs.

                    </td>

                </tr>

            `;
        }
    }
}

function updateAuditPagination(data) {

    const pageInfo =
        document.getElementById(
            "auditPageInfo"
        );

    const previousButton =
        document.getElementById(
            "auditPreviousButton"
        );

    const nextButton =
        document.getElementById(
            "auditNextButton"
        );


    const currentPage =
        (data.number ?? 0) + 1;

    const totalPages =
        data.totalPages ?? 1;


    if (pageInfo) {

        pageInfo.textContent =
            `Page ${currentPage} of ${totalPages}`;
    }


    if (previousButton) {

        previousButton.disabled =
            data.first === true;
    }


    if (nextButton) {

        nextButton.disabled =
            data.last === true;
    }
}


function previousAuditPage() {

    if (auditCurrentPage > 0) {

        auditCurrentPage--;

        loadAuditLogs();
    }
}


function nextAuditPage() {

    const currentTotalPages =
        document.getElementById(
            "auditPageInfo"
        );


    auditCurrentPage++;

    loadAuditLogs();
}

function renderAuditLogsTable(logs) {

    const tableBody =
        document.getElementById(
            "auditTableBody"
        );


    if (!tableBody) {

        return;
    }


    if (!logs || logs.length === 0) {

        tableBody.innerHTML = `
            <tr>
                <td
                    colspan="6"
                    style="text-align:center;">

                    No audit logs found

                </td>
            </tr>
        `;

        return;
    }


    tableBody.innerHTML =
        logs.map(log => {

            let actionClass =
                "audit-action-default";


            if (log.action === "LOGIN") {

                actionClass =
                    "audit-action-login";

            } else if (
                log.action === "LOGOUT"
            ) {

                actionClass =
                    "audit-action-logout";

            } else if (
                log.action === "ROLE_CHANGED"
            ) {

                actionClass =
                    "audit-action-role";

            } else if (
                log.action ===
                "ALERT_RESOLVED"
            ) {

                actionClass =
                    "audit-action-alert";
            }


            return `
                <tr>

                    <td>
                        ${escapeHtml(log.id)}
                    </td>

                    <td>
                        ${formatUserDate(
                log.timestamp
            )}
                    </td>

                    <td>
                        ${escapeHtml(
                log.username || "-"
            )}
                    </td>

                    <td>
    ${escapeHtml(
                String(log.alertId ?? "-")
            )}
</td>

<td>
    ${escapeHtml(
                log.description || "-"
            )}
</td>

<td>

    <button
        class="audit-details-btn"
        onclick="viewAuditDetails(${log.id})">

        View

    </button>

</td>

                </tr>
            `;

        }).join("");
}


async function viewAuditDetails(logId) {

    try {

        const response =
            await fetch(
                `/api/audit-logs?page=0&size=1000`
            );


        if (!response.ok) {

            throw new Error(
                "Failed to load audit logs"
            );
        }


        const data =
            await response.json();


        /*
         * Backend returns a Page object.
         *
         * Audit logs are inside:
         *
         * data.content
         */

        const logs =
            data.content || [];


        const log =
            logs.find(
                item =>
                    Number(item.id) ===
                    Number(logId)
            );


        if (!log) {

            alert(
                "Audit log details not found."
            );

            return;
        }


        // =====================================================
        // DEBUG
        // =====================================================

        console.log(
            "Selected Audit Log:",
            log
        );

        console.log(
            "Alert ID:",
            log.alertId
        );


        // =====================================================
        // FILL AUDIT DETAILS MODAL
        // =====================================================

        const auditDetailId =
            document.getElementById(
                "auditDetailId"
            );

        const auditDetailUsername =
            document.getElementById(
                "auditDetailUsername"
            );

        const auditDetailAction =
            document.getElementById(
                "auditDetailAction"
            );

        const auditDetailAlertId =
            document.getElementById(
                "auditDetailAlertId"
            );

        const auditDetailTime =
            document.getElementById(
                "auditDetailTime"
            );

        const auditDetailDescription =
            document.getElementById(
                "auditDetailDescription"
            );


        if (auditDetailId) {

            auditDetailId.textContent =
                log.id ?? "-";
        }


        if (auditDetailUsername) {

            auditDetailUsername.textContent =
                log.username ?? "-";
        }


        if (auditDetailAction) {

            auditDetailAction.textContent =
                log.action ?? "-";
        }


        // =====================================================
        // ALERT ID
        // =====================================================

        if (auditDetailAlertId) {

            auditDetailAlertId.textContent =
                log.alertId !== null &&
                log.alertId !== undefined
                    ? log.alertId
                    : "-";
        }


        if (auditDetailTime) {

            auditDetailTime.textContent =
                formatTimestamp(
                    log.timestamp
                );
        }


        if (auditDetailDescription) {

            auditDetailDescription.textContent =
                log.description ?? "-";
        }


        // =====================================================
        // SHOW MODAL
        // =====================================================

        const modal =
            document.getElementById(
                "auditDetailsModal"
            );


        if (modal) {

            modal.classList.add(
                "show"
            );
        }


    } catch (error) {

        console.error(
            "Error loading audit details:",
            error
        );

        alert(
            "Failed to load audit log details."
        );
    }
}



function closeAuditDetails() {

    const modal =
        document.getElementById(
            "auditDetailsModal"
        );


    if (modal) {

        modal.classList.remove(
            "show"
        );
    }
}


function filterAuditLogs() {

    const usernameInput =
        document.getElementById(
            "auditUsernameFilter"
        );


    const actionInput =
        document.getElementById(
            "auditActionFilter"
        );


    const username =
        usernameInput
            ? usernameInput.value
                .trim()
                .toLowerCase()
            : "";


    const action =
        actionInput
            ? actionInput.value
            : "";


    fetch(
        "/api/audit-logs"
    )

        .then(response => {

            if (!response.ok) {

                throw new Error(
                    "Failed to load audit logs"
                );
            }


            return response.json();

        })

        .then(logs => {

            const filteredLogs =
                logs.filter(log => {

                    const matchesUsername =
                        !username ||
                        (
                            log.username &&
                            log.username
                                .toLowerCase()
                                .includes(username)
                        );


                    const matchesAction =
                        !action ||
                        log.action === action;


                    return (
                        matchesUsername &&
                        matchesAction
                    );

                });


            renderAuditLogsTable(
                filteredLogs
            );


            setText(
                "auditCount",
                filteredLogs.length
            );

        })

        .catch(error => {

            console.error(
                "Audit filter error:",
                error
            );
        });
}


/* =========================================================
   DASHBOARD
   ========================================================= */

async function initializeDashboard() {

    console.log(
        "Initializing SENTINEL SIEM..."
    );


    await refreshAll();


    console.log(
        "SENTINEL SIEM loaded."
    );
}


async function refreshAll() {

    try {

        await loadDashboard();

        await loadAlerts();

        await loadUnauthorizedAccessCount();

        updateLastUpdated();


    } catch (error) {

        console.error(
            "Refresh error:",
            error
        );
    }
}


async function loadDashboard() {

    try {

        const response =
            await fetch(
                "/api/dashboard/stats"
            );


        if (!response.ok) {

            throw new Error(
                "Failed to fetch dashboard statistics"
            );
        }


        const data =
            await response.json();


        setText(
            "totalLogs",
            data.totalLogs ?? 0
        );


        setText(
            "totalAlerts",
            data.totalAlerts ?? 0
        );


        setText(
            "openAlerts",
            data.openAlerts ?? 0
        );


        setText(
            "highSeverityAlerts",
            data.highSeverityAlerts ?? 0
        );


        setText(
            "bruteForceAlerts",
            data.bruteForceAlerts ?? 0
        );


        setText(
            "suspiciousIpAlerts",
            data.suspiciousIpAlerts ?? 0
        );


        setText(
            "portScanAlerts",
            data.portScanAlerts ?? 0
        );


        setText(
            "reportLogs",
            data.totalLogs ?? 0
        );


        setText(
            "reportAlerts",
            data.totalAlerts ?? 0
        );


        setText(
            "reportOpen",
            data.openAlerts ?? 0
        );


        setText(
            "reportResolved",
            data.resolvedAlerts ?? 0
        );


        setText(
            "threatSuspicious",
            data.suspiciousIpAlerts ?? 0
        );


        setText(
            "threatBrute",
            data.bruteForceAlerts ?? 0
        );


        setText(
            "threatPort",
            data.portScanAlerts ?? 0
        );


        setText(
            "alert-badge",
            data.openAlerts ?? 0
        );


        updateThreatChart(
            data
        );


    } catch (error) {

        console.error(
            "Dashboard loading error:",
            error
        );
    }
}


/* =========================================================
   UNAUTHORIZED ACCESS
   ========================================================= */

async function loadUnauthorizedAccessCount() {

    try {

        const response =
            await fetch(
                "/api/alerts/unauthorized-count"
            );


        if (!response.ok) {

            throw new Error(
                "Failed to fetch unauthorized count"
            );
        }


        const count =
            await response.json();


        unauthorizedAccessCount =
            Number(count) || 0;


        setText(
            "unauthorizedAccessAlerts",
            unauthorizedAccessCount
        );


        updateThreatChart({
            bruteForceAlerts:
                getNumericValue(
                    "bruteForceAlerts"
                ),

            suspiciousIpAlerts:
                getNumericValue(
                    "suspiciousIpAlerts"
                ),

            portScanAlerts:
                getNumericValue(
                    "portScanAlerts"
                ),

            unauthorizedAccessAlerts:
            unauthorizedAccessCount
        });


    } catch (error) {

        console.error(
            "Unauthorized count error:",
            error
        );
    }
}


/* =========================================================
   ALERTS
   ========================================================= */

async function loadAlerts() {

    try {

        const sourceIp =
            getValue("sourceIp");


        const severity =
            getValue("severity");


        const status =
            getValue("status");


        const alertType =
            getValue("alertType");


        const params =
            new URLSearchParams();


        if (sourceIp) {

            params.append(
                "sourceIp",
                sourceIp
            );
        }


        if (severity) {

            params.append(
                "severity",
                severity
            );
        }


        if (status) {

            params.append(
                "status",
                status
            );
        }


        if (alertType) {

            params.append(
                "alertType",
                alertType
            );
        }


        params.append(
            "page",
            currentPage
        );


        params.append(
            "size",
            pageSize
        );


        params.append(
            "sortBy",
            "timestamp"
        );


        params.append(
            "direction",
            "desc"
        );


        const response =
            await fetch(
                `/api/alerts/search?${params.toString()}`
            );


        if (!response.ok) {

            throw new Error(
                "Failed to fetch alerts"
            );
        }


        const data =
            await response.json();


        const alerts =
            data.content || [];


        latestAlerts =
            alerts;


        renderAlertsTable(
            alerts
        );


        applyRolePermissions();


        renderDashboardAlerts(
            alerts.slice(0, 6)
        );


        updatePagination(
            data
        );


    } catch (error) {

        console.error(
            "Alert loading error:",
            error
        );
    }
}


/* =========================================================
   ALERT TABLE
   ========================================================= */

function renderAlertsTable(alerts) {

    const tableBody =
        document.getElementById(
            "alertsTableBody"
        );


    if (!tableBody) {

        return;
    }


    tableBody.innerHTML = "";


    if (!alerts || alerts.length === 0) {

        tableBody.innerHTML = `
            <tr>
                <td
                    colspan="8"
                    class="empty-state">

                    No security alerts found.

                </td>
            </tr>
        `;

        return;
    }


    alerts.forEach(alert => {

        const row =
            document.createElement(
                "tr"
            );


        const riskScore =
            Number(
                alert.riskScore
            ) || 0;


        if (riskScore >= 100) {

            row.classList.add(
                "risk-row-critical"
            );

        } else if (riskScore >= 75) {

            row.classList.add(
                "risk-row-high"
            );

        } else if (riskScore >= 50) {

            row.classList.add(
                "risk-row-medium"
            );

        } else if (riskScore >= 25) {

            row.classList.add(
                "risk-row-low"
            );
        }


        const riskLabel =
            riskScore >= 100
                ? "CRITICAL"
                : riskScore >= 75
                    ? "HIGH"
                    : riskScore >= 50
                        ? "MEDIUM"
                        : riskScore >= 25
                            ? "LOW"
                            : "-";


        const riskDescription =
            riskScore >= 100
                ? "Critical Risk"
                : riskScore >= 75
                    ? "High Risk"
                    : riskScore >= 50
                        ? "Moderate Risk"
                        : riskScore >= 25
                            ? "Low Risk"
                            : "No Risk";


        row.innerHTML = `

            <td>
                ${escapeHtml(alert.id)}
            </td>

            <td>
                ${formatAlertType(
            alert.alertType
        )}
            </td>

            <td>
                ${escapeHtml(
            alert.sourceIp
        )}
            </td>

            <td>
                ${severityBadge(
            alert.severity
        )}
            </td>

            <td>

                <div class="risk-container">

                    <div class="risk-top">

                        <span
                            class="risk-score risk-${riskScore}">

                            ${escapeHtml(
            riskScore
        )}

                        </span>

                        <span
                            class="risk-label ${riskLabel.toLowerCase()}">

                            ${riskLabel}

                        </span>

                    </div>


                    <div class="risk-bar">

                        <div
                            class="risk-bar-fill risk-${riskScore}"
                            style="width:${Math.min(
            riskScore,
            100
        )}%;">
                        </div>

                    </div>


                    <div class="risk-description">

                        ${riskDescription}

                    </div>

                </div>

            </td>

            <td>
                ${statusBadge(
            alert.status
        )}
            </td>

            <td>
                ${formatTimestamp(
            alert.timestamp
        )}
            </td>

            <td>

                ${
            alert.status === "OPEN"

                ?

                `
                            <button
                                class="resolve-btn"
                                onclick="resolveAlert(${alert.id})">

                                Resolve

                            </button>
                        `

                :

                `
                            <button
                                class="details-btn"
                                onclick="showAlertDetailsById(${alert.id})">

                                Details

                            </button>
                        `
        }


                <button
                    class="compare-btn"
                    onclick="openCodeCompare(${alert.id})">

                    Compare

                </button>

                
                <button
                    class="ai-analyze-btn"
                    onclick="openAiAnalysis(${alert.id})">

                    AI Analyze

                </button>
            </td>
        `;


        tableBody.appendChild(
            row
        );

    });
}


/* =========================================================
   DASHBOARD ALERT TABLE
   ========================================================= */

function renderDashboardAlerts(alerts) {

    const tableBody =
        document.getElementById(
            "dashboardAlertsBody"
        );


    if (!tableBody) {

        return;
    }


    tableBody.innerHTML = "";


    if (!alerts || !alerts.length) {

        tableBody.innerHTML = `
            <tr>
                <td
                    colspan="7"
                    style="text-align:center;padding:30px">

                    No recent alerts

                </td>
            </tr>
        `;

        return;
    }


    alerts.forEach(alert => {

        const row =
            document.createElement(
                "tr"
            );


        row.innerHTML = `

            <td>
                ${escapeHtml(alert.id)}
            </td>

            <td>
                ${formatAlertType(
            alert.alertType
        )}
            </td>

            <td>
                ${escapeHtml(
            alert.sourceIp
        )}
            </td>

            <td>
                ${severityBadge(
            alert.severity
        )}
            </td>

            <td>

                <span class="risk-score">

                    ${escapeHtml(
            alert.riskScore ?? "-"
        )}

                </span>

            </td>

            <td>
                ${statusBadge(
            alert.status
        )}
            </td>

            <td>
                ${formatTimestamp(
            alert.timestamp
        )}
            </td>

        `;


        tableBody.appendChild(
            row
        );
    });
}


/* =========================================================
   RESOLVE ALERT
   ========================================================= */

async function resolveAlert(alertId) {

    const role =
        getCurrentUserRole();


    if (role === "VIEWER") {

        alert(
            "Viewer users cannot resolve alerts."
        );

        return;
    }


    const confirmed =
        confirm(
            "Are you sure you want to resolve this alert?"
        );


    if (!confirmed) {

        return;
    }


    try {

        const response =
            await fetch(
                `/api/alerts/${alertId}/status?status=RESOLVED`,
                {
                    method: "PATCH"
                }
            );


        if (!response.ok) {

            throw new Error(
                "Failed to resolve alert"
            );
        }


        await refreshAll();


    } catch (error) {

        console.error(
            "Resolve alert error:",
            error
        );


        alert(
            "Failed to resolve alert."
        );
    }
}


/* =========================================================
   FILTERS
   ========================================================= */

function applyFilters() {

    currentPage = 0;

    loadAlerts();
}


function applyEventFilters() {

    currentPage = 0;

    loadEventLog();
}


/* =========================================================
   EVENT LOG
   ========================================================= */

async function loadEventLog() {

    try {

        const sourceIp =
            getValue(
                "eventSourceIp"
            );


        const severity =
            getValue(
                "eventSeverity"
            );


        const params =
            new URLSearchParams();


        if (sourceIp) {

            params.append(
                "sourceIp",
                sourceIp
            );
        }


        if (severity) {

            params.append(
                "severity",
                severity
            );
        }


        params.append(
            "page",
            currentPage
        );


        params.append(
            "size",
            pageSize
        );


        params.append(
            "sortBy",
            "timestamp"
        );


        params.append(
            "direction",
            "desc"
        );


        const response =
            await fetch(
                `/api/alerts/search?${params.toString()}`
            );


        if (!response.ok) {

            throw new Error(
                "Failed to load events"
            );
        }


        const data =
            await response.json();


        const tableBody =
            document.getElementById(
                "eventTableBody"
            );


        if (!tableBody) {

            return;
        }


        tableBody.innerHTML = "";


        const events =
            data.content || [];


        if (!events.length) {

            tableBody.innerHTML = `
                <tr>
                    <td
                        colspan="7"
                        style="text-align:center;padding:30px">

                        No events found.

                    </td>
                </tr>
            `;

            return;
        }


        events.forEach(event => {

            const row =
                document.createElement(
                    "tr"
                );


            row.innerHTML = `

                <td>
                    ${escapeHtml(event.id)}
                </td>

                <td>
                    ${formatAlertType(
                event.alertType
            )}
                </td>

                <td>
                    ${escapeHtml(
                event.sourceIp
            )}
                </td>

                <td>
                    ${severityBadge(
                event.severity
            )}
                </td>

                <td>
                    ${escapeHtml(
                event.riskScore ?? "-"
            )}
                </td>

                <td>
                    ${statusBadge(
                event.status
            )}
                </td>

                <td>
                    ${formatTimestamp(
                event.timestamp
            )}
                </td>

            `;


            tableBody.appendChild(
                row
            );
        });


    } catch (error) {

        console.error(
            "Event log error:",
            error
        );
    }
}


/* =========================================================
   PAGINATION
   ========================================================= */

function updatePagination(data) {

    const pageInfo =
        document.getElementById(
            "pageInfo"
        );


    const previousButton =
        document.getElementById(
            "previousButton"
        );


    const nextButton =
        document.getElementById(
            "nextButton"
        );


    if (pageInfo) {

        pageInfo.textContent =
            `Page ${
                (data.number ?? 0) + 1
            } of ${
                data.totalPages ?? 1
            }`;
    }


    if (previousButton) {

        previousButton.disabled =
            data.first === true;
    }


    if (nextButton) {

        nextButton.disabled =
            data.last === true;
    }
}


function previousPage() {

    if (currentPage > 0) {

        currentPage--;

        loadAlerts();
    }
}


function nextPage() {

    currentPage++;

    loadAlerts();
}


/* =========================================================
   NAVIGATION
   ========================================================= */

function setupNavigation() {

    const navItems =
        document.querySelectorAll(
            ".nav-item"
        );


    navItems.forEach(item => {

        item.addEventListener(
            "click",
            () => {

                const view =
                    item.dataset.view;


                showView(
                    view
                );
            }
        );
    });
}


/* =========================================================
   CODE COMPARE
   ========================================================= */

function openCodeCompare(alertId) {

    const alertData =
        latestAlerts.find(
            alert =>
                String(alert.id) ===
                String(alertId)
        );


    if (!alertData) {

        console.error(
            "Alert not found in latestAlerts:",
            alertId
        );


        return;
    }


    selectedCompareAlert =
        alertData;


    console.log(
        "Selected compare alert:",
        selectedCompareAlert
    );


    showView(
        "code-compare"
    );
}


/* =========================================================
   LOAD CODE COMPARE
   ========================================================= */

async function loadCodeCompare() {

    if (!selectedCompareAlert) {

        console.error(
            "No alert selected for comparison"
        );

        return;
    }


    let alert =
        selectedCompareAlert;


    /*
     * If code evidence is not included in the
     * paginated alert response, try loading
     * the complete alert by ID.
     */

    if (
        !alert.codeEvidence &&
        alert.id
    ) {

        try {

            const response =
                await fetch(
                    `/api/alerts/${alert.id}`
                );


            if (response.ok) {

                const fullAlert =
                    await response.json();


                if (fullAlert) {

                    alert =
                        fullAlert;

                    selectedCompareAlert =
                        fullAlert;
                }
            }

        } catch (error) {

            console.warn(
                "Could not fetch full alert:",
                error
            );
        }
    }


    /* -----------------------------------------
       Selected Alert Information
       ----------------------------------------- */

    setText(
        "compareAlertId",
        alert.id ?? "-"
    );


    setText(
        "compareAlertType",
        alert.alertType ?? "-"
    );


    setText(
        "compareSourceIp",
        alert.sourceIp ?? "-"
    );


    setText(
        "compareSeverity",
        alert.severity ?? "-"
    );


    /* -----------------------------------------
       Code Evidence
       ----------------------------------------- */

    const codeEvidence =
        alert.codeEvidence || null;


    const originalCode =
        codeEvidence?.originalCode
        ?? alert.originalCode
        ?? null;


    const suspiciousCode =
        codeEvidence?.suspiciousCode
        ?? alert.suspiciousCode
        ?? null;


    /* -----------------------------------------
       Evidence Metadata
       ----------------------------------------- */

    setText(
        "compareFilePath",
        codeEvidence?.filePath ?? "-"
    );


    setText(
        "compareLanguage",
        codeEvidence?.language ?? "-"
    );


    setText(
        "compareEvidenceSource",
        codeEvidence?.evidenceSource ?? "-"
    );


    setText(
        "compareHashBefore",
        codeEvidence?.hashBefore ?? "-"
    );


    setText(
        "compareHashAfter",
        codeEvidence?.hashAfter ?? "-"
    );


    /* -----------------------------------------
       Reset Integrity Status
       ----------------------------------------- */

    resetIntegrityStatus();


    /* -----------------------------------------
       Integrity Verification
       ----------------------------------------- */

    await updateIntegrityStatus(
        codeEvidence
    );


    /* -----------------------------------------
       Investigation Summary
       ----------------------------------------- */

    renderInvestigationSummary(
        alert,
        codeEvidence
    );


    /* -----------------------------------------
       Render Code Difference
       ----------------------------------------- */

    renderCodeDiff(
        originalCode,
        suspiciousCode
    );
}


/* =========================================================
   RESET INTEGRITY STATUS
   ========================================================= */

function resetIntegrityStatus() {

    const integrityStatus =
        document.getElementById(
            "compareIntegrityStatus"
        );


    if (!integrityStatus) {

        return;
    }


    integrityStatus.textContent =
        "VERIFYING...";


    integrityStatus.className =
        "integrity-unknown";
}


/* =========================================================
   HASH INTEGRITY STATUS
   ========================================================= */

async function updateIntegrityStatus(
    codeEvidence
) {

    const integrityStatus =
        document.getElementById(
            "compareIntegrityStatus"
        );


    if (!integrityStatus) {

        return;
    }


    /* -----------------------------------------
       No CodeEvidence
       ----------------------------------------- */

    if (
        !codeEvidence ||
        !codeEvidence.id
    ) {

        integrityStatus.textContent =
            "NOT AVAILABLE";


        integrityStatus.className =
            "integrity-unknown";


        return;
    }


    /* -----------------------------------------
       Hashes are missing
       ----------------------------------------- */

    if (
        !codeEvidence.hashBefore ||
        !codeEvidence.hashAfter
    ) {

        integrityStatus.textContent =
            "HASH NOT AVAILABLE";


        integrityStatus.className =
            "integrity-unknown";


        return;
    }


    integrityStatus.textContent =
        "VERIFYING...";


    integrityStatus.className =
        "integrity-unknown";


    try {

        const response =
            await fetch(
                `/api/code-evidence/${codeEvidence.id}/verify`
            );


        if (!response.ok) {

            throw new Error(
                "Integrity verification failed"
            );
        }


        const result =
            (
                await response.text()
            ).trim();


        if (
            result ===
            "HASH_VERIFIED"
        ) {

            integrityStatus.textContent =
                "✓ HASH VERIFIED";


            integrityStatus.className =
                "integrity-verified";


        } else if (
            result ===
            "CODE_MODIFIED"
        ) {

            integrityStatus.textContent =
                "⚠ CODE MODIFIED";


            integrityStatus.className =
                "integrity-modified";


        } else {

            integrityStatus.textContent =
                "UNKNOWN STATUS";


            integrityStatus.className =
                "integrity-unknown";
        }


    } catch (error) {

        console.error(
            "Integrity verification error:",
            error
        );


        integrityStatus.textContent =
            "VERIFICATION FAILED";


        integrityStatus.className =
            "integrity-failed";
    }
}


/* =========================================================
   INVESTIGATION SUMMARY
   ========================================================= */

function renderInvestigationSummary(
    alert,
    codeEvidence
) {

    const detectionType =
        document.getElementById(
            "investigationDetectionType"
        );


    const riskLevel =
        document.getElementById(
            "investigationRiskLevel"
        );


    const evidenceStatus =
        document.getElementById(
            "investigationEvidenceStatus"
        );


    const file =
        document.getElementById(
            "investigationFile"
        );


    const analystNote =
        document.getElementById(
            "investigationAnalystNote"
        );


    /* -----------------------------------------
       Detection Type
       ----------------------------------------- */

    if (detectionType) {

        detectionType.textContent =
            alert?.alertType ?? "-";
    }


    /* -----------------------------------------
       Risk Level
       ----------------------------------------- */

    if (riskLevel) {

        riskLevel.textContent =
            alert?.severity ?? "-";
    }


    /* -----------------------------------------
       Evidence Status
       ----------------------------------------- */

    if (evidenceStatus) {

        if (codeEvidence) {

            evidenceStatus.textContent =
                "CODE EVIDENCE AVAILABLE";

        } else {

            evidenceStatus.textContent =
                "NO CODE EVIDENCE";
        }
    }


    /* -----------------------------------------
       File
       ----------------------------------------- */

    if (file) {

        file.textContent =
            codeEvidence?.filePath ?? "-";
    }


    /* -----------------------------------------
       Analyst Note
       ----------------------------------------- */

    if (analystNote) {

        let note =
            "No investigation summary available.";


        if (
            alert?.alertType ===
            "UNAUTHORIZED_ACCESS"
        ) {

            if (codeEvidence) {

                note =
                    "The detection engine identified " +
                    "an unauthorized access attempt. " +
                    "Associated code evidence is available " +
                    "for further investigation.";

            } else {

                note =
                    "The detection engine identified " +
                    "an unauthorized access attempt. " +
                    "No code evidence is currently associated " +
                    "with this alert.";
            }


        } else if (
            alert?.alertType ===
            "BRUTE_FORCE"
        ) {

            note =
                "Multiple authentication attempts " +
                "were detected from the associated " +
                "source. Review authentication activity " +
                "and related logs.";


        } else if (
            alert?.alertType ===
            "SUSPICIOUS_IP"
        ) {

            note =
                "The source IP was identified as " +
                "suspicious by the detection engine. " +
                "Review related network activity.";


        } else if (
            alert?.alertType ===
            "PORT_SCAN"
        ) {

            note =
                "Network scanning behaviour was detected. " +
                "Review destination ports and related " +
                "network events.";


        } else {

            note =
                "The selected alert requires further " +
                "investigation using the available " +
                "security evidence.";
        }


        analystNote.textContent =
            note;
    }
}


/* =========================================================
   CODE DIFF
   ========================================================= */

function renderCodeDiff(
    original,
    suspicious
) {

    const originalCode =
        document.getElementById(
            "originalCode"
        );


    const suspiciousCode =
        document.getElementById(
            "suspiciousCode"
        );


    const addedLinesCount =
        document.getElementById(
            "addedLinesCount"
        );


    const removedLinesCount =
        document.getElementById(
            "removedLinesCount"
        );


    const modifiedLinesCount =
        document.getElementById(
            "modifiedLinesCount"
        );


    if (
        !originalCode ||
        !suspiciousCode
    ) {

        console.error(
            "Code comparison containers not found."
        );


        return;
    }


    const originalText =
        normalizeCode(
            original
        );


    const suspiciousText =
        normalizeCode(
            suspicious
        );


    /* -----------------------------------------
       Empty code
       ----------------------------------------- */

    if (
        !originalText &&
        !suspiciousText
    ) {

        originalCode.innerHTML = `
            <div class="code-empty">
                No original code available.
            </div>
        `;


        suspiciousCode.innerHTML = `
            <div class="code-empty">
                No suspicious code available.
            </div>
        `;


        setText(
            "addedLinesCount",
            0
        );


        setText(
            "removedLinesCount",
            0
        );


        setText(
            "modifiedLinesCount",
            0
        );


        return;
    }


    const originalLines =
        originalText
            ? originalText.split("\n")
            : [];


    const suspiciousLines =
        suspiciousText
            ? suspiciousText.split("\n")
            : [];


    let added = 0;

    let removed = 0;

    let modified = 0;


    const maxLines =
        Math.max(
            originalLines.length,
            suspiciousLines.length
        );


    let originalHtml = "";

    let suspiciousHtml = "";


    for (
        let i = 0;
        i < maxLines;
        i++
    ) {

        const originalLine =
            originalLines[i];


        const suspiciousLine =
            suspiciousLines[i];


        /* -----------------------------------------
           Both lines exist
           ----------------------------------------- */

        if (
            originalLine !== undefined &&
            suspiciousLine !== undefined
        ) {

            if (
                originalLine ===
                suspiciousLine
            ) {

                originalHtml +=
                    createCodeLine(
                        i + 1,
                        originalLine,
                        ""
                    );


                suspiciousHtml +=
                    createCodeLine(
                        i + 1,
                        suspiciousLine,
                        ""
                    );


            } else {

                originalHtml +=
                    createCodeLine(
                        i + 1,
                        originalLine,
                        "code-removed-line"
                    );


                suspiciousHtml +=
                    createCodeLine(
                        i + 1,
                        suspiciousLine,
                        "code-added-line"
                    );


                modified++;
            }


        }


        /* -----------------------------------------
           Only original exists
           ----------------------------------------- */

        else if (
            originalLine !== undefined
        ) {

            originalHtml +=
                createCodeLine(
                    i + 1,
                    originalLine,
                    "code-removed-line"
                );


            suspiciousHtml +=
                createCodeLine(
                    i + 1,
                    "",
                    ""
                );


            removed++;


        }


        /* -----------------------------------------
           Only suspicious exists
           ----------------------------------------- */

        else if (
            suspiciousLine !== undefined
        ) {

            originalHtml +=
                createCodeLine(
                    i + 1,
                    "",
                    ""
                );


            suspiciousHtml +=
                createCodeLine(
                    i + 1,
                    suspiciousLine,
                    "code-added-line"
                );


            added++;
        }
    }


    originalCode.innerHTML =
        originalHtml;


    suspiciousCode.innerHTML =
        suspiciousHtml;


    if (addedLinesCount) {

        addedLinesCount.textContent =
            added;
    }


    if (removedLinesCount) {

        removedLinesCount.textContent =
            removed;
    }


    if (modifiedLinesCount) {

        modifiedLinesCount.textContent =
            modified;
    }
}


/* =========================================================
   NORMALIZE CODE
   ========================================================= */

function normalizeCode(code) {

    if (
        code === null ||
        code === undefined
    ) {

        return "";
    }


    return String(code)
        .replace(/\r\n/g, "\n")
        .replace(/\r/g, "\n");
}


/* =========================================================
   CREATE CODE LINE
   ========================================================= */

function createCodeLine(
    lineNumber,
    content,
    cssClass
) {

    return `
        <div class="code-line ${cssClass}">

            <span class="line-number">
                ${lineNumber}
            </span>

            <span class="line-content">
                ${escapeHtml(
        content || ""
    )}
            </span>

        </div>
    `;
}


/* =========================================================
   OPTIONAL LINE NUMBER HELPER
   ========================================================= */

function addLineNumbers(code) {

    const normalized =
        normalizeCode(code);


    const lines =
        normalized.split("\n");


    return lines
        .map(
            (line, index) =>
                createCodeLine(
                    index + 1,
                    line,
                    ""
                )
        )
        .join("");
}


/* =========================================================
   VIEW MANAGEMENT
   ========================================================= */

function showView(view) {

    currentView =
        view;


    document
        .querySelectorAll(".nav-item")
        .forEach(item => {

            item.classList.toggle(
                "active",
                item.dataset.view === view
            );
        });


    document
        .querySelectorAll(".view")
        .forEach(section => {

            section.classList.remove(
                "active-view"
            );
        });


    const selectedView =
        document.getElementById(
            `${view}-view`
        );


    if (selectedView) {

        selectedView.classList.add(
            "active-view"
        );
    }


    const currentViewElement =
        document.getElementById(
            "current-view"
        );


    if (currentViewElement) {

        currentViewElement.textContent =
            view.toUpperCase();
    }


    if (view === "events") {

        loadEventLog();
    }


    if (view === "alerts") {

        loadAlerts();
    }


    if (view === "users") {

        const role =
            getCurrentUserRole();


        if (role === "ADMIN") {

            loadUsers();
        }
    }


    if (view === "audit") {

        const role =
            getCurrentUserRole();


        if (role === "ADMIN") {

            loadAuditLogs();
        }
    }


    if (view === "code-compare") {

        loadCodeCompare();
    }
}


/* =========================================================
   CHART
   ========================================================= */

function updateThreatChart(data) {

    const canvas =
        document.getElementById(
            "threatChart"
        );


    if (!canvas) {

        return;
    }


    const chartData = {

        labels: [
            "Brute Force",
            "Suspicious IP",
            "Port Scan",
            "Unauthorized"
        ],


        datasets: [

            {

                label: "Alerts",


                data: [

                    data?.bruteForceAlerts ?? 0,

                    data?.suspiciousIpAlerts ?? 0,

                    data?.portScanAlerts ?? 0,

                    data?.unauthorizedAccessAlerts ??
                    unauthorizedAccessCount ??
                    0

                ],


                backgroundColor: [

                    "rgba(255,59,92,.7)",

                    "rgba(255,122,48,.7)",

                    "rgba(245,197,66,.7)",

                    "rgba(167,139,250,.7)"

                ],


                borderColor: [

                    "#ff3b5c",

                    "#ff7a30",

                    "#f5c542",

                    "#a78bfa"

                ],


                borderWidth: 1,

                borderRadius: 5
            }

        ]
    };


    if (threatChart) {

        threatChart.data =
            chartData;


        threatChart.update();


        return;
    }


    if (
        typeof Chart ===
        "undefined"
    ) {

        console.error(
            "Chart.js is not loaded."
        );

        return;
    }


    threatChart =
        new Chart(
            canvas,
            {

                type: "bar",


                data: chartData,


                options: {

                    responsive: true,

                    maintainAspectRatio: false,


                    plugins: {

                        legend: {

                            display: false
                        }
                    },


                    scales: {

                        x: {

                            grid: {

                                color:
                                    "rgba(26,45,64,.45)"
                            },


                            ticks: {

                                color:
                                    "#7ca0be",


                                font: {

                                    size: 10
                                }
                            }
                        },


                        y: {

                            beginAtZero: true,


                            grid: {

                                color:
                                    "rgba(26,45,64,.45)"
                            },


                            ticks: {

                                color:
                                    "#4a6a85",


                                font: {

                                    size: 9
                                }
                            }
                        }
                    }
                }
            }
        );
}




async function showAlertDetailsById(alertId) {

    try {

        // First try to find the alert
        // from the alerts already loaded
        let alert =
            latestAlerts.find(
                a => String(a.id) === String(alertId)
            );


        // If alert is not available locally,
        // fetch it from backend
        if (!alert) {

            const response =
                await fetch(
                    `/api/alerts/${alertId}`
                );


            if (!response.ok) {

                throw new Error(
                    "Failed to load alert details"
                );
            }


            alert =
                await response.json();
        }


        // Make sure alert exists
        if (!alert) {

            console.error(
                "Alert not found:",
                alertId
            );

            return;
        }


        // Open the existing details modal
        showAlertDetails(alert);


    } catch (error) {

        console.error(
            "Error loading alert details:",
            error
        );

        alert(
            "Unable to load alert details."
        );
    }
}


function showAlertDetails(alert) {


    console.log("ALERT DETAILS OBJECT:", alert);
    console.log("CODE EVIDENCE:", alert.codeEvidence);
    console.log("ORIGINAL CODE:", alert.originalCode);
    console.log("SUSPICIOUS CODE:", alert.suspiciousCode);

    const modal =
        document.getElementById(
            "alertModal"
        );

    const modalBody =
        document.getElementById(
            "modalBody"
        );

    if (!modal || !modalBody) {
        return;
    }


    // ================= CODE EVIDENCE =================

    const codeEvidence =
        alert.codeEvidence || null;


    const hasCodeEvidence =
        codeEvidence &&
        (
            codeEvidence.id ||
            codeEvidence.originalCode ||
            codeEvidence.suspiciousCode
        );


    // ================= INTEGRITY STATUS =================

    let integrityText =
        "NOT AVAILABLE";

    let integrityClass =
        "integrity-not-available";


    if (
        codeEvidence &&
        codeEvidence.hashBefore &&
        codeEvidence.hashAfter
    ) {

        integrityText =
            "VERIFICATION AVAILABLE";

        integrityClass =
            "integrity-pending";
    }


    // ================= EVIDENCE HTML =================

    let evidenceHtml = "";


    if (hasCodeEvidence) {

        evidenceHtml = `

<div class="investigation-section">

    <div class="section-title">
    SECURITY EVIDENCE
</div>


<div class="detail-grid">

    <div class="detail-item">

        <div class="detail-label">
            FILE PATH
        </div>

        <div class="detail-value">
            ${escapeHtml(
            codeEvidence.filePath || "-"
        )}
        </div>

    </div>


    <div class="detail-item">

        <div class="detail-label">
            LANGUAGE
        </div>

        <div class="detail-value">
            ${escapeHtml(
            codeEvidence.language || "-"
        )}
        </div>

    </div>


    <div class="detail-item">

        <div class="detail-label">
            EVIDENCE SOURCE
        </div>

        <div class="detail-value">
            ${escapeHtml(
            codeEvidence.evidenceSource || "-"
        )}
        </div>

    </div>


    <div class="detail-item">

        <div class="detail-label">
            INTEGRITY
        </div>

        <div
            class="detail-value ${integrityClass}"
        >
            ${integrityText}
        </div>

    </div>


    <div class="detail-item">

        <div class="detail-label">
            HASH BEFORE
        </div>

        <div class="detail-value hash-value">
            ${escapeHtml(
            codeEvidence.hashBefore || "-"
        )}
        </div>

    </div>


    <div class="detail-item">

        <div class="detail-label">
            HASH AFTER
        </div>

        <div class="detail-value hash-value">
            ${escapeHtml(
            codeEvidence.hashAfter || "-"
        )}
        </div>

    </div>

</div>

</div>
`;

    } else {

        evidenceHtml = `

<div class="investigation-section">

    <div class="section-title">
    SECURITY EVIDENCE
</div>

<div class="empty-state">
    No code evidence available
    for this alert.
</div>

</div>

`;
    }


    // ================= ACTION BUTTONS =================

    const currentUserRole =
        getCurrentUserRole();


    let actionButtons = "";


    if (
        hasCodeEvidence ||
        alert.originalCode ||
        alert.suspiciousCode
    ) {

        actionButtons += `

<button
type="button"
class="btn btn-secondary"
id="modalCompareBtn"
    >
    Compare Code
</button>

    `;
    }


    if (
        alert.status &&
        alert.status.toUpperCase() === "OPEN" &&
        currentUserRole !== "VIEWER"
    ) {

        actionButtons += `

<button
type="button"
class="btn btn-primary"
id="modalResolveBtn"
    >
    Resolve Alert
</button>

    `;
    }


    // ================= MODAL CONTENT =================

    modalBody.innerHTML = `

<div class="detail-grid">

    <div class="detail-item">

    <div class="detail-label">
    ALERT ID
</div>

<div class="detail-value">
    ${escapeHtml(
    alert.id
)}
</div>

</div>


<div class="detail-item">

    <div class="detail-label">
        ALERT TYPE
    </div>

    <div class="detail-value">
        ${formatAlertType(
        alert.alertType
    )}
    </div>

</div>


<div class="detail-item">

    <div class="detail-label">
        SOURCE IP
    </div>

    <div class="detail-value">
        ${escapeHtml(
        alert.sourceIp || "-"
    )}
    </div>

</div>


<div class="detail-item">

    <div class="detail-label">
        SEVERITY
    </div>

    <div class="detail-value">
        ${severityBadge(
        alert.severity
    )}
    </div>

</div>


<div class="detail-item">

    <div class="detail-label">
        RISK SCORE
    </div>

    <div class="detail-value">
        ${escapeHtml(
        alert.riskScore ?? "-"
    )}
    </div>

</div>


<div class="detail-item">

    <div class="detail-label">
        STATUS
    </div>

    <div class="detail-value">
        ${statusBadge(
        alert.status
    )}
    </div>

</div>


<div class="detail-item">

    <div class="detail-label">
        TIMESTAMP
    </div>

    <div class="detail-value">
        ${formatTimestamp(
        alert.timestamp
    )}
    </div>

</div>

</div>


${evidenceHtml}


${
    actionButtons
        ? `
                    <div class="modal-actions">
                        ${actionButtons}
                    </div>
                  `
        : ""
}

`;


    // ================= COMPARE BUTTON =================

    const compareButton =
        document.getElementById(
            "modalCompareBtn"
        );


    if (compareButton) {

        compareButton.addEventListener(
            "click",
            function () {

                closeModal();

                openCodeCompare(
                    alert.id
                );

            }
        );
    }


    // ================= RESOLVE BUTTON =================

    const resolveButton =
        document.getElementById(
            "modalResolveBtn"
        );


    if (resolveButton) {

        resolveButton.addEventListener(
            "click",
            async function () {

                await resolveAlert(
                    alert.id
                );

                closeModal();

            }
        );
    }


    // ================= SHOW MODAL =================

    modal.classList.add(
        "show"
    );


    // ================= VERIFY CODE INTEGRITY =================

    if (
        codeEvidence &&
        codeEvidence.id
    ) {

        updateModalIntegrityStatus(
            codeEvidence.id
        );

    }


}


async function updateModalIntegrityStatus(
    evidenceId
) {

    const integrityElements =
        document.querySelectorAll(
            ".integrity-pending"
        );


    if (
        !integrityElements ||
        integrityElements.length === 0
    ) {

        return;
    }


    integrityElements.forEach(
        element => {

            element.textContent =
                "VERIFYING...";

        }
    );


    try {

        const response =
            await fetch(
                `/api/code-evidence/${evidenceId}/verify`
);


if (!response.ok) {

    throw new Error(
        "Integrity verification failed"
    );

}


const result =
    await response.text();


integrityElements.forEach(
    element => {

        // Reset previous classes
        element.className =
            "detail-value";


        if (
            result ===
            "HASH_VERIFIED"
        ) {

            element.classList.add(
                "integrity-verified"
            );

            element.textContent =
                "VERIFIED";

        }

        else if (
            result ===
            "CODE_MODIFIED"
        ) {

            element.classList.add(
                "integrity-modified"
            );

            element.textContent =
                "MODIFIED";

        }

        else {

            element.classList.add(
                "integrity-failed"
            );

            element.textContent =
                result || "FAILED";

        }

    }
);


} catch (error) {

    console.error(
        "Integrity verification error:",
        error
    );


    integrityElements.forEach(
        element => {

            element.className =
                "detail-value integrity-failed";

            element.textContent =
                "VERIFICATION FAILED";

        }
    );

}
}


function closeModal() {

    const modal =
        document.getElementById(
            "alertModal"
        );


    if (modal) {

        modal.classList.remove(
            "show"
        );
    }
}



/* =========================================================
   BADGES
   ========================================================= */

function severityBadge(severity) {

    const value =
        String(
            severity || "UNKNOWN"
        ).toLowerCase();


    return `
        <span
            class="severity-badge severity-${escapeHtml(value)}">

            ${escapeHtml(
        String(
            severity ||
            "UNKNOWN"
        )
    )}

        </span>
    `;
}


function statusBadge(status) {

    const value =
        String(
            status || "UNKNOWN"
        ).toLowerCase();


    return `
        <span
            class="status-badge status-${escapeHtml(value)}">

            ${escapeHtml(
        String(
            status ||
            "UNKNOWN"
        )
    )}

        </span>
    `;
}


/* =========================================================
   FORMAT ALERT TYPE
   ========================================================= */

function formatAlertType(type) {

    if (!type) {

        return "-";
    }


    return escapeHtml(
        String(type)
            .replaceAll(
                "_",
                " "
            )
    );
}


/* =========================================================
   TIMESTAMP
   ========================================================= */

function formatTimestamp(timestamp) {

    if (!timestamp) {

        return "-";
    }


    const date =
        new Date(timestamp);


    if (
        Number.isNaN(
            date.getTime()
        )
    ) {

        return escapeHtml(
            timestamp
        );
    }


    return date.toLocaleString();
}


/* =========================================================
   LAST UPDATED
   ========================================================= */

function updateLastUpdated() {

    const element =
        document.getElementById(
            "lastUpdated"
        );


    if (!element) {

        return;
    }


    element.textContent =
        new Date()
            .toLocaleTimeString();
}


/* =========================================================
   HELPER FUNCTIONS
   ========================================================= */

function setText(
    id,
    value
) {

    const element =
        document.getElementById(
            id
        );


    if (element) {

        element.textContent =
            value ?? "";
    }
}


function getValue(id) {

    const element =
        document.getElementById(
            id
        );


    return element
        ? element.value.trim()
        : "";
}


function getNumericValue(id) {

    const element =
        document.getElementById(
            id
        );


    if (!element) {

        return 0;
    }


    return Number(
        element.textContent
    ) || 0;
}


/* =========================================================
   SECURITY
   ========================================================= */

function escapeHtml(value) {

    if (
        value === null ||
        value === undefined
    ) {

        return "";
    }


    return String(value)

        .replaceAll(
            "&",
            "&amp;"
        )

        .replaceAll(
            "<",
            "&lt;"
        )

        .replaceAll(
            ">",
            "&gt;"
        )

        .replaceAll(
            '"',
            "&quot;"
        )

        .replaceAll(
            "'",
            "&#039;"
        );
}


/* =========================================================
   LOGOUT
   ========================================================= */

async function logoutUser() {

    try {

        const response =
            await fetch(
                "/api/auth/logout",
                {
                    method: "POST"
                }
            );


        if (response.ok) {

            localStorage.removeItem(
                "sentinelUser"
            );


            window.location.href =
                "/login";


            return;
        }


        alert(
            "Logout failed"
        );


    } catch (error) {

        console.error(
            "Logout error:",
            error
        );


        localStorage.removeItem(
            "sentinelUser"
        );


        window.location.href =
            "/login";
    }
}


/* =========================================================
   INITIALIZATION
   ========================================================= */

document.addEventListener(
    "DOMContentLoaded",
    async () => {

        const authenticated =
            await checkAuthentication();


        if (!authenticated) {

            return;
        }


        loadUserInformation();


        await initializeDashboard();


        setupNavigation();


        applyRolePermissions();


        const logoutButton =
            document.getElementById(
                "logoutBtn"
            );


        if (logoutButton) {

            logoutButton.addEventListener(
                "click",
                logoutUser
            );
        }
    }
);


/* =========================================================
   MODAL EVENTS
   ========================================================= */

window.addEventListener(
    "click",
    event => {

        const alertModal =
            document.getElementById(
                "alertModal"
            );


        if (
            alertModal &&
            event.target === alertModal
        ) {

            closeModal();
        }


        const auditModal =
            document.getElementById(
                "auditDetailsModal"
            );


        if (
            auditModal &&
            event.target === auditModal
        ) {

            closeAuditDetails();
        }
    }
);


document.addEventListener(
    "keydown",
    event => {

        if (event.key === "Escape") {

            closeModal();

            closeAuditDetails();
        }
    }
);


/* =========================================================
   AUTO REFRESH
   ========================================================= */

setInterval(
    async () => {

        console.log(
            "Auto-refreshing SENTINEL..."
        );


        await loadDashboard();

        await loadAlerts();

        await loadUnauthorizedAccessCount();

        updateLastUpdated();

    },
    30000
);

// =================================================
// SENTINEL AI DASHBOARD
// =================================================

let selectedAiLogId = null;


// =================================================
// OPEN AI ANALYSIS
// =================================================
function openAiAnalysis(logId) {

    selectedAiLogId = logId;

    currentView = "ai-analysis";

    document
        .querySelectorAll(".view")
        .forEach(view => {
            view.classList.remove("active-view");
        });

    const aiView =
        document.getElementById("ai-analysis-view");

    if (aiView) {

        aiView.classList.add("active-view");

    }

    resetAiDashboard();

    loadAiAnalysis();
}
// =================================================
// RESET AI DASHBOARD
// =================================================

function resetAiDashboard() {

    const ids = [
        "aiAlertId",
        "aiAlertType",
        "aiSeverity",
        "aiRiskScore",

        "xgboostStatus",
        "xgboostPrediction",
        "xgboostProbability",

        "lightgbmStatus",
        "lightgbmPrediction",
        "lightgbmProbability",

        "isolationStatus",
        "isolationPrediction",
        "isolationScore",

        "autoencoderStatus",
        "autoencoderPrediction",
        "autoencoderError",

        "gnnStatus",
        "gnnAttackChain",
        "gnnNodeCount",
        "gnnEdgeCount",

        "llmStatus",
        "llmSummary",
        "llmEvidence",
        "llmInference",
        "llmUnknown",
        "llmAttackChain",
        "llmRiskAssessment",
        "llmInvestigation",
        "llmConfidence"
    ];

    ids.forEach(id => {

        const element =
            document.getElementById(id);

        if (element) {
            element.textContent = "-";
        }

    });

    const gnnBody =
        document.getElementById("gnnNodesBody");

    if (gnnBody) {
        gnnBody.innerHTML = "";
    }
}


// =================================================
// LOAD AI ANALYSIS
// =================================================

async function loadAiAnalysis() {

    if (!selectedAiLogId) {

        console.error(
            "AI Analysis: No log ID selected."
        );

        return;
    }

    setAiLoadingState();

    try {

        const response =
            await fetch(
                `/api/ai/analyze/${selectedAiLogId}`,
                {
                    method: "POST",
                    headers: {
                        "Accept": "application/json"
                    }
                }
            );

        if (!response.ok) {

            throw new Error(
                `AI Service returned HTTP ${response.status}`
            );

        }

        const data =
            await response.json();

        console.log(
            "SENTINEL AI ANALYSIS:",
            data
        );

        renderAiAnalysis(data);

    } catch (error) {

        console.error(
            "AI Analysis Error:",
            error
        );

        showAiError(
            error.message
        );

    }
}


// =================================================
// LOADING STATE
// =================================================

function setAiLoadingState() {

    const statusIds = [
        "xgboostStatus",
        "lightgbmStatus",
        "isolationStatus",
        "autoencoderStatus",
        "gnnStatus",
        "llmStatus"
    ];

    statusIds.forEach(id => {

        const element =
            document.getElementById(id);

        if (element) {
            element.textContent = "ANALYZING...";
        }

    });
}


// =================================================
// RENDER AI ANALYSIS
// =================================================

function renderAiAnalysis(data) {

    // ---------------------------------------------
    // ALERT SUMMARY
    // ---------------------------------------------

    const llmResult =
        data.llm_security_analysis || {};

    setText(
        "aiAlertId",
        llmResult.alert_id ||
        selectedAiLogId ||
        "-"
    );

    setText(
        "aiAlertType",
        llmResult.alert_type ||
        "-"
    );

    setText(
        "aiSeverity",
        llmResult.severity ||
        "-"
    );

    setText(
        "aiRiskScore",
        llmResult.risk_score ?? "-"
    );


    // ---------------------------------------------
    // XGBOOST
    // ---------------------------------------------

    const xgboost =
        data.xgboost;

    if (xgboost) {

        setText(
            "xgboostStatus",
            xgboost.label || "-"
        );

        setText(
            "xgboostPrediction",
            xgboost.prediction ?? "-"
        );

        setText(
            "xgboostProbability",
            formatProbability(
                xgboost.attack_probability
            )
        );
    }


    // ---------------------------------------------
    // LIGHTGBM
    // ---------------------------------------------

    const lightgbm =
        data.lightgbm;

    if (lightgbm) {

        setText(
            "lightgbmStatus",
            lightgbm.label || "-"
        );

        setText(
            "lightgbmPrediction",
            lightgbm.prediction ?? "-"
        );

        setText(
            "lightgbmProbability",
            formatProbability(
                lightgbm.attack_probability
            )
        );
    }


    // ---------------------------------------------
    // ISOLATION FOREST
    // ---------------------------------------------

    const isolationForest =
        data.isolation_forest;

    if (isolationForest) {

        setText(
            "isolationStatus",
            isolationForest.label || "-"
        );

        setText(
            "isolationPrediction",
            isolationForest.label || "-"
        );

        setText(
            "isolationScore",
            isolationForest.anomaly_score ?? "-"
        );
    }


    // ---------------------------------------------
    // AUTOENCODER
    // ---------------------------------------------

    const autoencoder =
        data.autoencoder;

    if (autoencoder) {

        setText(
            "autoencoderStatus",
            autoencoder.label || "-"
        );

        setText(
            "autoencoderPrediction",
            autoencoder.label || "-"
        );

        setText(
            "autoencoderError",
            autoencoder.reconstruction_error ?? "-"
        );
    }


    // ---------------------------------------------
    // GNN
    // ---------------------------------------------

    const gnn =
        data.gnn;

    if (gnn) {

        setText(
            "gnnStatus",
            gnn.attack_chain_detected
                ? "ATTACK CHAIN DETECTED"
                : "NO ATTACK CHAIN"
        );

        setText(
            "gnnAttackChain",
            gnn.attack_chain_detected
                ? "DETECTED"
                : "NOT DETECTED"
        );

        setText(
            "gnnNodeCount",
            gnn.node_count ?? 0
        );

        setText(
            "gnnEdgeCount",
            gnn.edge_count ?? 0
        );

        renderGnnNodes(
            gnn.nodes || []
        );
    }


    // ---------------------------------------------
    // LLM
    // ---------------------------------------------

    const llmAnalysis =
        llmResult.analysis;

    if (llmAnalysis) {

        setText(
            "llmStatus",
            "ANALYSIS COMPLETE"
        );

        parseAndRenderLlmResponse(
            llmAnalysis.response
        );
    }
}

function parseAndRenderLlmResponse(response) {

    if (!response) {

        setText(
            "llmSummary",
            "-"
        );

        return;
    }


    const sections = {

        summary: "",

        evidence: "",

        inference: "",

        unknown: "",

        attackChain: "",

        riskAssessment: "",

        investigation: "",

        confidence: ""

    };


    const sectionMap = {

        "Summary":
            "summary",

        "Observed Evidence":
            "evidence",

        "Supported Inference":
            "inference",

        "Unknown / Not Provided":
            "unknown",

        "Attack Chain":
            "attackChain",

        "Risk Assessment":
            "riskAssessment",

        "Investigation Steps":
            "investigation",

        "Confidence":
            "confidence"

    };


    const lines =
        response.split("\n");


    let currentSection = null;


    lines.forEach(line => {

        const headingMatch =
            line.match(
                /^###\s+(.+?)\s*$/
            );


        if (headingMatch) {

            const heading =
                headingMatch[1].trim();

            currentSection =
                sectionMap[heading] || null;

            return;
        }


        if (
            currentSection &&
            line.trim()
        ) {

            sections[currentSection]
                += line.trim() + "\n";

        }

    });


    Object.keys(sections)
        .forEach(key => {

            sections[key] =
                sections[key]
                    .trim()
                    .replace(
                        /^-\s+/gm,
                        ""
                    );

        });


    setText(
        "llmSummary",
        sections.summary || "-"
    );

    setText(
        "llmEvidence",
        sections.evidence || "-"
    );

    setText(
        "llmInference",
        sections.inference || "-"
    );

    setText(
        "llmUnknown",
        sections.unknown || "-"
    );

    setText(
        "llmAttackChain",
        sections.attackChain || "-"
    );

    setText(
        "llmRiskAssessment",
        sections.riskAssessment || "-"
    );

    setText(
        "llmInvestigation",
        sections.investigation || "-"
    );

    setText(
        "llmConfidence",
        sections.confidence || "-"
    );
}


// =================================================
// RENDER GNN NODES
// =================================================

function renderGnnNodes(nodes) {

    const tbody =
        document.getElementById(
            "gnnNodesBody"
        );

    if (!tbody) {
        return;
    }

    tbody.innerHTML = "";

    if (!nodes.length) {

        tbody.innerHTML = `
            <tr>
                <td colspan="5">
                    No graph nodes available.
                </td>
            </tr>
        `;

        return;
    }

    nodes.forEach(node => {

        const row =
            document.createElement("tr");

        row.innerHTML = `
            <td>${escapeHtml(node.node_id)}</td>
            <td>${escapeHtml(node.node_type)}</td>
            <td>${escapeHtml(node.value)}</td>
            <td>${escapeHtml(node.label)}</td>
            <td>${formatProbability(node.attack_probability)}</td>
        `;

        tbody.appendChild(row);

    });
}


// =================================================
// RENDER LLM ANALYSIS
// =================================================

function renderLlmAnalysis(analysis) {

    if (!analysis) {
        return;
    }

    setText(
        "llmSummary",
        analysis.summary || "-"
    );

    setText(
        "llmEvidence",
        analysis.evidence || "-"
    );

    setText(
        "llmInference",
        analysis.supported_inference || "-"
    );

    setText(
        "llmUnknown",
        analysis.unknown_not_provided || "-"
    );

    setText(
        "llmAttackChain",
        analysis.attack_chain || "-"
    );

    setText(
        "llmRiskAssessment",
        analysis.risk_assessment || "-"
    );

    setText(
        "llmInvestigation",
        analysis.investigation_steps || "-"
    );

    setText(
        "llmConfidence",
        analysis.confidence || "-"
    );
}


// =================================================
// SHOW AI ERROR
// =================================================

function showAiError(message) {

    const statusIds = [
        "xgboostStatus",
        "lightgbmStatus",
        "isolationStatus",
        "autoencoderStatus",
        "gnnStatus",
        "llmStatus"
    ];

    statusIds.forEach(id => {

        const element =
            document.getElementById(id);

        if (element) {
            element.textContent = "ERROR";
        }

    });

    console.error(
        "SENTINEL AI Dashboard Error:",
        message
    );
}


// =================================================
// HELPER: SET TEXT
// =================================================

function setText(id, value) {

    const element =
        document.getElementById(id);

    if (element) {
        element.textContent = value;
    }
}


// =================================================
// HELPER: PROBABILITY
// =================================================

function formatProbability(value) {

    if (
        value === null ||
        value === undefined ||
        value === ""
    ) {
        return "-";
    }

    const number =
        Number(value);

    if (Number.isNaN(number)) {
        return "-";
    }

    return `${(number * 100).toFixed(2)}%`;
}


// =================================================
// HELPER: HTML ESCAPE
// =================================================

function escapeHtml(value) {

    if (
        value === null ||
        value === undefined
    ) {
        return "";
    }

    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}