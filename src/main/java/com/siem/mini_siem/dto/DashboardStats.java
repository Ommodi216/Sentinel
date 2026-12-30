package com.siem.mini_siem.dto;

public class DashboardStats {

    private long totalLogs;
    private long totalAlerts;
    private long openAlerts;
    private long resolvedAlerts;
    private long highSeverityAlerts;
    private long bruteForceAlerts;
    private long suspiciousIpAlerts;
    private long portScanAlerts;

    public DashboardStats() {
    }

    public long getTotalLogs() {
        return totalLogs;
    }

    public void setTotalLogs(long totalLogs) {
        this.totalLogs = totalLogs;
    }

    public long getTotalAlerts() {
        return totalAlerts;
    }

    public void setTotalAlerts(long totalAlerts) {
        this.totalAlerts = totalAlerts;
    }

    public long getOpenAlerts() {
        return openAlerts;
    }

    public void setOpenAlerts(long openAlerts) {
        this.openAlerts = openAlerts;
    }

    public long getResolvedAlerts() {
        return resolvedAlerts;
    }

    public void setResolvedAlerts(long resolvedAlerts) {
        this.resolvedAlerts = resolvedAlerts;
    }

    public long getHighSeverityAlerts() {
        return highSeverityAlerts;
    }

    public void setHighSeverityAlerts(long highSeverityAlerts) {
        this.highSeverityAlerts = highSeverityAlerts;
    }

    public long getBruteForceAlerts() {
        return bruteForceAlerts;
    }

    public void setBruteForceAlerts(long bruteForceAlerts) {
        this.bruteForceAlerts = bruteForceAlerts;
    }

    public long getSuspiciousIpAlerts() {
        return suspiciousIpAlerts;
    }

    public void setSuspiciousIpAlerts(long suspiciousIpAlerts) {
        this.suspiciousIpAlerts = suspiciousIpAlerts;
    }

    public long getPortScanAlerts() {
        return portScanAlerts;
    }

    public void setPortScanAlerts(long portScanAlerts) {
        this.portScanAlerts = portScanAlerts;
    }
}