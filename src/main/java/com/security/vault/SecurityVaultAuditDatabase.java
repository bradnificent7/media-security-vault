package com.security.vault;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.LocalDateTime;

public class SecurityVaultAuditDatabase {

    private final String dbUrl;

    public SecurityVaultAuditDatabase(String dbFilePath) {
        this.dbUrl = "jdbc:sqlite:" + dbFilePath;
        initializeSchema();
    }

    /**
     * Creates the relational audit_logs table and indexes the SHA-256 hash column
     * for high-speed forensic lookups.
     */
    private void initializeSchema() {
        String createTableSql = """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    asset_name TEXT NOT NULL,
                    security_verdict TEXT NOT NULL,
                    sha256_hash TEXT,
                    findings TEXT,
                    recorded_at TEXT NOT NULL
                );
                """;

        // B-Tree Index on sha256_hash prevents slow O(N) full-table scans during integrity checks
        String createIndexSql = "CREATE INDEX IF NOT EXISTS idx_sha256_hash ON audit_logs(sha256_hash);";

        try (Connection conn = DriverManager.getConnection(dbUrl);
             Statement stmt = conn.createStatement()) {
            stmt.execute(createTableSql);
            stmt.execute(createIndexSql);
        } catch (Exception e) {
            System.err.println("[DB ERROR] Failed to initialize SQLite schema: " + e.getMessage());
            e.printStackTrace();
        }
    }

    /**
     * Inserts a permanent security audit record using PreparedStatement
     * to prevent SQL Injection vulnerabilities.
     */

    public void logAuditEvent(String assetName, String verdict, String sha256Hash, String findings) {
        String insertSql = """
                INSERT INTO audit_logs (asset_name, security_verdict, sha256_hash, findings, recorded_at)
                VALUES (?, ?, ?, ?, ?);
                """;

        try (Connection conn = DriverManager.getConnection(dbUrl);
             PreparedStatement pstmt = conn.prepareStatement(insertSql)) {

            pstmt.setString(1, assetName);
            pstmt.setString(2, verdict);
            pstmt.setString(3, sha256Hash != null ? sha256Hash : "N/A_QUARANTINED");
            pstmt.setString(4, findings);
            pstmt.setString(5, LocalDateTime.now().toString());

            pstmt.executeUpdate();
            System.out.println("[SQL DATABASE] Permanent audit log committed for: " + assetName);

        } catch (Exception e) {
            System.err.println("[DB ERROR] Failed to insert audit log: " + e.getMessage());
        }
    }

    /**
     * Queries and displays all historical security events from the database.
     */
    public void printAllAuditLogs() {
        String querySql = "SELECT id, asset_name, security_verdict, sha256_hash, recorded_at FROM audit_logs;";

        System.out.println("\n=== SQL VAULT SECURITY LEDGER ===");
        try (Connection conn = DriverManager.getConnection(dbUrl);
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(querySql)) {

            while (rs.next()) {
                System.out.printf("#%d | Asset: %-26s | Verdict: %-21s | Hash: %s | Time: %s%n",
                        rs.getInt("id"),
                        rs.getString("asset_name"),
                        rs.getString("security_verdict"),
                        rs.getString("sha256_hash"),
                        rs.getString("recorded_at"));
            }
        } catch (Exception e) {
            System.err.println("[DB ERROR] Failed to query audit logs: " + e.getMessage());
        }
    }
}

