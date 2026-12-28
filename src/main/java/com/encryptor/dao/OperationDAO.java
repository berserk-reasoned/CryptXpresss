package com.encryptor.dao;

import com.encryptor.model.OperationRecord;
import com.encryptor.model.OperationRecord.OperationStatus;
import com.encryptor.model.OperationRecord.OperationType;
import com.encryptor.util.DatabaseConnection;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * Data Access Object for persisting and querying operation history in MySQL.
 */
public class OperationDAO {

    private static final Logger LOGGER = LoggerFactory.getLogger(OperationDAO.class);

    private static final int MAX_FILE_NAME_LEN = 255;
    private static final int MAX_PATH_LEN = 500;
    private static final int MAX_METHOD_LEN = 32;
    private static final int MAX_ERROR_LEN = 1000;
    private static final int DEFAULT_LIMIT = 10;
    private static final int MAX_LIMIT = 500;

    private static final String INSERT_SQL = """
            INSERT INTO operation_history
                (operation_type, file_name, original_path, file_size, encryption_method, status, error_message)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """;

    private static final String SELECT_RECENT_SQL = """
            SELECT id, operation_type, file_name, original_path, file_size,
                   encryption_method, status, error_message, timestamp
            FROM operation_history
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
            """;

    private static final String DELETE_ALL_SQL = "DELETE FROM operation_history";

    public boolean logOperation(OperationRecord record) {
        if (record == null || !record.isValid()) {
            LOGGER.warn("Skipping invalid OperationRecord: {}", record);
            return false;
        }

        try (Connection conn = DatabaseConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement(INSERT_SQL)) {
            ps.setString(1, record.operationType().name());
            ps.setString(2, truncate(record.fileName(), MAX_FILE_NAME_LEN));
            ps.setString(3, truncate(record.originalPath(), MAX_PATH_LEN));
            ps.setLong(4, record.fileSize());
            ps.setString(5, truncate(record.encryptionMethod(), MAX_METHOD_LEN));
            ps.setString(6, record.status().name());
            ps.setString(7, truncate(record.errorMessage(), MAX_ERROR_LEN));
            ps.executeUpdate();
            return true;
        } catch (SQLException e) {
            LOGGER.warn("Failed to log operation to database: {}", e.getMessage());
            return false;
        }
    }

    public List<OperationRecord> getRecentOperations(int limit) throws SQLException {
        int safeLimit = (limit <= 0) ? DEFAULT_LIMIT : Math.min(limit, MAX_LIMIT);
        List<OperationRecord> records = new ArrayList<>();

        try (Connection conn = DatabaseConnection.getConnection();
             PreparedStatement ps = conn.prepareStatement(SELECT_RECENT_SQL)) {
            ps.setInt(1, safeLimit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Timestamp ts = rs.getTimestamp("timestamp");
                    LocalDateTime timestamp = (ts != null) ? ts.toLocalDateTime() : null;

                    records.add(new OperationRecord(
                            rs.getLong("id"),
                            parseEnum(OperationType.class, rs.getString("operation_type"), OperationType.ENCRYPT),
                            rs.getString("file_name"),
                            rs.getString("original_path"),
                            rs.getLong("file_size"),
                            rs.getString("encryption_method"),
                            parseEnum(OperationStatus.class, rs.getString("status"), OperationStatus.FAILED),
                            rs.getString("error_message"),
                            timestamp
                    ));
                }
            }
        }
        return records;
    }

    public int clearHistory() throws SQLException {
        try (Connection conn = DatabaseConnection.getConnection();
             Statement stmt = conn.createStatement()) {
            return stmt.executeUpdate(DELETE_ALL_SQL);
        }
    }

    public boolean testDatabaseAccess() {
        try (Connection conn = DatabaseConnection.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT 1")) {
            return rs.next();
        } catch (SQLException e) {
            LOGGER.debug("Database connectivity check failed: {}", e.getMessage());
            return false;
        }
    }

    private static String truncate(String value, int maxLen) {
        if (value == null || value.length() <= maxLen) {
            return value;
        }
        return value.substring(0, maxLen);
    }

    private static <E extends Enum<E>> E parseEnum(Class<E> enumType, String raw, E fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Enum.valueOf(enumType, raw.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }
}
