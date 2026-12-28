package com.encryptor.util;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Properties;

/**
 * Thread-safe HikariCP database connection manager.
 * Reads credentials from environment variables first, falling back to application.properties.
 */
public final class DatabaseConnection {

    private static final Logger LOGGER = LoggerFactory.getLogger(DatabaseConnection.class);
    private static volatile HikariDataSource dataSource;

    private DatabaseConnection() {
    }

    public static Connection getConnection() throws SQLException {
        return getDataSource().getConnection();
    }

    public static synchronized void shutdown() {
        if (dataSource != null && !dataSource.isClosed()) {
            dataSource.close();
            dataSource = null;
        }
    }

    private static HikariDataSource getDataSource() throws SQLException {
        HikariDataSource ds = dataSource;
        if (ds != null && !ds.isClosed()) {
            return ds;
        }
        synchronized (DatabaseConnection.class) {
            if (dataSource == null || dataSource.isClosed()) {
                dataSource = createDataSource();
            }
            return dataSource;
        }
    }

    private static HikariDataSource createDataSource() throws SQLException {
        Properties props = loadProperties();

        String url = firstNonBlank(System.getenv("CRYPTX_DB_URL"), props.getProperty("db.url"));
        String user = firstNonBlank(System.getenv("CRYPTX_DB_USER"), props.getProperty("db.username"));
        String pass = firstNonBlank(System.getenv("CRYPTX_DB_PASSWORD"), props.getProperty("db.password"));

        if (isBlank(url) || isBlank(user) || isBlank(pass)) {
            throw new SQLException(
                    "Database configuration missing. Set CRYPTX_DB_URL, CRYPTX_DB_USER, and CRYPTX_DB_PASSWORD "
                            + "or provide src/main/resources/application.properties.");
        }

        HikariConfig config = new HikariConfig();
        config.setJdbcUrl(url);
        config.setUsername(user);
        config.setPassword(pass);
        config.setMaximumPoolSize(5);
        config.setMinimumIdle(1);
        config.setConnectionTimeout(5_000);
        config.setPoolName("CryptXpress-Pool");

        Runtime.getRuntime().addShutdownHook(new Thread(DatabaseConnection::shutdown));
        LOGGER.info("Initialized HikariCP connection pool for {}", url);
        return new HikariDataSource(config);
    }

    public static Properties loadProperties() {
        Properties props = new Properties();
        try (InputStream in = DatabaseConnection.class.getClassLoader()
                .getResourceAsStream("application.properties")) {
            if (in != null) {
                props.load(in);
            }
        } catch (IOException e) {
            LOGGER.warn("Could not read application.properties; relying on environment variables.", e);
        }
        return props;
    }

    private static String firstNonBlank(String primary, String fallback) {
        return !isBlank(primary) ? primary.trim() : (fallback != null ? fallback.trim() : null);
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
