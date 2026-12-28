package com.encryptor.ui;

import com.encryptor.dao.OperationDAO;
import com.encryptor.model.OperationRecord;
import com.encryptor.model.OperationRecord.OperationStatus;
import com.encryptor.service.CryptoUtils;
import com.encryptor.service.EncryptionService;
import com.encryptor.service.EncryptionService.EncryptionResult;
import com.encryptor.service.FileEncryptor;
import com.encryptor.util.DatabaseConnection;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Main Swing desktop interface for CryptXpress.
 * Keeps all cryptographic and database I/O off the Event Dispatch Thread (EDT).
 */
public class MainFrame extends JFrame {

    private static final int CLIPBOARD_CLEAR_MS = 30_000;
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final EncryptionService encryptionService = new EncryptionService();
    private final OperationDAO operationDAO = new OperationDAO();
    private final ExecutorService cryptoExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "cryptx-crypto-worker");
        t.setDaemon(true);
        return t;
    });
    private final ExecutorService dbExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "cryptx-db-worker");
        t.setDaemon(true);
        return t;
    });

    private Path currentFile;
    private String lastGeneratedBase64Key;
    private Timer clipboardClearTimer;

    private JTextField filePathField;
    private JComboBox<FileEncryptor.Algorithm> methodCombo;
    private JPasswordField keyInputField;
    private JTextArea keyDisplayArea;
    private JButton browseButton;
    private JButton encryptButton;
    private JButton decryptButton;
    private JButton copyKeyButton;
    private JButton refreshHistoryButton;
    private JButton clearHistoryButton;
    private JLabel statusLabel;
    private DefaultTableModel historyModel;

    public MainFrame() {
        super("CryptXpress");
        setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
        setSize(960, 640);
        setMinimumSize(new Dimension(800, 520));
        setLocationRelativeTo(null);

        initUI();
        registerWindowCleanup();
        loadOperationHistory();
    }

    private void initUI() {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        JPanel controlsPanel = buildControlsPanel();
        JPanel historyPanel = buildHistoryPanel();

        JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, controlsPanel, historyPanel);
        splitPane.setResizeWeight(0.45);
        root.add(splitPane, BorderLayout.CENTER);

        statusLabel = new JLabel("Ready");
        statusLabel.setBorder(BorderFactory.createEmptyBorder(4, 2, 0, 2));
        root.add(statusLabel, BorderLayout.SOUTH);

        setContentPane(root);
    }

    private JPanel buildControlsPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createTitledBorder("Encrypt / Decrypt File (CRXP v1 AEAD)"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 6, 6, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        // Row 0: File picker
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.weightx = 0;
        panel.add(new JLabel("File:"), gbc);

        filePathField = new JTextField();
        filePathField.setEditable(false);
        gbc.gridx = 1;
        gbc.weightx = 1.0;
        panel.add(filePathField, gbc);

        browseButton = new JButton("Browse...");
        browseButton.addActionListener(e -> selectFile());
        gbc.gridx = 2;
        gbc.weightx = 0;
        panel.add(browseButton, gbc);

        // Row 1: Algorithm selector
        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0;
        panel.add(new JLabel("Algorithm:"), gbc);

        methodCombo = new JComboBox<>(FileEncryptor.Algorithm.values());
        gbc.gridx = 1;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        panel.add(methodCombo, gbc);
        gbc.gridwidth = 1;

        // Row 2: Decryption key input (masked)
        gbc.gridx = 0;
        gbc.gridy = 2;
        gbc.weightx = 0;
        panel.add(new JLabel("Decrypt Key (Base64):"), gbc);

        keyInputField = new JPasswordField();
        gbc.gridx = 1;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        panel.add(keyInputField, gbc);
        gbc.gridwidth = 1;

        // Row 3: Action buttons
        JPanel buttonBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        encryptButton = new JButton("Encrypt File");
        encryptButton.addActionListener(e -> startEncryption());
        decryptButton = new JButton("Decrypt File");
        decryptButton.addActionListener(e -> startDecryption());
        copyKeyButton = new JButton("Copy Key");
        copyKeyButton.setEnabled(false);
        copyKeyButton.addActionListener(e -> copyKeyToClipboard());

        buttonBar.add(encryptButton);
        buttonBar.add(decryptButton);
        buttonBar.add(copyKeyButton);

        gbc.gridx = 1;
        gbc.gridy = 3;
        gbc.gridwidth = 2;
        panel.add(buttonBar, gbc);
        gbc.gridwidth = 1;

        // Row 4: Generated key display
        gbc.gridx = 0;
        gbc.gridy = 4;
        gbc.anchor = GridBagConstraints.NORTHWEST;
        panel.add(new JLabel("Generated Key:"), gbc);

        keyDisplayArea = new JTextArea(3, 40);
        keyDisplayArea.setEditable(false);
        keyDisplayArea.setLineWrap(true);
        keyDisplayArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        gbc.gridx = 1;
        gbc.gridwidth = 2;
        gbc.weighty = 1.0;
        gbc.fill = GridBagConstraints.BOTH;
        panel.add(new JScrollPane(keyDisplayArea), gbc);

        return panel;
    }

    private JPanel buildHistoryPanel() {
        JPanel panel = new JPanel(new BorderLayout(6, 6));
        panel.setBorder(BorderFactory.createTitledBorder("Operation History"));

        String[] columns = {"Time", "Operation", "File", "Size (B)", "Algorithm", "Status", "Error"};
        historyModel = new DefaultTableModel(columns, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        JTable table = new JTable(historyModel);
        table.setAutoCreateRowSorter(true);
        panel.add(new JScrollPane(table), BorderLayout.CENTER);

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        refreshHistoryButton = new JButton("Refresh History");
        refreshHistoryButton.addActionListener(e -> loadOperationHistory());
        clearHistoryButton = new JButton("Clear History");
        clearHistoryButton.addActionListener(e -> clearHistory());
        toolbar.add(refreshHistoryButton);
        toolbar.add(clearHistoryButton);
        panel.add(toolbar, BorderLayout.SOUTH);

        return panel;
    }

    private void selectFile() {
        JFileChooser chooser = new JFileChooser();
        if (currentFile != null) {
            Path parent = currentFile.getParent();
            if (parent != null) {
                chooser.setCurrentDirectory(parent.toFile());
            }
        }
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            currentFile = chooser.getSelectedFile().toPath();
            filePathField.setText(currentFile.toAbsolutePath().toString());
            clearDisplayedKey();
            statusLabel.setText("Selected: " + currentFile.getFileName());
        }
    }

    private void startEncryption() {
        // Capture all Swing state on EDT
        Path fileToProcess = this.currentFile;
        FileEncryptor.Algorithm selectedAlg = (FileEncryptor.Algorithm) methodCombo.getSelectedItem();

        if (!validateSelectedFile(fileToProcess) || selectedAlg == null) {
            return;
        }

        clearDisplayedKey();
        setBusy(true);
        statusLabel.setText("Encrypting " + fileToProcess.getFileName() + "...");

        cryptoExecutor.submit(() -> {
            try {
                EncryptionResult result = encryptionService.encryptFile(fileToProcess, selectedAlg);
                OperationRecord record = OperationRecord.encrypt(
                        fileToProcess, selectedAlg.displayName, OperationStatus.SUCCESS, null);
                logOperationAsync(record);

                SwingUtilities.invokeLater(() -> {
                    this.lastGeneratedBase64Key = result.base64Key();
                    keyDisplayArea.setText("Encryption Key:\n" + result.base64Key());
                    copyKeyButton.setEnabled(true);
                    statusLabel.setText("Encrypted to: " + result.outputPath().getFileName());
                    setBusy(false);
                });
            } catch (Exception ex) {
                OperationRecord record = OperationRecord.encrypt(
                        fileToProcess, selectedAlg.displayName, OperationStatus.FAILED, ex.getMessage());
                logOperationAsync(record);

                SwingUtilities.invokeLater(() -> {
                    showError("Encryption failed: " + ex.getMessage());
                    statusLabel.setText("Encryption failed.");
                    setBusy(false);
                });
            }
        });
    }

    private void startDecryption() {
        // Capture and wipe Swing input immediately on EDT
        Path fileToProcess = this.currentFile;
        if (!validateSelectedFile(fileToProcess)) {
            return;
        }

        char[] keyChars = keyInputField.getPassword();
        String base64Key = new String(keyChars).trim();
        CryptoUtils.wipe(keyChars);
        keyInputField.setText("");

        if (base64Key.isEmpty()) {
            showError("Please enter the Base64 decryption key.");
            return;
        }

        setBusy(true);
        statusLabel.setText("Decrypting " + fileToProcess.getFileName() + "...");

        cryptoExecutor.submit(() -> {
            String detectedAlg = encryptionService.detectAlgorithmName(fileToProcess);
            try {
                Path outputPath = encryptionService.decryptFile(fileToProcess, base64Key);
                OperationRecord record = OperationRecord.decrypt(
                        fileToProcess, detectedAlg, OperationStatus.SUCCESS, null);
                logOperationAsync(record);

                SwingUtilities.invokeLater(() -> {
                    statusLabel.setText("Decrypted to: " + outputPath.getFileName());
                    setBusy(false);
                });
            } catch (Exception ex) {
                OperationRecord record = OperationRecord.decrypt(
                        fileToProcess, detectedAlg, OperationStatus.FAILED, ex.getMessage());
                logOperationAsync(record);

                SwingUtilities.invokeLater(() -> {
                    showError("Decryption failed: " + ex.getMessage());
                    statusLabel.setText("Decryption failed.");
                    setBusy(false);
                });
            }
        });
    }

    private boolean validateSelectedFile(Path file) {
        if (file == null || !Files.isRegularFile(file) || !Files.isReadable(file)) {
            showError("Please select a readable file first.");
            return false;
        }
        return true;
    }

    private void copyKeyToClipboard() {
        if (lastGeneratedBase64Key == null || lastGeneratedBase64Key.isBlank()) {
            return;
        }
        String copiedKey = lastGeneratedBase64Key;
        Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
        clipboard.setContents(new StringSelection(copiedKey), null);
        statusLabel.setText("Key copied to clipboard (auto-clears in 30s).");

        if (clipboardClearTimer != null) {
            clipboardClearTimer.stop();
        }
        clipboardClearTimer = new Timer(CLIPBOARD_CLEAR_MS, e -> {
            try {
                if (clipboard.isDataFlavorAvailable(DataFlavor.stringFlavor)) {
                    Object current = clipboard.getData(DataFlavor.stringFlavor);
                    if (copiedKey.equals(current)) {
                        clipboard.setContents(new StringSelection(""), null);
                    }
                }
            } catch (Exception ignored) {
                // Clipboard may be temporarily locked by OS
            }
        });
        clipboardClearTimer.setRepeats(false);
        clipboardClearTimer.start();
    }

    private void clearDisplayedKey() {
        this.lastGeneratedBase64Key = null;
        keyDisplayArea.setText("");
        copyKeyButton.setEnabled(false);
    }

    private void logOperationAsync(OperationRecord record) {
        dbExecutor.submit(() -> {
            boolean logged = operationDAO.logOperation(record);
            if (logged) {
                loadOperationHistory();
            }
        });
    }

    private void loadOperationHistory() {
        dbExecutor.submit(() -> {
            try {
                List<OperationRecord> records = operationDAO.getRecentOperations(100);
                SwingUtilities.invokeLater(() -> {
                    historyModel.setRowCount(0);
                    for (OperationRecord r : records) {
                        String time = (r.timestamp() != null) ? TIME_FMT.format(r.timestamp()) : "";
                        historyModel.addRow(new Object[]{
                                time,
                                r.operationType().name(),
                                r.fileName(),
                                r.fileSize(),
                                r.encryptionMethod(),
                                r.status().name(),
                                r.errorMessage() != null ? r.errorMessage() : ""
                        });
                    }
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() ->
                        statusLabel.setText("History unavailable (check MySQL configuration)."));
            }
        });
    }

    private void clearHistory() {
        int confirm = JOptionPane.showConfirmDialog(
                this,
                "Delete all operation history records from the database?",
                "Confirm Clear History",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE);
        if (confirm != JOptionPane.YES_OPTION) {
            return;
        }
        dbExecutor.submit(() -> {
            try {
                int deleted = operationDAO.clearHistory();
                SwingUtilities.invokeLater(() -> {
                    historyModel.setRowCount(0);
                    statusLabel.setText("Cleared " + deleted + " history record(s).");
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() ->
                        showError("Failed to clear history: " + ex.getMessage()));
            }
        });
    }

    private void setBusy(boolean busy) {
        browseButton.setEnabled(!busy);
        encryptButton.setEnabled(!busy);
        decryptButton.setEnabled(!busy);
        methodCombo.setEnabled(!busy);
    }

    private void showError(String message) {
        JOptionPane.showMessageDialog(this, message, "CryptXpress Error", JOptionPane.ERROR_MESSAGE);
    }

    private void registerWindowCleanup() {
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                clearDisplayedKey();
                if (clipboardClearTimer != null) {
                    clipboardClearTimer.stop();
                }
                cryptoExecutor.shutdownNow();
                dbExecutor.shutdownNow();
                DatabaseConnection.shutdown();
            }
        });
    }
}
