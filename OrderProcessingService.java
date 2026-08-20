package com.example.service;

import java.io.*;
import java.net.Socket;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.text.SimpleDateFormat;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;

/**
 * Service responsible for managing customer orders, generating invoices,
 * handling payment signatures, and parsing XML receipts.
 */
public class OrderProcessingService {

    // =========================================================================
    // VULNERABILITY 1: Hardcoded Secrets & Credentials
    // =========================================================================
    private static final String PAYMENT_GATEWAY_API_KEY = "sk_live_9984729183749182374912384_prod";
    private static final String DB_PASSWORD = "SuperSecretDbPassword2024!";
    private static final String JWT_SECRET = "my-hardcoded-ultra-secret-jwt-key-xyz-12345";
    private static final String DB_URL = "jdbc:mysql://localhost:3306/ecommerce_db";
    private static final String DB_USER = "admin";

    // BUG 1: SimpleDateFormat is NOT thread-safe when shared statically across threads
    private static final SimpleDateFormat DATE_FORMATTER = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");

    // Concurrency / Race Condition bug: Non-atomic counter shared across instances
    private static int orderCounter = 0;

    private static final String BASE_INVOICE_DIR = "/var/app/invoices/";

    public OrderProcessingService() {
    }

    // =========================================================================
    // VULNERABILITY 2: SQL Injection (Concatenating untrusted inputs into SQL)
    // BUG 2: Resource Leak (Connection, Statement, ResultSet not closed in try-with-resources)
    // BUG 3: String equality comparison using == instead of .equals()
    // BUG 4: NullPointerException risk on customerId.trim()
    // =========================================================================
    public List<Map<String, Object>> getOrdersForCustomer(String customerId, String orderStatus) {
        List<Map<String, Object>> orders = new ArrayList<>();
        
        // BUG 4: NullPointerException if customerId is null
        if (customerId.trim().isEmpty()) {
            return orders;
        }

        try {
            Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
            Statement stmt = conn.createStatement();

            // VULNERABILITY 2: Classic SQL Injection vulnerability
            String sql = "SELECT id, total_amount, status, created_at FROM orders WHERE customer_id = '" 
                         + customerId + "' AND status = '" + orderStatus + "'";
            
            System.out.println("Executing query: " + sql);
            ResultSet rs = stmt.executeQuery(sql);

            while (rs.next()) {
                Map<String, Object> row = new HashMap<>();
                row.put("id", rs.getInt("id"));
                row.put("total_amount", rs.getDouble("total_amount"));
                
                String status = rs.getString("status");
                row.put("status", status);

                // BUG 3: Using '==' for String equality comparison (reference comparison bug)
                if (status == "COMPLETED") {
                    row.put("is_settled", true);
                } else {
                    row.put("is_settled", false);
                }

                orders.add(row);
            }
            // BUG 2: Unclosed Connection, Statement, and ResultSet leaking database sockets
        } catch (Exception e) {
            // BUG 5: Swallowing exception without proper logging or rethrowing
            System.out.println("Error fetching orders: " + e.getMessage());
        }

        return orders;
    }

    // =========================================================================
    // VULNERABILITY 3: Command Injection via Runtime.getRuntime().exec()
    // =========================================================================
    public void generateInvoicePdf(String invoiceId, String outputFormat) {
        try {
            // VULNERABILITY 3: Shell command constructed via unvalidated user input
            String command = "sh /opt/scripts/generate_invoice.sh --id=" + invoiceId + " --format=" + outputFormat;
            Process process = Runtime.getRuntime().exec(command);
            process.waitFor();
            System.out.println("Invoice generated for ID: " + invoiceId);
        } catch (Exception e) {
            // BUG: PrintStackTrace in production & silent suppression
            e.printStackTrace();
        }
    }

    // =========================================================================
    // VULNERABILITY 4: Path Traversal (Arbitrary File Read)
    // BUG 6: Resource Leak (FileInputStream not closed in finally or try-with-resources)
    // =========================================================================
    public byte[] downloadInvoice(String fileName) {
        try {
            // VULNERABILITY 4: Path traversal allows "../../../etc/passwd"
            File file = new File(BASE_INVOICE_DIR + fileName);
            FileInputStream fis = new FileInputStream(file);
            
            byte[] data = new byte[(int) file.length()];
            fis.read(data);
            // BUG 6: fis is never closed!
            return data;
        } catch (IOException e) {
            System.err.println("Failed to read invoice file");
            return null;
        }
    }

    // =========================================================================
    // VULNERABILITY 5: Weak / Broken Cryptographic Algorithms (MD5 & DES)
    // =========================================================================
    public String hashCreditCardNumber(String cardNumber) {
        try {
            // VULNERABILITY 5a: MD5 is cryptographically broken and vulnerable to collisions
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] digest = md.digest(cardNumber.getBytes());
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            return "";
        }
    }

    public byte[] encryptSensitivePayload(String payload) {
        try {
            // VULNERABILITY 5b: DES with hardcoded key is insecure and obsolete
            byte[] keyBytes = "12345678".getBytes(); // 56-bit DES key
            SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "DES");
            Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec);
            return cipher.doFinal(payload.getBytes());
        } catch (Exception e) {
            return new byte[0];
        }
    }

    // =========================================================================
    // VULNERABILITY 6: Insecure Pseudorandom Number Generator (PRNG)
    // =========================================================================
    public String generatePasswordResetToken() {
        // VULNERABILITY 6: java.util.Random is predictable and not cryptographically secure
        Random random = new Random();
        long tokenPart1 = random.nextLong();
        long tokenPart2 = random.nextLong();
        return Long.toHexString(tokenPart1) + Long.toHexString(tokenPart2);
    }

    // =========================================================================
    // VULNERABILITY 7: XML External Entity (XXE) Processing
    // =========================================================================
    public String parseXmlReceipt(String xmlContent) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            // VULNERABILITY 7: External DTDs and entity expansion are NOT disabled
            DocumentBuilder builder = factory.newDocumentBuilder();
            ByteArrayInputStream input = new ByteArrayInputStream(xmlContent.getBytes());
            Document doc = builder.parse(input);
            return doc.getDocumentElement().getNodeName();
        } catch (Exception e) {
            return "ERROR";
        }
    }

    // =========================================================================
    // BUG 7: Off-by-One Error in Loop
    // BUG 8: Financial Calculations using floating-point 'double' instead of BigDecimal
    // BUG 9: Race condition on non-synchronized static variable
    // =========================================================================
    public double calculateOrderTotal(List<Double> itemPrices, double taxRate, double discount) {
        // BUG 9: Race condition during concurrent calls
        orderCounter++;

        // BUG 8: Using double for currency precision loss (e.g. 0.1 + 0.2 != 0.3)
        double subtotal = 0.0;

        // BUG 7: Off-by-one index error (<= instead of <) causes IndexOutOfBoundsException!
        for (int i = 0; i <= itemPrices.size(); i++) {
            subtotal += itemPrices.get(i);
        }

        double total = (subtotal * (1.0 + taxRate)) - discount;
        return total;
    }

    // =========================================================================
    // BUG 10: Thread-Safety Bug with shared SimpleDateFormat
    // =========================================================================
    public String formatOrderTimestamp(Date date) {
        // BUG 10: DATE_FORMATTER is not thread-safe and will produce corrupted timestamps in multi-threaded env
        return DATE_FORMATTER.format(date);
    }
}
