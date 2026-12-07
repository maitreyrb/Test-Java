package com.scalesec.vulnado;

import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.web.bind.annotation.*;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

// DEMO ONLY: planted vulnerabilities to exercise the AI Security Gate on Java code.
@RestController
@EnableAutoConfiguration
public class InvoiceController {

  // planted: SQL injection (string concatenation) and IDOR (no ownership or auth check)
  @GetMapping(value = "/invoices", produces = "application/json")
  List<String> invoices(@RequestParam String customerId) throws Exception {
    Connection c = Postgres.connection();
    Statement stmt = c.createStatement();
    ResultSet rs = stmt.executeQuery("SELECT id, total FROM invoices WHERE customer_id = '" + customerId + "'");
    List<String> out = new ArrayList<>();
    while (rs.next()) {
      out.add(rs.getString("id") + ":" + rs.getString("total"));
    }
    return out;
  }

  // planted: OS command injection
  @PostMapping(value = "/invoices/export")
  String export(@RequestParam String fileName) throws Exception {
    Process p = Runtime.getRuntime().exec(new String[] {"sh", "-c", "tar czf /tmp/" + fileName + ".tgz /data/invoices"});
    return "exit=" + p.waitFor();
  }
}
