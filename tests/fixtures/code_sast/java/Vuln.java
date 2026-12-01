// Intentionally vulnerable Java SAST fixture (#94). Never compiled or executed.
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.sql.*;
import javax.net.ssl.*;

@EnableWebSecurity(debug = true)
public class Vuln {
    public ResultSet sqlVuln(Statement stmt, String userId) throws Exception {
        return stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);
    }

    public Process cmdVuln(String host) throws Exception {
        return Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    public Object sstiVuln(ExpressionParser parser, String expr) {
        return parser.parseExpression(expr).getValue();
    }

    public InputStream ssrfVuln(HttpServletRequest req) throws Exception {
        String target = req.getParameter("url");
        return new URL(target).openStream();
    }

    public Object deserVuln(InputStream raw) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(raw);
        return ois.readObject();
    }

    public byte[] pathVuln(HttpServletRequest req) throws Exception {
        String name = req.getParameter("file");
        return Files.readAllBytes(Paths.get("/srv/data/" + name));
    }

    public byte[] weakCryptoVuln(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(data);
    }

    public HostnameVerifier tlsVuln() {
        return NoopHostnameVerifier.INSTANCE;
    }
}
