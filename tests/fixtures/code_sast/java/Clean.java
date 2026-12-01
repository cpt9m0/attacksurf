// Clean Java SAST fixture (#94): safe patterns must produce zero findings.
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.sql.*;

public class Clean {
    public ResultSet sqlSafe(Connection conn, String userId) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, userId);
        return ps.executeQuery();
    }

    public Process cmdSafe(String host) throws Exception {
        return new ProcessBuilder("ping", "-c", "1", host).start();
    }

    public InputStream ssrfSafe() throws Exception {
        return new URL("https://example.com/status").openStream();
    }

    public byte[] pathSafe(HttpServletRequest req) throws Exception {
        String name = FilenameUtils.getName(req.getParameter("file"));
        return Files.readAllBytes(Paths.get("/srv/data/" + name));
    }

    public byte[] cryptoSafe(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(data);
    }
}
