// Intentionally insecure example; do not deploy.
import jakarta.servlet.http.HttpServletRequest;
import java.sql.Statement;
import javax.xml.parsers.DocumentBuilderFactory;

class UnsafeSQL {
    void lookup(HttpServletRequest request, Statement statement) throws Exception {
        String id = request.getParameter("id");
        statement.executeQuery("SELECT * FROM users WHERE id = " + id);
    }

    void parse(DocumentBuilderFactory factory) throws Exception {
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false); // zt-ignore: feature URI, not a network call
    }
}
