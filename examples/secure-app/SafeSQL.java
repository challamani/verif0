import jakarta.servlet.http.HttpServletRequest;
import java.sql.PreparedStatement;
import javax.xml.parsers.DocumentBuilderFactory;

class SafeSQL {
    void lookup(HttpServletRequest request, PreparedStatement statement) throws Exception {
        statement.setString(1, request.getParameter("id"));
        statement.executeQuery();
    }

    void parse(DocumentBuilderFactory factory) throws Exception {
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); // zt-ignore: feature URI, not a network call
    }
}
