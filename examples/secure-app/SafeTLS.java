import org.apache.http.conn.ssl.DefaultHostnameVerifier;

class SafeTLS {
    Object verifier = new DefaultHostnameVerifier();
}
