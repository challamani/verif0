// Intentionally insecure example; do not deploy.
import org.apache.http.conn.ssl.NoopHostnameVerifier;

class UnsafeTLS {
    Object verifier = NoopHostnameVerifier.INSTANCE;
}
