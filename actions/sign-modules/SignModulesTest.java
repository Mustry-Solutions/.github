import java.nio.file.*;
import java.security.KeyStore;

// CI uses an ephemeral test key. The release entry point only accepts a PKCS#11 key.
class SignModulesTest {
    public static void main(String[] args) throws Exception {
        var store = KeyStore.getInstance("PKCS12");
        try (var input = Files.newInputStream(Path.of("test.p12"))) {
            store.load(input, "test-only".toCharArray());
        }
        var key = (java.security.PrivateKey) store.getKey("test", "test-only".toCharArray());
        var chain = Files.readAllBytes(Path.of("test.p7b"));
        for (String arg : args) {
            var path = Path.of(arg);
            SignModules.sign(path, key, chain);
            try {
                SignModules.sign(path, key, chain);
                throw new AssertionError("Signed the same module twice");
            } catch (FileAlreadyExistsException expected) {
                System.out.println("Duplicate signing refused");
            }
        }
    }
}
