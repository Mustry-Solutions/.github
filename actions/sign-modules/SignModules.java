import com.inductiveautomation.ignitionsdk.ModuleSigner;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.zip.ZipFile;

// Use the same signer as the Ignition Gradle plugin, without running a consumer build with the key.
class SignModules {
    static void sign(Path input, PrivateKey key, byte[] chain) throws Exception {
        String name = input.getFileName().toString();
        if (!name.endsWith(".unsigned.modl")) throw new IOException("Expected an unsigned module");
        Path output = input.resolveSibling(name.replaceFirst("\\.unsigned\\.modl$", ".modl"));
        Files.createFile(output);
        try (var quiet = new PrintStream(OutputStream.nullOutputStream())) {
            new ModuleSigner(key, new ByteArrayInputStream(chain)).signModule(quiet, input.toFile(), output.toFile());
        }
        verify(input, output, chain);
    }

    static void verify(Path input, Path output, byte[] chain) throws Exception {
        var certificates = CertificateFactory.getInstance("X.509")
                .generateCertificates(new ByteArrayInputStream(chain));
        var leaf = (X509Certificate) certificates.iterator().next();
        try (ZipFile source = new ZipFile(input.toFile()); ZipFile signed = new ZipFile(output.toFile())) {
            if (!Arrays.equals(chain, signed.getInputStream(signed.getEntry("certificates.p7b")).readAllBytes()))
                throw new IOException("Wrong certificate chain");
            Properties signatures = new Properties() {
                public synchronized Object put(Object key, Object value) {
                    if (containsKey(key)) throw new IllegalArgumentException("Duplicate signature for " + key);
                    return super.put(key, value);
                }
            };
            signatures.load(signed.getInputStream(signed.getEntry("signatures.properties")));
            var entries = source.stream().filter(e -> !e.isDirectory()).toList();
            if (signatures.size() != entries.size() ||
                    signed.stream().filter(e -> !e.isDirectory()).count() != entries.size() + 2)
                throw new IOException("Unexpected file or signature count");
            for (var entry : entries) {
                String name = entry.getName();
                byte[] original = source.getInputStream(entry).readAllBytes();
                var verifier = Signature.getInstance("SHA256withRSA");
                verifier.initVerify(leaf);
                verifier.update(original);
                if (!Arrays.equals(original, signed.getInputStream(signed.getEntry(name)).readAllBytes())
                        || !verifier.verify(Base64.getDecoder().decode(signatures.getProperty("/" + name))))
                    throw new IOException("Invalid signed content for " + name);
            }
            System.out.printf("%s verified, %d file signatures%n", output, signatures.size());
        }
    }

    public static void main(String[] args) throws Exception {
        if (args[0].equals("--verify")) {
            verify(Path.of(args[1]), Path.of(args[2]), Files.readAllBytes(Path.of("chain.p7b")));
            return;
        }
        var provider = Security.getProvider("SunPKCS11").configure(System.getenv("PKCS11_CONFIG"));
        Security.addProvider(provider);
        var store = KeyStore.getInstance("PKCS11", provider);
        store.load(null, "NONE".toCharArray());
        var key = (PrivateKey) store.getKey(System.getenv("SM_KEYPAIR_ALIAS"), "NONE".toCharArray());
        if (key == null) throw new KeyStoreException("Signing key unavailable");
        byte[] chain = Files.readAllBytes(Path.of(args[0]));
        for (int i = 1; i < args.length; i++) sign(Path.of(args[i]), key, chain);
    }
}
