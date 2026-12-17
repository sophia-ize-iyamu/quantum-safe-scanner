// Signs PDF invoices for the shop's accounting export (example code for the scanner).
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class InvoiceSigner {
    public static byte[] sign(byte[] invoice) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair pair = generator.generateKeyPair();
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(invoice);
        return signer.sign();
    }
}
