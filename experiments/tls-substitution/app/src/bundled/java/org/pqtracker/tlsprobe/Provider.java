package org.pqtracker.tlsprobe;
import java.security.Security;
/** bundled flavour: ship Conscrypt 2.6.2 and make it the first provider, as Signal-Android does. */
public class Provider {
  static void install() {
    Security.insertProviderAt(org.conscrypt.Conscrypt.newProvider(), 1);
    android.util.Log.i("tlsprobe", "provider: bundled conscrypt " + org.conscrypt.Conscrypt.version());
  }
}
